//! 共享 TLS 承载：把 [`StreamConn`] 桥到 `tokio-rustls`，供 Trojan / VMess 复用。
//!
//! 与 `anytls` 完全同构：`Transport::dial` → `tokio::io::duplex` 双向拷贝桥
//! → `TlsConnector::connect`。因此底层既可以是 `OsTransport` 的 TCP，
//! 也可以是 EasyTier 虚拟 Socket，协议代码不需要区分。

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use znet_core::{NetError, NetResult, ServerAddr};
use znet_transport::{
    resolve_server, BoxFuture, BoxStreamConn, HostResolver, StreamConn, Transport,
};

/// 桥接缓冲区大小。
const BRIDGE_BUFFER: usize = 64 * 1024;
/// 拷贝缓冲区大小。
const COPY_BUFFER: usize = 16 * 1024;

/// TLS 跑在内存 duplex 上（另一端由拷贝任务接到 `StreamConn`）。
pub struct Bridge {
    io: tokio::io::DuplexStream,
    _guard: Arc<BridgeGuard>,
    flushed: tokio::sync::oneshot::Receiver<io::Result<()>>,
    closed: bool,
}

// Attached to the IO itself: the handshake and both split halves own its lifetime.
// Neither task may hold a reference to this guard.
struct BridgeGuard([tokio::task::JoinHandle<()>; 2]);

impl Drop for BridgeGuard {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

impl AsyncRead for Bridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Bridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use std::future::Future;
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(Pin::new(&mut self.io).poll_shutdown(cx))?;
        // Drain the duplex before the last owner can abort the writer on graceful close.
        let result = std::task::ready!(Pin::new(&mut self.flushed).poll(cx));
        self.closed = true;
        Poll::Ready(result.unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into())))
    }
}

/// 本模块产出的 TLS 流类型。
pub type TlsStream = tokio_rustls::client::TlsStream<Bridge>;

/// 把 `AsyncRead + AsyncWrite` 适配成 [`StreamConn`]，让 TLS 流能当普通字节流用。
pub struct AsyncIoConn<T> {
    inner: T,
}

impl<T> AsyncIoConn<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> StreamConn for AsyncIoConn<T> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.inner.read(buf).await })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.inner.write_all(buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let (read, write) = tokio::io::split(self.inner);
        Some((
            Box::new(znet_transport::ReadHalfConn(read)),
            Box::new(znet_transport::WriteHalfConn(write)),
        ))
    }
}

/// 把 TLS 流装箱成 [`StreamConn`]。
pub fn boxed(tls: TlsStream) -> BoxStreamConn {
    Box::new(AsyncIoConn::new(tls))
}

/// 构造 TLS 客户端配置（可选跳过证书校验 + ALPN）。
pub fn client_config(
    skip_cert_verify: bool,
    alpn: &[String],
) -> NetResult<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = if skip_cert_verify {
        insecure_config(provider)
    } else {
        secure_config(provider)?
    };
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(Arc::new(config))
}

/// 建立一条经 `Transport` 承载的 TLS 连接。
pub async fn open_tls(
    transport: Arc<dyn Transport>,
    server: &ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    sni: &str,
    skip_cert_verify: bool,
    alpn: &[String],
) -> NetResult<TlsStream> {
    let conn = transport
        .dial(resolve_server(server, resolver.as_deref()).await?)
        .await?;

    let config = async_client_config(skip_cert_verify, alpn).await?;
    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| NetError::Config(format!("invalid TLS SNI {sni:?}")))?;
    let (tls_side, bridge_side) = tokio::io::duplex(BRIDGE_BUFFER);
    let (mut read_half, mut write_half) = conn.split_conn().ok_or_else(|| {
        NetError::Unsupported("TLS requires a transport that supports split_conn".into())
    })?;
    let (mut bridge_rx, mut bridge_tx) = tokio::io::split(bridge_side);

    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; COPY_BUFFER];
        loop {
            match read_half.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if bridge_tx.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = bridge_tx.shutdown().await;
    });

    let (notify, flushed) = tokio::sync::oneshot::channel();
    let writer = tokio::spawn(async move {
        let result = async {
            let mut buf = vec![0u8; COPY_BUFFER];
            loop {
                let n = bridge_rx.read(&mut buf).await?;
                if n == 0 {
                    return write_half.shutdown().await;
                }
                write_half.write_all(&buf[..n]).await?;
            }
        }
        .await;
        let _ = notify.send(result);
    });

    let tls_side = Bridge {
        io: tls_side,
        _guard: Arc::new(BridgeGuard([reader, writer])),
        flushed,
        closed: false,
    };
    TlsConnector::from(config)
        .connect(server_name, tls_side)
        .await
        .map_err(|err| NetError::Protocol(format!("TLS handshake failed: {err}")))
}

/// 跳过证书校验的配置（仅供显式 `skip-cert-verify` 的节点使用）。
fn insecure_config(provider: Arc<rustls::crypto::CryptoProvider>) -> rustls::ClientConfig {
    #[derive(Debug)]
    struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth()
}

static NATIVE_ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();

fn load_roots() -> NetResult<Arc<rustls::RootCertStore>> {
    static LOADING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(roots) = NATIVE_ROOTS.get() {
        return Ok(roots.clone());
    }
    let _guard = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(roots) = NATIVE_ROOTS.get() {
        return Ok(roots.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    #[cfg(any(target_os = "ios", target_os = "android"))]
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(NetError::Config(
            "no native root certificates found; self-signed nodes need skip-cert-verify".into(),
        ));
    }
    Ok(NATIVE_ROOTS.get_or_init(|| Arc::new(roots)).clone())
}

/// Only successful loads are cached. Keep OS certificate APIs off async workers.
pub async fn native_roots() -> NetResult<Arc<rustls::RootCertStore>> {
    static INIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    if let Some(roots) = NATIVE_ROOTS.get() {
        return Ok(roots.clone());
    }
    let _guard = INIT.lock().await;
    if let Some(roots) = NATIVE_ROOTS.get() {
        return Ok(roots.clone());
    }
    tokio::task::spawn_blocking(load_roots)
        .await
        .map_err(|err| NetError::Config(format!("loading system certificates: {err}")))?
}

pub async fn async_client_config(
    skip_cert_verify: bool,
    alpn: &[String],
) -> NetResult<Arc<rustls::ClientConfig>> {
    if !skip_cert_verify {
        native_roots().await?;
    }
    client_config(skip_cert_verify, alpn)
}

fn secure_config(provider: Arc<rustls::crypto::CryptoProvider>) -> NetResult<rustls::ClientConfig> {
    let roots = load_roots()?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| NetError::Config(format!("tls protocol versions: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_handshake_releases_both_bridge_halves() {
        let transport = Arc::new(znet_transport::MockTransport::new());
        let endpoint = znet_core::Endpoint::loopback(8443);
        let mut listener = transport.listen(endpoint).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let setup = tokio::spawn(async move {
                open_tls(transport, &endpoint.into(), None, "localhost", true, &[]).await
            });
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert_ne!(peer.read(&mut buf).await.unwrap(), 0);
            setup.abort();
            assert!(matches!(setup.await, Err(err) if err.is_cancelled()));
            while peer.read(&mut buf).await.unwrap() != 0 {}
            // A detached reader would still hold the transport open for writes.
            assert!(peer.write_all(b"late").await.is_err());
        })
        .await
        .unwrap();
    }
}
