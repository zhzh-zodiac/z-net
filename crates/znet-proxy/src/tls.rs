//! 共享 TLS 承载：把 [`StreamConn`] 桥到 `tokio-rustls`，供 Trojan / VMess 复用。
//!
//! 与 `anytls` 完全同构：`Transport::dial` → `tokio::io::duplex` 双向拷贝桥
//! → `TlsConnector::connect`。因此底层既可以是 `OsTransport` 的 TCP，
//! 也可以是 EasyTier 虚拟 Socket，协议代码不需要区分。

use std::io;
use std::sync::Arc;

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
pub type Bridge = tokio::io::DuplexStream;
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

    let (tls_side, bridge_side) = tokio::io::duplex(BRIDGE_BUFFER);
    let (mut read_half, mut write_half) = conn.split_conn().ok_or_else(|| {
        NetError::Unsupported("TLS requires a transport that supports split_conn".into())
    })?;
    let (mut bridge_rx, mut bridge_tx) = tokio::io::split(bridge_side);

    tokio::spawn(async move {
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

    tokio::spawn(async move {
        let mut buf = vec![0u8; COPY_BUFFER];
        loop {
            match bridge_rx.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if write_half.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = write_half.shutdown().await;
    });

    let config = client_config(skip_cert_verify, alpn)?;
    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| NetError::Config(format!("invalid TLS SNI {sni:?}")))?;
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

/// 使用系统根证书的配置。
fn secure_config(provider: Arc<rustls::crypto::CryptoProvider>) -> NetResult<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(NetError::Config(
            "no native root certificates found; self-signed nodes need skip-cert-verify".into(),
        ));
    }
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| NetError::Config(format!("tls protocol versions: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}