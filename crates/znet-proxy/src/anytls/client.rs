//! AnyTLS v2 TCP 客户端：完全基于 [`Transport`] 建连。
//!
//! 顺序（与参考实现 `rea-proto-anytls` 一致）：
//!
//! ```text
//! Transport::dial(server)
//!   → TLS（可 skip-cert-verify / 指定 ALPN）
//!   → sha256(密码) + u16 填充长度 + 零填充
//!   → SETTINGS（v=2 + padding-md5）+ SYN + 目标地址（SOCKS5 风格）
//!   → PSH 数据帧（按填充方案整形）
//! ```
//!
//! TLS 跑在 [`StreamConn`] 之上：用 `tokio::io::duplex` 做一层桥，
//! 读 / 写各起一个拷贝任务，因此底层可以是 `OsTransport` 的 TCP，
//! 也可以是 EasyTier 虚拟 Socket，协议代码一行都不用改。

use super::session::{SessionTasks, INBOUND_FRAMES};
use std::sync::{Arc, OnceLock, RwLock};

use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_rustls::TlsConnector;
use znet_core::{AnyTlsOutbound, NetError, NetResult, ServerAddr, Target};
use znet_transport::{resolve_server, BoxStreamConn, HostResolver, Transport};

use super::padding::PaddingScheme;
use super::session::{
    client_settings, read_loop, AnyTlsStream, Frame, SessionWriter, CMD_PSH, CMD_SETTINGS, CMD_SYN,
};

/// 桥接缓冲区大小。
const BRIDGE_BUFFER: usize = 64 * 1024;
/// 拷贝缓冲区大小。
const COPY_BUFFER: usize = 16 * 1024;

/// TLS 承载在内存 duplex 上（另一端由拷贝任务接到 `StreamConn`）。
type Bridge = tokio::io::DuplexStream;
/// 本模块使用的 TLS 流类型。
pub type TlsStream = tokio_rustls::client::TlsStream<Bridge>;

/// 单条 AnyTLS 流的 sid（单流模式固定为 1）。
const DEFAULT_SID: u32 = 1;

/// AnyTLS v2 TCP 客户端。
#[derive(Clone)]
pub struct AnyTlsClient {
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    sni: String,
    password: String,
    skip_cert_verify: bool,
    alpn: Vec<String>,
}

impl AnyTlsClient {
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// 以服务端 IP 作为 SNI。
    pub fn new(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        let server = server.into();
        let sni = server.host_string();
        Self {
            transport,
            server,
            resolver: None,
            sni,
            password: password.into(),
            skip_cert_verify: false,
            alpn: Vec::new(),
        }
    }

    /// 从 `znet-core` 的线路配置构造。
    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &AnyTlsOutbound) -> Self {
        let mut client = Self::new(
            transport,
            outbound.server.clone(),
            outbound.password.clone(),
        );
        if let Some(sni) = &outbound.sni {
            client.sni = sni.clone();
        }
        client.skip_cert_verify = outbound.skip_cert_verify;
        client.alpn = outbound.alpn.clone();
        client
    }

    pub fn from_outbound_with_resolver(
        transport: Arc<dyn Transport>,
        outbound: &AnyTlsOutbound,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self::from_outbound(transport, outbound).with_resolver(resolver)
    }

    /// 覆盖 SNI。
    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = sni.into();
        self
    }

    /// 跳过证书校验（自签证书的内网节点）。
    pub fn with_skip_cert_verify(mut self, skip: bool) -> Self {
        self.skip_cert_verify = skip;
        self
    }

    /// 设置 ALPN 列表（例如 `h2`、`http/1.1`）。
    pub fn with_alpn<I, S>(mut self, alpn: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.alpn = alpn.into_iter().map(Into::into).collect();
        self
    }

    pub fn server(&self) -> ServerAddr {
        self.server.clone()
    }

    pub fn sni(&self) -> &str {
        &self.sni
    }

    /// 建立一条 AnyTLS 流并写入目标地址，返回可读写的字节流。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        if self.password.is_empty() {
            return Err(NetError::Config("anytls password must not be empty".into()));
        }
        let (tls, mut tasks, bridge_done) = self.open_tls().await?;
        let (read, write) = tokio::io::split(tls);

        let scheme = Arc::new(RwLock::new(Arc::new(PaddingScheme::default_scheme())));
        let scheme_md5 = scheme
            .read()
            .expect("padding scheme lock poisoned")
            .md5()
            .to_string();

        let mut writer =
            SessionWriter::new(write, Arc::clone(&scheme)).with_bridge_shutdown(bridge_done);
        // SETTINGS / SYN / 目标地址合并为第一个包，再交给填充整形。
        writer
            .queue(Frame::new(CMD_SETTINGS, 0, client_settings(&scheme_md5).into_bytes()).encode())
            .await
            .map_err(NetError::Io)?;
        writer
            .queue(Frame::new(CMD_SYN, DEFAULT_SID, Vec::new()).encode())
            .await
            .map_err(NetError::Io)?;
        writer
            .queue(Frame::new(CMD_PSH, DEFAULT_SID, encode_target(target)?).encode())
            .await
            .map_err(NetError::Io)?;
        writer.release().await.map_err(NetError::Io)?;

        let writer = Arc::new(Mutex::new(writer));
        let (tx, rx) = mpsc::channel(INBOUND_FRAMES);
        tasks.spawn(read_loop(read, tx, scheme, DEFAULT_SID));

        Ok(Box::new(AnyTlsStream::new(DEFAULT_SID, rx, writer, tasks)))
    }

    /// 建立 TLS 并完成首包认证。
    async fn open_tls(
        &self,
    ) -> NetResult<(
        TlsStream,
        SessionTasks,
        oneshot::Receiver<std::io::Result<()>>,
    )> {
        let conn = self
            .transport
            .dial(resolve_server(&self.server, self.resolver.as_deref()).await?)
            .await?;

        // StreamConn ↔ AsyncRead/AsyncWrite 的桥：读 / 写各一个任务。
        let (tls_side, bridge_side) = tokio::io::duplex(BRIDGE_BUFFER);
        let (mut read_half, mut write_half) = conn.split_conn().ok_or_else(|| {
            NetError::Unsupported("anytls requires a transport that supports split_conn".into())
        })?;
        let mut tasks = SessionTasks::default();
        let (mut bridge_rx, mut bridge_tx) = tokio::io::split(bridge_side);

        tasks.spawn(async move {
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

        let (bridge_done, bridge_shutdown) = oneshot::channel();
        tasks.spawn(async move {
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
            let _ = bridge_done.send(result);
        });

        let config = self.tls_config()?;
        let server_name = ServerName::try_from(self.sni.clone())
            .map_err(|_| NetError::Config(format!("invalid anytls SNI {:?}", self.sni)))?;
        let connector = TlsConnector::from(config);
        let mut tls = connector
            .connect(server_name, tls_side)
            .await
            .map_err(|err| NetError::Protocol(format!("anytls TLS handshake failed: {err}")))?;

        // 首包：32 字节密码摘要 + u16 填充长度 + 零填充。
        let scheme = PaddingScheme::default_scheme();
        let digest = Sha256::digest(self.password.as_bytes());
        let pad_len = scheme.initial_padding_len();
        let mut head = Vec::with_capacity(34 + pad_len as usize);
        head.extend_from_slice(&digest);
        head.extend_from_slice(&pad_len.to_be_bytes());
        head.resize(34 + pad_len as usize, 0);
        tls.write_all(&head)
            .await
            .map_err(|err| NetError::Protocol(format!("anytls auth write failed: {err}")))?;
        tls.flush()
            .await
            .map_err(|err| NetError::Protocol(format!("anytls auth flush failed: {err}")))?;
        Ok((tls, tasks, bridge_shutdown))
    }

    fn tls_config(&self) -> NetResult<Arc<rustls::ClientConfig>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = if self.skip_cert_verify {
            insecure_config(provider)
        } else {
            secure_config(provider)?
        };
        config.alpn_protocols = self
            .alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect();
        Ok(Arc::new(config))
    }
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
    static NATIVE_ROOTS: OnceLock<Result<Arc<rustls::RootCertStore>, String>> = OnceLock::new();
    let roots = NATIVE_ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                // 个别坏证书不应让整条线路不可用。
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(
                    "no native root certificates found; self-signed nodes need skip-cert-verify"
                        .into(),
                );
            }
            Ok(Arc::new(roots))
        })
        .as_ref()
        .map_err(|err| NetError::Config(err.clone()))?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| NetError::Config(format!("tls protocol versions: {err}")))?
        .with_root_certificates(Arc::clone(roots))
        .with_no_client_auth())
}

/// 把目标编码成 SOCKS5 风格地址（`ATYP + addr + port(BE)`）。
pub fn encode_target(target: &Target) -> NetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match target {
        Target::Ip(std::net::SocketAddr::V4(addr)) => {
            out.push(0x01);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(std::net::SocketAddr::V6(addr)) => {
            out.push(0x04);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(NetError::InvalidTarget(format!(
                    "anytls domain length {} is out of range",
                    bytes.len()
                )));
            }
            out.push(0x03);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use znet_core::Endpoint;

    #[tokio::test]
    async fn cancelling_tls_setup_closes_the_underlying_transport() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let transport = Arc::new(znet_transport::MockTransport::new());
            let endpoint = Endpoint::loopback(8443);
            let mut listener = transport.listen(endpoint).await.unwrap();
            let client = AnyTlsClient::new(transport, endpoint, "secret");
            let setup = tokio::spawn(async move {
                client
                    .connect(&Target::Ip("192.0.2.1:443".parse().unwrap()))
                    .await
            });
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut hello = [0; 4096];
            assert_ne!(peer.read(&mut hello).await.unwrap(), 0);
            setup.abort();
            assert!(matches!(setup.await, Err(err) if err.is_cancelled()));
            while peer.read(&mut hello).await.unwrap() != 0 {}
        })
        .await
        .unwrap();
    }

    #[test]
    fn ipv4_target_uses_atyp_one() {
        let target = Target::Ip(SocketAddr::from((Ipv4Addr::new(1, 2, 3, 4), 443)));
        assert_eq!(
            encode_target(&target).unwrap(),
            vec![0x01, 1, 2, 3, 4, 0x01, 0xBB]
        );
    }

    #[test]
    fn ipv6_target_uses_atyp_four() {
        let target = Target::Ip(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53));
        let encoded = encode_target(&target).unwrap();
        assert_eq!(encoded[0], 0x04);
        assert_eq!(encoded.len(), 1 + 16 + 2);
        assert_eq!(&encoded[17..], &53u16.to_be_bytes());
    }

    #[test]
    fn domain_target_keeps_the_name_not_an_ip() {
        let target = Target::domain("intranet.corp.example", 443).unwrap();
        let encoded = encode_target(&target).unwrap();
        assert_eq!(encoded[0], 0x03);
        assert_eq!(encoded[1] as usize, "intranet.corp.example".len());
        assert_eq!(
            &encoded[2..2 + "intranet.corp.example".len()],
            b"intranet.corp.example"
        );
    }

    #[test]
    fn empty_or_oversize_domain_is_rejected() {
        let empty = Target::Domain {
            host: String::new(),
            port: 1,
        };
        assert!(encode_target(&empty).is_err());
        let long = Target::Domain {
            host: "a".repeat(256),
            port: 1,
        };
        assert!(encode_target(&long).is_err());
    }

    #[test]
    fn outbound_configuration_is_honoured() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut outbound = AnyTlsOutbound::new("node", Endpoint::loopback(8443), "secret");
        outbound.sni = Some("node.example".into());
        outbound.skip_cert_verify = true;
        let client = AnyTlsClient::from_outbound(transport, &outbound);
        assert_eq!(client.sni(), "node.example");
        assert_eq!(client.server(), Endpoint::loopback(8443).into());
    }
}
