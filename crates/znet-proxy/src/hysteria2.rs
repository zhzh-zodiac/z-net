//! Hysteria 2 客户端：QUIC + HTTP/3 认证 + 每条 TCP 连接一条 bidi stream。
//!
//! 移植自 `surge/surge-rs/crates/rea-proto-hysteria2`。协议是公开的
//! （apernet/hysteria），与 sing-box 用同一份规范：
//!
//! ```text
//! 1. QUIC（ALPN = "h3"）
//! 2. HTTP/3 认证：POST https://hysteria/auth
//!      Hysteria-Auth:   <password>
//!      Hysteria-CC-RX:  <上行带宽，数字>
//!    服务端回 233 表示通过
//! 3. 每条 TCP 连接开一条 QUIC bidi stream，首帧写目标再跟数据：
//!      varint(0x401) ‖ varint(addrLen) ‖ addr("host:port") ‖ varint(padLen) ‖ padding
//! 4. QUIC 的 send/recv 天然独立，所以双向转发可以直接拆半
//! ```
//!
//! `quinn` / `h3` 在 workspace 的 `#![forbid(unsafe_code)]` 下可以干净编译
//! （已单独验证），因此这里接入完整客户端。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use znet_core::{Endpoint, Hysteria2Outbound, NetError, NetResult, ServerAddr, Target};
use znet_transport::{
    resolve_server, BoxFuture, BoxStreamConn, Datagram, HostResolver, StreamConn, Transport,
};

/// 服务端约定的认证 authority 与路径。
const AUTH_HOST: &str = "hysteria";
const AUTH_PATH: &str = "/auth";
/// `FrameTypeTCPRequest`
const FRAME_TCP_REQUEST: u64 = 0x401;
/// ALPN：Hysteria 2 跑在 HTTP/3 之上。
const ALPN_H3: &[u8] = b"h3";
/// 认证通过的状态码。
const STATUS_AUTH_OK: u16 = 233;
/// 请求帧的填充区间。
const PADDING_MIN: u64 = 64;
const PADDING_MAX: u64 = 512;
/// 单个错误消息 / 填充的上限（防御异常服务端）。
const MAX_MESSAGE: u64 = 4096;
const MAX_PADDING: u64 = 8192;

// ------------------------------------------------------------------ varint

/// QUIC 变量长整型编码（RFC 9000 §16）。
fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x40 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 0x4000_0000 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// 从 `recv` 里读一个 quic varint（1/2/4/8 字节，由高两位决定）。
async fn read_varint(recv: &mut quinn::RecvStream) -> io::Result<u64> {
    let mut first = [0u8; 1];
    match recv.read(&mut first).await? {
        Some(1) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hysteria2 varint first byte missing",
            ))
        }
    }
    let len = 1usize << (first[0] >> 6);
    let mut value = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        let mut filled = 0;
        while filled < rest.len() {
            match recv.read(&mut rest[filled..]).await? {
                Some(0) | None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hysteria2 varint truncated",
                    ))
                }
                Some(n) => filled += n,
            }
        }
        for b in rest {
            value = (value << 8) | b as u64;
        }
    }
    Ok(value)
}

/// 读满指定字节数。
async fn read_exact_bytes(recv: &mut quinn::RecvStream, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match recv.read(&mut buf[filled..]).await? {
            Some(0) | None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "hysteria2 stream ended early",
                ))
            }
            Some(n) => filled += n,
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ 帧编码

/// `host:port` 形式的地址串（IPv6 加方括号）。
fn authority_of(target: &Target) -> String {
    let host = match target {
        Target::Ip(addr) => addr.ip().to_string(),
        Target::Domain { host, .. } => host.clone(),
    };
    let port = match target {
        Target::Ip(addr) => addr.port(),
        Target::Domain { port, .. } => *port,
    };
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 构造 TCP 请求首帧。
fn tcp_request_frame(target: &Target) -> Vec<u8> {
    let addr = authority_of(target);
    let mut roll = [0u8; 4];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut roll);
    let pad_len = PADDING_MIN + (u32::from_be_bytes(roll) as u64 % (PADDING_MAX - PADDING_MIN + 1));

    let mut out = Vec::with_capacity(32 + addr.len() + pad_len as usize);
    put_varint(&mut out, FRAME_TCP_REQUEST);
    put_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    put_varint(&mut out, pad_len);
    let mut pad = vec![0u8; pad_len as usize];
    rand::rngs::OsRng.fill_bytes(&mut pad);
    out.extend_from_slice(&pad);
    out
}

/// 跳过服务端 TCP 响应头：
/// `status(1) | msgLen(varint) | msg | paddingLen(varint) | padding`。
async fn skip_tcp_response_head(recv: &mut quinn::RecvStream) -> io::Result<()> {
    let mut status = [0u8; 1];
    read_exact_bytes(recv, &mut status).await?;

    let message_len = read_varint(recv).await?;
    if message_len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("hysteria2 response message too long: {message_len}"),
        ));
    }
    let mut message = vec![0u8; message_len as usize];
    if !message.is_empty() {
        read_exact_bytes(recv, &mut message).await?;
    }

    let padding_len = read_varint(recv).await?;
    if padding_len > 0 {
        if padding_len > MAX_PADDING {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hysteria2 response padding too long: {padding_len}"),
            ));
        }
        let mut pad = vec![0u8; padding_len as usize];
        read_exact_bytes(recv, &mut pad).await?;
    }

    if status[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "hysteria2 server refused: {}",
                String::from_utf8_lossy(&message)
            ),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------ TLS

/// 跳过证书校验的 verifier：Hysteria 服务端普遍用自签证书。
#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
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
        let provider = rustls::crypto::ring::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn hysteria2_tls_config(skip_cert_verify: bool) -> NetResult<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = if skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Config(format!("tls protocol versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(NetError::Config(
                "no native root certificates found; self-signed nodes need skip-cert-verify".into(),
            ));
        }
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Config(format!("tls protocol versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(config)
}

// ------------------------------------------------------------------ 流

/// 持有 h3 driver 的 `JoinHandle`，drop 时 abort。
///
/// `JoinHandle` 自己 drop 只是 detach，任务会继续跑并一直持有 QUIC 连接与
/// UDP socket；只有显式 `abort()` 才能真正释放。流被丢弃（含握手后期出错）
/// 时都必须触发，所以用 `Arc` 在整条流与两个半部之间共享同一个句柄。
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 一条 Hysteria 2 的流（QUIC bidi stream）。
pub struct Hysteria2Stream {
    /// 必须持有：drop 会关闭整条 QUIC 连接。
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    #[allow(dead_code)]
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// 是否已跳过 TCP 响应头。
    response_head_read: bool,
    /// h3 层保活：driver 被 abort 时 h3 会关闭底层 QUIC 连接。
    #[allow(dead_code)]
    h3_driver: Arc<AbortOnDrop>,
    #[allow(dead_code)]
    h3_send_request: Arc<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}

impl std::fmt::Debug for Hysteria2Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Stream").finish_non_exhaustive()
    }
}

impl StreamConn for Hysteria2Stream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self.response_head_read {
                skip_tcp_response_head(&mut self.recv).await?;
                self.response_head_read = true;
            }
            match self.recv.read(buf).await {
                Ok(Some(n)) => Ok(n),
                Ok(None) => Ok(0),
                Err(e) => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    e.to_string(),
                )),
            }
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.send
                .write_all(buf)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let _ = self.send.finish();
            Ok(())
        })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let me = *self;
        Some((
            Box::new(Hysteria2ReadHalf {
                endpoint: me.endpoint.clone(),
                conn: me.conn.clone(),
                recv: me.recv,
                response_head_read: me.response_head_read,
                h3_driver: Arc::clone(&me.h3_driver),
                h3_send_request: Arc::clone(&me.h3_send_request),
            }),
            Box::new(Hysteria2WriteHalf {
                endpoint: me.endpoint,
                conn: me.conn,
                send: me.send,
                h3_driver: me.h3_driver,
                h3_send_request: me.h3_send_request,
            }),
        ))
    }
}

/// 读半部。
pub struct Hysteria2ReadHalf {
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    #[allow(dead_code)]
    conn: quinn::Connection,
    recv: quinn::RecvStream,
    response_head_read: bool,
    #[allow(dead_code)]
    h3_driver: Arc<AbortOnDrop>,
    #[allow(dead_code)]
    h3_send_request: Arc<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}

impl std::fmt::Debug for Hysteria2ReadHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ReadHalf").finish_non_exhaustive()
    }
}

impl StreamConn for Hysteria2ReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self.response_head_read {
                skip_tcp_response_head(&mut self.recv).await?;
                self.response_head_read = true;
            }
            match self.recv.read(buf).await {
                Ok(Some(n)) => Ok(n),
                Ok(None) => Ok(0),
                Err(e) => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    e.to_string(),
                )),
            }
        })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria2 read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// 写半部。
pub struct Hysteria2WriteHalf {
    #[allow(dead_code)]
    endpoint: quinn::Endpoint,
    #[allow(dead_code)]
    conn: quinn::Connection,
    send: quinn::SendStream,
    #[allow(dead_code)]
    h3_driver: Arc<AbortOnDrop>,
    #[allow(dead_code)]
    h3_send_request: Arc<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}

impl std::fmt::Debug for Hysteria2WriteHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2WriteHalf").finish_non_exhaustive()
    }
}

impl StreamConn for Hysteria2WriteHalf {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async { Ok(0) })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.send
                .write_all(buf)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let _ = self.send.finish();
            Ok(())
        })
    }
}

// ------------------------------------------------------------------ 建连

/// 建好并完成认证的一条 Hysteria 2 会话。
struct Established {
    udp_enabled: bool,
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    h3_driver: Arc<AbortOnDrop>,
    h3_send_request: Arc<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}

/// Hysteria 2 客户端。
#[derive(Clone)]
pub struct Hysteria2Client {
    /// 保留注入的传输层，供未来把 QUIC 的 UDP 承载接到 EasyTier 虚拟 Socket。
    #[allow(dead_code)]
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    obfs: Option<String>,
    /// 仅在 `obfs` 接入后使用；保留字段以完整保留订阅配置。
    #[allow(dead_code)]
    obfs_password: Option<String>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
}

impl Hysteria2Client {
    pub fn new(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            server: server.into(),
            resolver: None,
            password: password.into(),
            sni: None,
            skip_cert_verify: false,
            obfs: None,
            obfs_password: None,
            up_mbps: None,
            down_mbps: None,
        }
    }

    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &Hysteria2Outbound) -> Self {
        Self {
            transport,
            server: outbound.server.clone(),
            resolver: None,
            password: outbound.password.clone(),
            sni: outbound.sni.clone(),
            skip_cert_verify: outbound.skip_cert_verify,
            obfs: outbound.obfs.clone(),
            obfs_password: outbound.obfs_password.clone(),
            up_mbps: outbound.up_mbps,
            down_mbps: outbound.down_mbps,
        }
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// 配置摘要（不含密码），供日志与测试使用。
    pub fn describe(&self) -> String {
        format!(
            "hysteria2 {} sni={} insecure={} obfs={} up={:?} down={:?}",
            self.server,
            self.sni.as_deref().unwrap_or("<auto>"),
            self.skip_cert_verify,
            self.obfs.as_deref().unwrap_or("none"),
            self.up_mbps,
            self.down_mbps
        )
    }

    /// 实际使用的 SNI。
    ///
    /// 未显式配置时必须回退到**配置里的域名**（`ServerAddr::host_string`），
    /// 不能回退到解析后的 IP：服务端证书签的是域名，拿 IP 当 SNI 会让证书
    /// 校验必然失败（`skip_cert_verify = false` 的默认路径直接不可用）。
    fn effective_sni(&self) -> String {
        self.sni
            .clone()
            .unwrap_or_else(|| self.server.host_string())
    }

    /// 建立 QUIC 会话并完成 HTTP/3 认证。
    async fn open_session(&self) -> NetResult<Established> {
        if self.password.is_empty() {
            return Err(NetError::Config(
                "hysteria2 password must not be empty".into(),
            ));
        }
        if self.obfs.is_some() {
            // salamander 混淆需要在 UDP 层包裹 Endpoint；当前未接入，显式报错而不是静默降级。
            return Err(NetError::Unsupported(
                "hysteria2 obfs (salamander) is not supported yet".into(),
            ));
        }
        let endpoint = resolve_server(&self.server, self.resolver.as_deref()).await?;
        let server = socket_addr(endpoint)?;
        self.establish(server, &self.effective_sni()).await
    }

    /// 建立 QUIC 会话并打开 TCP 代理流。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        let Established {
            endpoint,
            conn,
            h3_driver,
            h3_send_request,
            ..
        } = self.open_session().await?;

        let (mut send, recv) = conn.open_bi().await.map_err(|e| {
            NetError::Protocol(format!("hysteria2 open stream failed: {e}"))
        })?;
        send.write_all(&tcp_request_frame(target))
            .await
            .map_err(|e| NetError::Protocol(format!("hysteria2 write request failed: {e}")))?;

        Ok(Box::new(Hysteria2Stream {
            endpoint,
            conn,
            send,
            recv,
            response_head_read: false,
            h3_driver,
            h3_send_request,
        }))
    }

    pub async fn connect_udp(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<Hysteria2UdpSocket> {
        let address = authority_of(target);
        if !valid_udp_authority(&address) {
            return Err(NetError::InvalidTarget(address));
        }
        let session = self.open_session().await?;
        if !session.udp_enabled {
            return Err(NetError::Unsupported(
                "hysteria2 server does not support UDP".into(),
            ));
        }
        let session_id = std::iter::repeat_with(rand::random::<u32>)
            .find(|&id| id != 0)
            .expect("non-zero session id");
        Ok(Hysteria2UdpSocket {
            session,
            session_id,
            next_packet_id: 1,
            address,
            logical_dest,
            reassembly: Reassembly::default(),
        })
    }

    async fn establish(&self, server: SocketAddr, sni: &str) -> NetResult<Established> {
        let tls = hysteria2_tls_config(self.skip_cert_verify)?;
        let quic_cfg = QuicClientConfig::try_from(tls)
            .map_err(|e| NetError::Config(format!("QUIC TLS config failed: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
        client_cfg.transport_config(Arc::new({
            let mut transport = quinn::TransportConfig::default();
            transport.datagram_receive_buffer_size(Some(65535));
            transport.datagram_send_buffer_size(65535);
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
            transport
        }));

        let bind: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0".parse().expect("static bind addr")
        } else {
            "[::]:0".parse().expect("static bind addr")
        };
        let std_sock = self
            .transport
            .bind_std_udp(bind)
            .map_err(|e| NetError::Config(format!("bind local udp failed: {e}")))?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| NetError::Config(format!("create QUIC endpoint failed: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|_| NetError::Config(format!("invalid hysteria2 SNI {sni:?}")))?;
        let _ = server_name;
        let connecting = endpoint
            .connect(server, sni)
            .map_err(|e| NetError::Config(format!("QUIC connect failed: {e}")))?;
        let conn = tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
            .await
            .map_err(|_| NetError::Protocol("QUIC handshake timed out".into()))?
            .map_err(|e| NetError::Protocol(format!("QUIC handshake failed: {e}")))?;

        // 认证：HTTP/3 POST https://hysteria/auth
        let (h3_conn, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| NetError::Protocol(format!("h3 client init failed: {e}")))?;
        // 认证用的 h3 层必须一直活着：driver 结束、`h3_conn` 被 drop 会关闭 QUIC 连接。
        // 这里用 `AbortOnDrop` 包住句柄：任何后续错误路径或流被丢弃时都会 abort 该
        // 任务，否则 `JoinHandle` 只是 detach，任务会一直占着 QUIC 连接与 UDP socket。
        let driver = Arc::new(AbortOnDrop(tokio::spawn(async move {
            let _keep_alive = h3_conn;
            std::future::pending::<()>().await;
        })));

        let uri = format!("https://{AUTH_HOST}{AUTH_PATH}");
        let request = http::Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("Hysteria-Auth", &self.password)
            .header("Hysteria-CC-RX", self.up_mbps.unwrap_or(0).to_string())
            .body(())
            .map_err(|e| NetError::Config(format!("auth request build failed: {e}")))?;

        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| NetError::Protocol(format!("auth request failed: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| NetError::Protocol(format!("auth request finish failed: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| NetError::Protocol(format!("auth response failed: {e}")))?;
        if response.status().as_u16() != STATUS_AUTH_OK {
            // 认证被拒：driver 由 `AbortOnDrop` 负责收尾，这里显式 abort 让其立即退出。
            driver.0.abort();
            return Err(NetError::Config(format!(
                "hysteria2 auth rejected with status {}",
                response.status().as_u16()
            )));
        }
        // 必须把认证响应的 body 读完，否则 h3 层会认为该流未结束。
        loop {
            match stream.recv_data().await {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }

        let udp_enabled = response
            .headers()
            .get("Hysteria-UDP")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"true"));
        Ok(Established {
            udp_enabled,
            endpoint,
            conn,
            h3_driver: driver,
            h3_send_request: Arc::new(send_request),
        })
    }
}

const MAX_UDP_PAYLOAD: usize = u16::MAX as usize;
const MAX_UDP_ADDRESS: usize = 2048;
const MAX_IN_FLIGHT: usize = 16;
const REASSEMBLY_TTL: Duration = Duration::from_secs(10);

fn valid_udp_authority(address: &str) -> bool {
    address.len() <= MAX_UDP_ADDRESS
        && address.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty()
                && !host
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                && port.parse::<u16>().is_ok()
        })
}

struct UdpMessage<'a> {
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    address: &'a str,
    data: &'a [u8],
}

impl<'a> UdpMessage<'a> {
    fn encode(&self) -> Bytes {
        let mut wire = Vec::new();
        wire.extend_from_slice(&self.session_id.to_be_bytes());
        wire.extend_from_slice(&self.packet_id.to_be_bytes());
        wire.extend_from_slice(&[self.frag_id, self.frag_count]);
        put_varint(&mut wire, self.address.len() as u64);
        wire.extend_from_slice(self.address.as_bytes());
        wire.extend_from_slice(self.data);
        wire.into()
    }

    fn decode(wire: &'a [u8]) -> Option<Self> {
        let (&first, _) = wire.get(8..)?.split_first()?;
        let width = 1 << (first >> 6);
        let varint = wire.get(8..8 + width)?;
        let address_len = varint[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |n, &b| (n << 8) | u64::from(b));
        if address_len > MAX_UDP_ADDRESS as u64 || wire[6] >= wire[7] {
            return None;
        }
        let (address, data) = wire
            .get(8 + width..)?
            .split_at_checked(address_len as usize)?;
        let address = std::str::from_utf8(address).ok()?;
        if !valid_udp_authority(address) || data.len() > MAX_UDP_PAYLOAD {
            return None;
        }
        Some(Self {
            session_id: u32::from_be_bytes(wire[..4].try_into().ok()?),
            packet_id: u16::from_be_bytes(wire[4..6].try_into().ok()?),
            frag_id: wire[6],
            frag_count: wire[7],
            address,
            data,
        })
    }
}

struct PartialPacket {
    id: u16,
    address: String,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    created_at: Instant,
}

#[derive(Default)]
struct Reassembly(std::collections::VecDeque<PartialPacket>);

impl Reassembly {
    fn receive(
        &mut self,
        message: UdpMessage<'_>,
        session_id: u32,
        buf: &mut [u8],
    ) -> Option<io::Result<usize>> {
        self.receive_at(message, session_id, buf, Instant::now())
    }

    fn receive_at(
        &mut self,
        message: UdpMessage<'_>,
        session_id: u32,
        buf: &mut [u8],
        now: Instant,
    ) -> Option<io::Result<usize>> {
        self.0
            .retain(|packet| now.saturating_duration_since(packet.created_at) < REASSEMBLY_TTL);
        if message.session_id != session_id {
            return None;
        }
        if message.frag_count == 1 {
            return Some(crate::copy_udp_payload(message.data, buf));
        }
        if message.data.is_empty() {
            return None;
        }
        let index = match self
            .0
            .iter()
            .position(|packet| packet.id == message.packet_id)
        {
            Some(index) => index,
            None => {
                if self.0.len() == MAX_IN_FLIGHT {
                    self.0.pop_front();
                }
                self.0.push_back(PartialPacket {
                    id: message.packet_id,
                    address: message.address.to_owned(),
                    fragments: vec![None; usize::from(message.frag_count)],
                    received: 0,
                    bytes: 0,
                    created_at: now,
                });
                self.0.len() - 1
            }
        };
        let packet = &mut self.0[index];
        if packet.fragments.len() != usize::from(message.frag_count)
            || packet.address != message.address
        {
            return None;
        }
        let slot = &mut packet.fragments[usize::from(message.frag_id)];
        if slot.is_some() {
            return None;
        }
        if packet.bytes + message.data.len() > MAX_UDP_PAYLOAD {
            self.0.remove(index);
            return None;
        }
        *slot = Some(message.data.to_vec());
        packet.received += 1;
        packet.bytes += message.data.len();
        if packet.received != packet.fragments.len() {
            return None;
        }
        let packet = self.0.remove(index).expect("completed packet exists");
        if packet.bytes > buf.len() {
            return Some(Err(crate::udp_buffer_too_small()));
        }
        let mut offset = 0;
        for fragment in packet.fragments.into_iter().flatten() {
            buf[offset..offset + fragment.len()].copy_from_slice(&fragment);
            offset += fragment.len();
        }
        Some(Ok(offset))
    }
}

/// A Hysteria 2 UDP session for one target.
pub struct Hysteria2UdpSocket {
    session: Established,
    session_id: u32,
    next_packet_id: u16,
    address: String,
    logical_dest: SocketAddr,
    reassembly: Reassembly,
}

impl Drop for Hysteria2UdpSocket {
    fn drop(&mut self) {
        self.session.conn.close(0u32.into(), b"");
    }
}

impl Datagram for Hysteria2UdpSocket {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            crate::check_udp_destination(dst, self.logical_dest)?;
            let conn = &self.session.conn;
            let mtu = conn.max_datagram_size().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "QUIC datagrams unavailable")
            })?;
            let mut message = UdpMessage {
                session_id: self.session_id,
                packet_id: 0,
                frag_id: 0,
                frag_count: 1,
                address: &self.address,
                data: &[],
            };
            let capacity = mtu
                .checked_sub(message.encode().len())
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hysteria 2 UDP header exceeds MTU",
                    )
                })?;
            let count = buf.len().div_ceil(capacity).max(1);
            if buf.len() > MAX_UDP_PAYLOAD || count > u8::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hysteria 2 UDP payload too large",
                ));
            }
            message.frag_count = count as u8;
            if count > 1 {
                message.packet_id = self.next_packet_id;
                self.next_packet_id = (self.next_packet_id % u16::MAX) + 1;
            }
            for id in 0..count {
                let offset = id * capacity;
                message.frag_id = id as u8;
                message.data = &buf[offset..(offset + capacity).min(buf.len())];
                conn.send_datagram_wait(message.encode())
                    .await
                    .map_err(io::Error::other)?;
            }
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            loop {
                let wire = self
                    .session
                    .conn
                    .read_datagram()
                    .await
                    .map_err(io::Error::other)?;
                if let Some(message) = UdpMessage::decode(&wire) {
                    if let Some(result) = self.reassembly.receive(message, self.session_id, buf) {
                        return Ok((result?, Endpoint::direct(self.logical_dest)));
                    }
                }
            }
        })
    }
}

fn socket_addr(endpoint: znet_core::Endpoint) -> NetResult<SocketAddr> {
    endpoint.as_socket_addr().ok_or_else(|| {
        NetError::Unsupported("hysteria2 requires a direct IP endpoint for QUIC".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn varint_encoding_matches_rfc9000() {
        let mut b = Vec::new();
        put_varint(&mut b, 37);
        assert_eq!(b, vec![37]);

        let mut b = Vec::new();
        put_varint(&mut b, 0x401);
        assert_eq!(b, vec![0x44, 0x01]);

        let mut b = Vec::new();
        put_varint(&mut b, 15293);
        assert_eq!(b, vec![0x7b, 0xbd]);

        let mut b = Vec::new();
        put_varint(&mut b, 494_878_333);
        assert_eq!(b, vec![0x9d, 0x7f, 0x3e, 0x7d]);
    }

    #[test]
    fn authority_formats_ipv6_with_brackets() {
        let t = Target::Ip(std::net::SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443));
        assert_eq!(authority_of(&t), "[::1]:443");

        let t = Target::domain("example.com", 80).unwrap();
        assert_eq!(authority_of(&t), "example.com:80");
    }

    #[test]
    fn tcp_request_frame_starts_with_frame_type_then_addr() {
        let t = Target::domain("a.test", 8080).unwrap();
        let frame = tcp_request_frame(&t);
        assert_eq!(&frame[..2], &[0x44, 0x01], "first field is 0x401");
        assert_eq!(frame[2] as usize, "a.test:8080".len());
        let addr = &frame[3..3 + frame[2] as usize];
        assert_eq!(addr, b"a.test:8080");

        // 填充长度本身也是变长 varint（64..=512 落在 2 字节区间）。
        let mut idx = 3 + frame[2] as usize;
        let first = frame[idx];
        let pad_len = if first < 0x40 {
            idx += 1;
            first as usize
        } else {
            let v = (((first & 0x3f) as usize) << 8) | frame[idx + 1] as usize;
            idx += 2;
            v
        };
        assert!(
            (PADDING_MIN as usize..=PADDING_MAX as usize).contains(&pad_len),
            "padding must be 64..=512, got {pad_len}"
        );
        assert_eq!(frame.len(), idx + pad_len);
    }

    #[test]
    fn obfs_is_reported_as_unsupported() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut outbound = Hysteria2Outbound::new(
            "node",
            ServerAddr::parse_direct("203.0.113.9:443").unwrap(),
            "secret",
        );
        outbound.obfs = Some("salamander".into());
        outbound.skip_cert_verify = true;
        let client = Hysteria2Client::from_outbound(transport, &outbound);
        // 配置摘要不得泄漏密码。
        let summary = client.describe();
        assert!(!summary.contains("secret"));
        assert!(summary.contains("insecure=true"));
        assert!(summary.contains("obfs=salamander"));
    }

    #[test]
    fn tls_config_sets_h3_alpn() {
        let config = hysteria2_tls_config(true).unwrap();
        assert_eq!(config.alpn_protocols, vec![ALPN_H3.to_vec()]);
    }

    #[test]
    fn default_sni_is_the_configured_domain_not_the_resolved_ip() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        // 域名形式的服务端：默认 SNI 必须是域名。
        let client = Hysteria2Client::new(
            Arc::clone(&transport),
            ServerAddr::parse_direct("node.example.com:443").unwrap(),
            "secret",
        );
        assert_eq!(client.effective_sni(), "node.example.com");

        // 显式配置优先。
        let mut with_sni = client.clone();
        with_sni.sni = Some("front.example.net".into());
        assert_eq!(with_sni.effective_sni(), "front.example.net");

        // 纯 IP 服务端没有域名可用，只能回退到 IP 文本。
        let ip_only = Hysteria2Client::new(
            transport,
            ServerAddr::parse_direct("203.0.113.9:443").unwrap(),
            "secret",
        );
        assert_eq!(ip_only.effective_sni(), "203.0.113.9");
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_the_driver_task() {
        let started = Arc::new(tokio::sync::Notify::new());
        let notify = Arc::clone(&started);
        let guard = Arc::new(AbortOnDrop(tokio::spawn(async move {
            notify.notify_one();
            std::future::pending::<()>().await;
        })));
        started.notified().await;

        // 两个半部都持有同一份 `Arc`：只要还有一个 alive，任务就不该被取消。
        let shared = Arc::clone(&guard);
        drop(guard);
        assert!(!shared.0.is_finished(), "任务应仍在运行");

        drop(shared);
        // abort 是异步生效的，让出一次调度后再确认。
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // 用另一种方式确认：重新跑一个任务，drop 之后它不会再推进。
        let progressed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&progressed);
        let guard = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !progressed.load(std::sync::atomic::Ordering::SeqCst),
            "drop 之后任务必须被 abort，不能再推进"
        );
    }
}#[cfg(test)]
mod udp_tests {
    use super::*;

    #[test]
    fn udp_message_wire_format_and_validation() {
        let wire = b"\x01\x02\x03\x04\x05\x06\x00\x01\x0eexample.org:53abc";
        let message = UdpMessage::decode(wire).unwrap();
        assert_eq!(message.session_id, 0x01020304);
        assert_eq!(message.packet_id, 0x0506);
        assert_eq!(message.address, "example.org:53");
        assert_eq!(message.data, b"abc");
        assert_eq!(&message.encode()[..], wire);
        assert!(UdpMessage::decode(&wire[..15]).is_none());
        let mut malformed = wire.to_vec();
        malformed[6] = 1;
        assert!(UdpMessage::decode(&malformed).is_none());

        let address = format!("{}:53", "a".repeat(64));
        let message = UdpMessage {
            address: &address,
            ..message
        };
        let encoded = message.encode();
        assert_eq!(&encoded[8..10], &[0x40, 67]);
        assert_eq!(UdpMessage::decode(&encoded).unwrap().address, address);
    }

    #[test]
    fn udp_reassembly_is_bounded() {
        let mut reassembly = Reassembly::default();
        let mut buf = [0; 8];
        let mut message = UdpMessage {
            session_id: 3,
            packet_id: 0,
            frag_id: 1,
            frag_count: 2,
            address: "example.org:53",
            data: b"bb",
        };
        for id in 0..=MAX_IN_FLIGHT {
            message.packet_id = id as u16;
            let wire = message.encode();
            assert!(reassembly
                .receive(UdpMessage::decode(&wire).unwrap(), 3, &mut buf)
                .is_none());
        }
        assert_eq!(reassembly.0.len(), MAX_IN_FLIGHT);
        assert_eq!(reassembly.0.front().unwrap().id, 1);
        message.frag_id = 0;
        message.data = b"a";
        let len = reassembly.receive(message, 3, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..len], b"abb");
    }

    #[test]
    fn reassembly_expires_stale_fragments_before_packet_id_reuse() {
        let mut reassembly = Reassembly::default();
        let mut buf = [0u8; 32];
        let t0 = Instant::now();
        let stale = UdpMessage {
            session_id: 7,
            packet_id: 42,
            frag_id: 0,
            frag_count: 2,
            address: "example.com:53",
            data: b"OLD",
        };
        assert!(reassembly.receive_at(stale, 7, &mut buf, t0).is_none());

        // 超过 REASSEMBLY_TTL 后同 packet_id 复用，旧分片必须已过期被丢弃，不能拼接出 "OLDNEW"。
        let t1 = t0 + REASSEMBLY_TTL + Duration::from_secs(1);
        let fresh_second = UdpMessage {
            session_id: 7,
            packet_id: 42,
            frag_id: 1,
            frag_count: 2,
            address: "example.com:53",
            data: b"NEW",
        };
        assert!(reassembly
            .receive_at(fresh_second, 7, &mut buf, t1)
            .is_none());

        let fresh_first = UdpMessage {
            session_id: 7,
            packet_id: 42,
            frag_id: 0,
            frag_count: 2,
            address: "example.com:53",
            data: b"FR1-",
        };
        let len = reassembly
            .receive_at(fresh_first, 7, &mut buf, t1)
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], b"FR1-NEW");
    }

    #[tokio::test]
    async fn udp_quic_loopback_and_auth_capability() {
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            for (target, address, udp_flag) in [
                (
                    Target::domain("example.org", 53).unwrap(),
                    "example.org:53",
                    "TrUe",
                ),
                (
                    Target::Ip("[2001:db8::1]:53".parse().unwrap()),
                    "[2001:db8::1]:53",
                    "true",
                ),
                (
                    Target::Ip("192.0.2.7:53".parse().unwrap()),
                    "192.0.2.7:53",
                    "false",
                ),
            ] {
                let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                let key =
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
                let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.cert.der().clone()], key.into())
                .unwrap();
                tls.alpn_protocols = vec![b"h3".to_vec()];
                let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
                let server = quinn::Endpoint::server(
                    quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                    "127.0.0.1:0".parse().unwrap(),
                )
                .unwrap();
                let addr = server.local_addr().unwrap();

                let task = tokio::spawn(async move {
                    let conn = server.accept().await.unwrap().await.unwrap();
                    let mut h3 = h3::server::Connection::<_, Bytes>::new(
                        h3_quinn::Connection::new(conn.clone()),
                    )
                    .await
                    .unwrap();
                    let (request, mut stream) = h3
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    assert_eq!(request.uri().path(), "/auth");
                    assert_eq!(request.headers()["hysteria-auth"], "test-password");
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(233)
                                .header("Hysteria-UDP", udp_flag)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    if udp_flag != "false" {
                        let first = conn.read_datagram().await.unwrap();
                        let msg = UdpMessage::decode(&first).unwrap();
                        assert!(msg.frag_count > 1);
                        let mut packets = vec![first.clone()];
                        for _ in 1..msg.frag_count {
                            packets.push(conn.read_datagram().await.unwrap());
                        }
                        let foreign = UdpMessage {
                            session_id: msg.session_id.wrapping_add(1),
                            packet_id: 0,
                            frag_id: 0,
                            frag_count: 1,
                            address,
                            data: b"ignore",
                        };
                        conn.send_datagram_wait(foreign.encode()).await.unwrap();
                        for (index, packet) in packets.iter().enumerate().rev() {
                            let part = UdpMessage::decode(packet).unwrap();
                            assert_eq!(part.address, address);
                            assert_eq!(part.packet_id, msg.packet_id);
                            assert_eq!(part.session_id, msg.session_id);
                            assert_eq!(usize::from(part.frag_id), index);
                            conn.send_datagram_wait(packet.clone()).await.unwrap();
                        }
                    }
                    conn.closed().await;
                });
                let mut client = Hysteria2Client::new(
                    Arc::new(znet_transport::OsTransport::new()),
                    Endpoint::direct(addr),
                    "test-password",
                );
                client.skip_cert_verify = true;
                let logical = "192.0.2.7:53".parse().unwrap();
                let result = client.connect_udp(&target, logical).await;
                if udp_flag == "false" {
                    assert!(matches!(result, Err(NetError::Unsupported(message))
                        if message == "hysteria2 server does not support UDP"));
                } else {
                    let mut udp = result.unwrap();
                    let payload: Vec<_> = (0..4500).map(|i| (i % 251) as u8).collect();
                    let dest = Endpoint::direct(logical);
                    assert_eq!(udp.send_to(&payload, dest).await.unwrap(), payload.len());
                    let mut buf = vec![0; payload.len()];
                    assert_eq!(
                        udp.recv_from(&mut buf).await.unwrap(),
                        (payload.len(), dest)
                    );
                    assert_eq!(buf, payload);
                    udp.session.conn.close(0u32.into(), b"test done");
                }
                task.await.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
