//! VLESS v0 客户端：支持裸 TCP、TLS、WebSocket、UDP 与 `xtls-rprx-vision` 流控。
//!
//! 建连完全基于 [`Transport`]，不绑定系统 socket。
//!
//! 协议要点（VLESS v0）：
//! - 请求头：`0x00 | UUID(16B) | addons_len(1B) | addons(protobuf) | cmd(1B) | port(2B BE) | atyp(1B) | addr`
//!   - 注意端口在地址之前，且地址类型与 SOCKS5 不同：`0x01`=IPv4、`0x02`=域名、`0x03`=IPv6。
//! - 响应头：`0x00 | addons_len(1B) | addons`，在首次读响应数据时惰性消费。
//! - `xtls-rprx-vision`：仅用于 TLS 裸流 TCP；底层按单条 TLS 记录喂给 `rustls::ClientConnection`，
//!   以便服务端发送 `COMMAND_PADDING_DIRECT (0x02)` 后读侧无缝切到裸流直读，不吞后续字节。

use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rustls::pki_types::ServerName;
use znet_core::{Endpoint, NetError, NetResult, ServerAddr, Target, VlessOutbound};
use znet_transport::{
    resolve_server, BoxFuture, BoxStreamConn, Datagram, HostResolver, StreamConn, Transport,
};

use crate::ws::{upgrade, WsConfig};
use crate::{tls, PendingDatagram};

/// VLESS 协议版本号。
pub const VERSION: u8 = 0x00;

/// 命令字节：TCP / UDP。
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;

/// VLESS 地址类型（与 SOCKS5 不同：域名是 0x02，IPv6 是 0x03）。
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// XTLS-Vision 填充命令。
const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;

/// 单帧 Vision 内容上限（保留头部与填充空间）。
const VISION_MAX_CHUNK: usize = 8192 - 21;

/// 支持的 Vision flow 名称。
pub const FLOW_VISION: &str = "xtls-rprx-vision";
pub const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

/// 解析标准 UUID 字符串（允许带或不带连字符）为 16 字节。
pub fn parse_uuid(raw: &str) -> NetResult<[u8; 16]> {
    let hex: String = raw.chars().filter(|&c| c != '-').collect();
    if !hex.is_ascii() || hex.len() != 32 {
        return Err(NetError::Config(format!("invalid vless uuid {raw:?}")));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| NetError::Config(format!("invalid vless uuid {raw:?}")))?;
    }
    Ok(out)
}

/// 编码 VLESS `Addons` protobuf（`message Addons { string Flow = 1; }`）。
fn encode_addons(flow: Option<&str>) -> NetResult<Vec<u8>> {
    let Some(flow) = flow.filter(|f| !f.is_empty()) else {
        return Ok(Vec::new());
    };
    let bytes = flow.as_bytes();
    if bytes.len() > 127 {
        return Err(NetError::Config(format!("vless flow too long: {flow:?}")));
    }
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.push(0x0a); // field 1, wire type 2 (length-delimited)
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    Ok(out)
}

/// 编码 VLESS v0 请求头。
pub fn encode_request(
    uuid: &[u8; 16],
    flow: Option<&str>,
    command: u8,
    target: &Target,
) -> NetResult<Vec<u8>> {
    let addons = encode_addons(flow)?;
    let addons_len = u8::try_from(addons.len())
        .map_err(|_| NetError::Config("vless addons exceed 255 bytes".into()))?;
    let mut out = Vec::with_capacity(32 + addons.len());
    out.push(VERSION);
    out.extend_from_slice(uuid);
    out.push(addons_len);
    out.extend_from_slice(&addons);
    out.push(command);
    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        Target::Ip(addr) => match addr.ip() {
            IpAddr::V4(v4) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.octets());
            }
        },
        Target::Domain { host, .. } => {
            let len = u8::try_from(host.len()).map_err(|_| {
                NetError::InvalidTarget(format!("domain exceeds 255 bytes: {host}"))
            })?;
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(out)
}

/// 读取并校验 VLESS 响应头（`version(1B) | addons_len(1B) | addons`）。
async fn read_response_header(conn: &mut BoxStreamConn) -> io::Result<()> {
    let mut head = [0u8; 2];
    crate::util::read_exact(conn, &mut head)
        .await
        .map_err(net_to_io)?;
    if head[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected vless response version: {}", head[0]),
        ));
    }
    if head[1] > 0 {
        let mut addons = vec![0u8; usize::from(head[1])];
        crate::util::read_exact(conn, &mut addons)
            .await
            .map_err(net_to_io)?;
    }
    Ok(())
}

fn net_to_io(err: NetError) -> io::Error {
    match err {
        NetError::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

fn normalize_flow(flow: Option<&str>) -> NetResult<Option<String>> {
    let Some(raw) = flow.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case(FLOW_VISION) || raw.eq_ignore_ascii_case(FLOW_VISION_UDP443) {
        Ok(Some(FLOW_VISION.to_owned()))
    } else {
        Err(NetError::Unsupported(format!(
            "vless flow {raw:?} is not supported"
        )))
    }
}

/// VLESS 客户端。
#[derive(Clone)]
pub struct VlessClient {
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    uuid: String,
    flow: Option<String>,
    tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    ws_path: Option<String>,
    ws_host: Option<String>,
}

impl VlessClient {
    pub fn new(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        uuid: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            server: server.into(),
            resolver: None,
            uuid: uuid.into(),
            flow: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
        }
    }

    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &VlessOutbound) -> Self {
        Self {
            transport,
            server: outbound.server.clone(),
            resolver: None,
            uuid: outbound.uuid.clone(),
            flow: outbound.flow.clone(),
            tls: outbound.tls,
            sni: outbound.sni.clone(),
            skip_cert_verify: outbound.skip_cert_verify,
            alpn: outbound.alpn.clone(),
            ws_path: outbound.ws_path.clone(),
            ws_host: outbound.ws_host.clone(),
        }
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = Some(flow.into());
        self
    }

    pub fn with_tls(mut self, enabled: bool) -> Self {
        self.tls = enabled;
        self
    }

    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    pub fn with_skip_cert_verify(mut self, skip: bool) -> Self {
        self.skip_cert_verify = skip;
        self
    }

    pub fn with_alpn<I, S>(mut self, alpn: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.alpn = alpn.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_ws(mut self, path: impl Into<String>, host: impl Into<String>) -> Self {
        self.ws_path = Some(path.into());
        self.ws_host = Some(host.into());
        self
    }

    fn effective_sni(&self) -> String {
        self.sni
            .clone()
            .unwrap_or_else(|| self.server.host_string())
    }

    /// 打开底层承载流（TCP / TLS / WebSocket），用于普通 VLESS 与 UDP。
    async fn open_plain_carrier(&self) -> NetResult<BoxStreamConn> {
        let sni = self.effective_sni();
        let mut conn = if self.tls {
            let tls_stream = tls::open_tls(
                Arc::clone(&self.transport),
                &self.server,
                self.resolver.clone(),
                &sni,
                self.skip_cert_verify,
                &self.alpn,
            )
            .await?;
            tls::boxed(tls_stream)
        } else {
            self.transport
                .dial(resolve_server(&self.server, self.resolver.as_deref()).await?)
                .await?
        };

        if let Some(path) = &self.ws_path {
            let host = self.ws_host.clone().unwrap_or_else(|| sni.clone());
            conn = upgrade(conn, &WsConfig::new(host, path.clone())).await?;
        }
        Ok(conn)
    }

    /// 建立一条 VLESS TCP 代理流。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        let uuid = parse_uuid(&self.uuid)?;
        let flow = normalize_flow(self.flow.as_deref())?;

        if let Some(vision_flow) = flow {
            if !self.tls || self.ws_path.is_some() {
                return Err(NetError::Config(
                    "xtls-rprx-vision requires raw TLS transport (without WebSocket)".into(),
                ));
            }
            return self.connect_vision(uuid, &vision_flow, target).await;
        }

        let mut conn = self.open_plain_carrier().await?;
        let header = encode_request(&uuid, None, CMD_TCP, target)?;
        conn.write_all(&header).await.map_err(NetError::Io)?;
        Ok(Box::new(VlessPlainStream {
            inner: conn,
            response_read: false,
        }))
    }

    /// 建立一条 VLESS UDP 会话（UDP 不走 Vision 流控）。
    pub async fn connect_udp(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<VlessUdpSocket> {
        let uuid = parse_uuid(&self.uuid)?;
        let mut conn = self.open_plain_carrier().await?;
        let header = encode_request(&uuid, None, CMD_UDP, target)?;
        conn.write_all(&header).await.map_err(NetError::Io)?;
        let (read, write) = conn.split_conn().ok_or_else(|| {
            NetError::Unsupported("VLESS UDP requires a splittable stream".into())
        })?;
        Ok(VlessUdpSocket {
            read: Some(read),
            response_read: false,
            pending: None,
            write: Some(write),
            logical_dest,
        })
    }

    /// 建立 `xtls-rprx-vision` 流：手写 `rustls::ClientConnection` 握手，支持读侧无缝切换直通。
    async fn connect_vision(
        &self,
        uuid: [u8; 16],
        flow: &str,
        target: &Target,
    ) -> NetResult<BoxStreamConn> {
        let raw = self
            .transport
            .dial(resolve_server(&self.server, self.resolver.as_deref()).await?)
            .await?;
        let (mut raw_read, mut raw_write) = raw.split_conn().ok_or_else(|| {
            NetError::Unsupported("VLESS Vision requires a splittable transport".into())
        })?;

        let sni = self.effective_sni();
        let config = tls::async_client_config(self.skip_cert_verify, &self.alpn).await?;
        let server_name = ServerName::try_from(sni.clone())
            .map_err(|_| NetError::Config(format!("invalid TLS SNI {sni:?}")))?;
        let mut tls_conn = rustls::ClientConnection::new(config, server_name)
            .map_err(|e| NetError::Config(format!("TLS client init failed: {e}")))?;

        let mut raw_read_buf = Vec::new();
        // 逐条 TLS 记录完成握手，确保不会多读应用层之后的裸字节。
        while tls_conn.is_handshaking() {
            flush_tls_writes(&mut tls_conn, &mut raw_write)
                .await
                .map_err(|e| NetError::Protocol(format!("TLS handshake write failed: {e}")))?;
            if tls_conn.wants_read()
                && !read_one_tls_record(&mut raw_read, &mut raw_read_buf, &mut tls_conn)
                    .await
                    .map_err(|e| NetError::Protocol(format!("TLS handshake failed: {e}")))?
            {
                return Err(NetError::Protocol("EOF during Vision TLS handshake".into()));
            }
        }
        flush_tls_writes(&mut tls_conn, &mut raw_write)
            .await
            .map_err(|e| NetError::Protocol(format!("TLS handshake finish failed: {e}")))?;

        // 立即发送 VLESS 请求头，让服务端尽早建连目标（兼容服务端先说话的协议）。
        let header = encode_request(&uuid, Some(flow), CMD_TCP, target)?;
        tls_conn
            .writer()
            .write_all(&header)
            .map_err(NetError::Io)?;
        flush_tls_writes(&mut tls_conn, &mut raw_write)
            .await
            .map_err(NetError::Io)?;

        // 把握手阶段可能顺带收到的明文先排出来。
        let mut tls_plain_buf = Vec::new();
        drain_tls_plaintext(&mut tls_conn, &mut tls_plain_buf)?;

        let shared_tls = Arc::new(Mutex::new(tls_conn));
        let reader = VisionReadHalf {
            tls: Arc::clone(&shared_tls),
            raw_read,
            raw_read_buf,
            tls_plain_buf,
            uuid,
            response_read: false,
            read_direct: false,
            unpadder: VisionUnpadder::new(),
        };
        let writer = VisionWriteHalf {
            tls: shared_tls,
            raw_write,
            uuid,
            padder: VisionPadder::new(),
        };
        Ok(Box::new(VisionStream { reader, writer }))
    }
}

// ------------------------------------------------------------------ 普通 VLESS TCP 流

struct VlessPlainStream {
    inner: BoxStreamConn,
    response_read: bool,
}

impl StreamConn for VlessPlainStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self.response_read {
                read_response_header(&mut self.inner).await?;
                self.response_read = true;
            }
            self.inner.read(buf).await
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        self.inner.write_all(buf)
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        self.inner.shutdown()
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let response_read = self.response_read;
        let (read, write) = self.inner.split_conn()?;
        Some((
            Box::new(VlessPlainReadHalf {
                inner: read,
                response_read,
            }),
            write,
        ))
    }
}

struct VlessPlainReadHalf {
    inner: BoxStreamConn,
    response_read: bool,
}

impl StreamConn for VlessPlainReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self.response_read {
                read_response_header(&mut self.inner).await?;
                self.response_read = true;
            }
            self.inner.read(buf).await
        })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vless read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

// ------------------------------------------------------------------ VLESS UDP

fn encode_udp_packet(payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "VLESS UDP payload too large"))?;
    let mut wire = Vec::with_capacity(2 + payload.len());
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(payload);
    Ok(wire)
}

async fn read_udp_packet(read: &mut BoxStreamConn, response_read: &mut bool) -> io::Result<Vec<u8>> {
    if !*response_read {
        read_response_header(read).await?;
        *response_read = true;
    }
    let mut len_buf = [0u8; 2];
    crate::util::read_exact(read, &mut len_buf)
        .await
        .map_err(net_to_io)?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut payload = vec![0u8; len];
    if len > 0 {
        crate::util::read_exact(read, &mut payload)
            .await
            .map_err(net_to_io)?;
    }
    Ok(payload)
}

/// 一条针对单个目标的 VLESS UDP 会话。
pub struct VlessUdpSocket {
    read: Option<BoxStreamConn>,
    response_read: bool,
    pending: Option<PendingDatagram<(BoxStreamConn, bool)>>,
    write: Option<BoxStreamConn>,
    logical_dest: SocketAddr,
}

impl Datagram for VlessUdpSocket {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            crate::check_udp_destination(dst, self.logical_dest)?;
            let wire = encode_udp_packet(buf)?;
            let mut write = self.write.take().ok_or_else(crate::udp_stream_closed)?;
            write.write_all(&wire).await?;
            self.write = Some(write);
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            if self.pending.is_none() {
                let mut read = self.read.take().ok_or_else(crate::udp_stream_closed)?;
                let mut response_read = self.response_read;
                self.pending = Some(Box::pin(async move {
                    let result = read_udp_packet(&mut read, &mut response_read).await;
                    ((read, response_read), result)
                }));
            }
            let ((read, response_read), result) =
                self.pending.as_mut().expect("pending receive").await;
            self.pending = None;
            self.read = Some(read);
            self.response_read = response_read;
            let payload = result?;
            let n = crate::copy_udp_payload(&payload, buf)?;
            Ok((n, Endpoint::direct(self.logical_dest)))
        })
    }
}

// ------------------------------------------------------------------ XTLS-Vision 流

/// 把 `tls_conn` 待发送的密文全部写到 `raw_write`。
async fn flush_tls_writes(
    tls_conn: &mut rustls::ClientConnection,
    raw_write: &mut BoxStreamConn,
) -> io::Result<()> {
    let mut out = Vec::new();
    while tls_conn.wants_write() {
        tls_conn.write_tls(&mut out)?;
    }
    if !out.is_empty() {
        raw_write.write_all(&out).await?;
    }
    Ok(())
}

/// 从 `raw_read` 精确读取**一条**完整 TLS 记录并喂给 `tls_conn`。
///
/// 返回 `Ok(false)` 表示对端 EOF；返回 `Ok(true)` 表示处理了一条 TLS 记录。
/// 绝不把下一条记录或 `COMMAND_PADDING_DIRECT` 之后的裸字节提前喂给 `rustls`。
async fn read_one_tls_record(
    raw_read: &mut BoxStreamConn,
    raw_read_buf: &mut Vec<u8>,
    tls_conn: &mut rustls::ClientConnection,
) -> io::Result<bool> {
    if !fill_raw_at_least(raw_read, raw_read_buf, 5).await? {
        return Ok(false);
    }
    let payload_len = usize::from(u16::from_be_bytes([raw_read_buf[3], raw_read_buf[4]]));
    let record_len = 5 + payload_len;
    if !fill_raw_at_least(raw_read, raw_read_buf, record_len).await? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated outer TLS record",
        ));
    }
    let mut slice = &raw_read_buf[..record_len];
    while !slice.is_empty() {
        let n = tls_conn.read_tls(&mut slice)?;
        if n == 0 {
            break;
        }
    }
    raw_read_buf.drain(..record_len);
    tls_conn
        .process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}")))?;
    Ok(true)
}

/// 从 `raw_read` 读取数据直到 `buf.len() >= needed`；遇到干净 EOF（buf 为空）返回 `Ok(false)`。
async fn fill_raw_at_least(
    raw_read: &mut BoxStreamConn,
    buf: &mut Vec<u8>,
    needed: usize,
) -> io::Result<bool> {
    let mut tmp = [0u8; 16 * 1024];
    while buf.len() < needed {
        let n = raw_read.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF on outer stream",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(true)
}

fn drain_tls_plaintext(
    tls_conn: &mut rustls::ClientConnection,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let mut tmp = [0u8; 16 * 1024];
    loop {
        match tls_conn.reader().read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Vision 写侧填充状态机。
struct VisionPadder {
    within_padding: bool,
    uuid_sent: bool,
    packets_to_filter: usize,
    is_tls_handshake: bool,
}

impl VisionPadder {
    fn new() -> Self {
        Self {
            within_padding: true,
            uuid_sent: false,
            packets_to_filter: 8,
            is_tls_handshake: false,
        }
    }

    fn is_tls_client_hello(data: &[u8]) -> bool {
        data.len() >= 6
            && data[0] == 0x16
            && data[1] == 0x03
            && data[2] <= 0x03
            && data[5] == 0x01
    }

    fn is_tls_app_data(data: &[u8]) -> bool {
        data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03
    }

    /// 对一段上层写数据进行 Vision 填充；若已退出填充阶段则直接透传。
    fn encode(&mut self, uuid: &[u8; 16], data: &[u8]) -> Vec<u8> {
        if !self.within_padding {
            return data.to_vec();
        }
        if self.packets_to_filter > 0 {
            self.packets_to_filter -= 1;
            if Self::is_tls_client_hello(data) {
                self.is_tls_handshake = true;
            }
        }
        // 遇到非 TLS 流量、内层 TLS 应用数据或过滤包数耗尽时，发出 END 结束填充并继续走外层 TLS。
        let end_padding = !self.is_tls_handshake
            || Self::is_tls_app_data(data)
            || self.packets_to_filter == 0;
        if end_padding {
            self.within_padding = false;
        }

        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(VISION_MAX_CHUNK).collect()
        };
        let last_idx = chunks.len().saturating_sub(1);
        let mut rng = rand::thread_rng();

        for (i, chunk) in chunks.into_iter().enumerate() {
            let cmd = if i == last_idx && end_padding {
                VISION_CMD_END
            } else {
                VISION_CMD_CONTINUE
            };
            let pad_len: usize = if chunk.len() < 900 && self.is_tls_handshake {
                let base = 900 - chunk.len();
                let extra = (rng.next_u32() as usize) % 500;
                (base + extra).min(u16::MAX as usize)
            } else {
                (rng.next_u32() as usize) % 256
            };
            if !self.uuid_sent {
                out.extend_from_slice(uuid);
                self.uuid_sent = true;
            }
            out.push(cmd);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(&(pad_len as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            if pad_len > 0 {
                let start = out.len();
                out.resize(start + pad_len, 0);
                rng.fill_bytes(&mut out[start..]);
            }
        }
        out
    }
}

/// Vision 读侧解包状态机。
#[derive(Debug)]
enum UnpadState {
    /// 等待首包 16 字节 UUID（若不匹配则说明对端未填充，直接退回裸流）。
    ExpectUuid,
    /// 等待 5 字节 Vision 帧头 `[cmd, content_len(2), padding_len(2)]`。
    ExpectHeader,
    /// 正在消费帧内容与尾部随机填充。
    InFrame {
        cmd: u8,
        content_left: usize,
        padding_left: usize,
    },
    /// 填充已结束，后续字节直接透传。
    Done,
}

#[derive(Debug, PartialEq, Eq)]
enum FeedResult {
    NeedMore,
    OutputReady,
    SwitchDirect,
}

struct VisionUnpadder {
    state: UnpadState,
    pending_out: Vec<u8>,
}

impl VisionUnpadder {
    fn new() -> Self {
        Self {
            state: UnpadState::ExpectUuid,
            pending_out: Vec::new(),
        }
    }

    /// 消费 `plain` 中尽量多的字节，把解包后的应用数据追加到 `self.pending_out`。
    fn feed(&mut self, uuid: &[u8; 16], plain: &mut Vec<u8>) -> FeedResult {
        loop {
            match self.state {
                UnpadState::ExpectUuid => {
                    if plain.len() < 16 {
                        break;
                    }
                    if &plain[..16] == uuid {
                        plain.drain(..16);
                        self.state = UnpadState::ExpectHeader;
                    } else {
                        // 对端没有发送 Vision 填充，直接透传。
                        self.state = UnpadState::Done;
                    }
                }
                UnpadState::ExpectHeader => {
                    if plain.len() < 5 {
                        break;
                    }
                    let cmd = plain[0];
                    let content_len = usize::from(u16::from_be_bytes([plain[1], plain[2]]));
                    let padding_len = usize::from(u16::from_be_bytes([plain[3], plain[4]]));
                    plain.drain(..5);
                    self.state = UnpadState::InFrame {
                        cmd,
                        content_left: content_len,
                        padding_left: padding_len,
                    };
                }
                UnpadState::InFrame {
                    cmd,
                    ref mut content_left,
                    ref mut padding_left,
                } => {
                    if *content_left > 0 {
                        let take = (*content_left).min(plain.len());
                        if take == 0 {
                            break;
                        }
                        self.pending_out.extend_from_slice(&plain[..take]);
                        plain.drain(..take);
                        *content_left -= take;
                        continue;
                    }
                    if *padding_left > 0 {
                        let drop_n = (*padding_left).min(plain.len());
                        if drop_n == 0 {
                            break;
                        }
                        plain.drain(..drop_n);
                        *padding_left -= drop_n;
                        continue;
                    }
                    // 整帧消费完毕，按命令决定下一步。
                    match cmd {
                        VISION_CMD_CONTINUE => self.state = UnpadState::ExpectHeader,
                        VISION_CMD_END => self.state = UnpadState::Done,
                        VISION_CMD_DIRECT => {
                            self.state = UnpadState::Done;
                            // 先交付同一记录中的剩余明文，再由读半部交付预读的裸 TCP 字节。
                            self.pending_out.append(plain);
                            return FeedResult::SwitchDirect;
                        }
                        _ => self.state = UnpadState::Done,
                    }
                }
                UnpadState::Done => {
                    if !plain.is_empty() {
                        self.pending_out.extend_from_slice(plain);
                        plain.clear();
                    }
                    break;
                }
            }
        }
        if self.pending_out.is_empty() {
            FeedResult::NeedMore
        } else {
            FeedResult::OutputReady
        }
    }

    fn finish(&mut self, plain: &mut Vec<u8>) -> io::Result<()> {
        match self.state {
            UnpadState::ExpectUuid | UnpadState::Done => {
                // 短于 UUID 的未填充响应。
                self.pending_out.append(plain);
                Ok(())
            }
            UnpadState::ExpectHeader | UnpadState::InFrame { .. } => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Vision frame",
            )),
        }
    }

    fn take_output(&mut self, buf: &mut [u8]) -> usize {
        let n = self.pending_out.len().min(buf.len());
        if n > 0 {
            buf[..n].copy_from_slice(&self.pending_out[..n]);
            self.pending_out.drain(..n);
        }
        n
    }
}

struct VisionReadHalf {
    tls: Arc<Mutex<rustls::ClientConnection>>,
    raw_read: BoxStreamConn,
    raw_read_buf: Vec<u8>,
    tls_plain_buf: Vec<u8>,
    uuid: [u8; 16],
    response_read: bool,
    read_direct: bool,
    unpadder: VisionUnpadder,
}

impl VisionReadHalf {
    /// 读取一条外层 TLS 记录并把解密后的明文追加到 `self.tls_plain_buf`。
    async fn pull_tls_plaintext(&mut self) -> io::Result<bool> {
        if !fill_raw_at_least(&mut self.raw_read, &mut self.raw_read_buf, 5).await? {
            return Ok(false);
        }
        let payload_len = usize::from(u16::from_be_bytes([
            self.raw_read_buf[3],
            self.raw_read_buf[4],
        ]));
        let record_len = 5 + payload_len;
        if !fill_raw_at_least(&mut self.raw_read, &mut self.raw_read_buf, record_len).await? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated outer TLS record",
            ));
        }
        {
            let mut tls_conn = self.tls.lock().expect("vision tls lock poisoned");
            let mut slice = &self.raw_read_buf[..record_len];
            while !slice.is_empty() {
                let n = tls_conn.read_tls(&mut slice)?;
                if n == 0 {
                    break;
                }
            }
            self.raw_read_buf.drain(..record_len);
            tls_conn.process_new_packets().map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}"))
            })?;
            drain_tls_plaintext(&mut tls_conn, &mut self.tls_plain_buf)?;
        }
        Ok(true)
    }

    async fn ensure_response_header(&mut self) -> io::Result<()> {
        while self.tls_plain_buf.len() < 2 {
            if !self.pull_tls_plaintext().await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before vless response header",
                ));
            }
        }
        if self.tls_plain_buf[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected vless response version: {}", self.tls_plain_buf[0]),
            ));
        }
        let total = 2 + usize::from(self.tls_plain_buf[1]);
        while self.tls_plain_buf.len() < total {
            if !self.pull_tls_plaintext().await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF in vless response addons",
                ));
            }
        }
        self.tls_plain_buf.drain(..total);
        self.response_read = true;
        Ok(())
    }

    async fn read_inner(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.unpadder.take_output(buf);
            if n > 0 {
                return Ok(n);
            }
            if self.read_direct {
                if !self.raw_read_buf.is_empty() {
                    let take = self.raw_read_buf.len().min(buf.len());
                    buf[..take].copy_from_slice(&self.raw_read_buf[..take]);
                    self.raw_read_buf.drain(..take);
                    return Ok(take);
                }
                return self.raw_read.read(buf).await;
            }
            if !self.response_read {
                self.ensure_response_header().await?;
            }
            match self.unpadder.feed(&self.uuid, &mut self.tls_plain_buf) {
                FeedResult::SwitchDirect => self.read_direct = true,
                FeedResult::OutputReady => continue,
                FeedResult::NeedMore => {
                    if !self.pull_tls_plaintext().await? {
                        self.unpadder.finish(&mut self.tls_plain_buf)?;
                        return Ok(self.unpadder.take_output(buf));
                    }
                }
            }
        }
    }
}

impl StreamConn for VisionReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.read_inner(buf))
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

struct VisionWriteHalf {
    tls: Arc<Mutex<rustls::ClientConnection>>,
    raw_write: BoxStreamConn,
    uuid: [u8; 16],
    padder: VisionPadder,
}

impl VisionWriteHalf {
    async fn write_inner(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let encoded = self.padder.encode(&self.uuid, buf);
        let cipher = {
            let mut tls_conn = self.tls.lock().expect("vision tls lock poisoned");
            tls_conn.writer().write_all(&encoded)?;
            let mut out = Vec::new();
            while tls_conn.wants_write() {
                tls_conn.write_tls(&mut out)?;
            }
            out
        };
        if !cipher.is_empty() {
            self.raw_write.write_all(&cipher).await?;
        }
        Ok(())
    }

    async fn shutdown_inner(&mut self) -> io::Result<()> {
        let cipher = {
            let mut tls_conn = self.tls.lock().expect("vision tls lock poisoned");
            tls_conn.send_close_notify();
            let mut out = Vec::new();
            while tls_conn.wants_write() {
                tls_conn.write_tls(&mut out)?;
            }
            out
        };
        if !cipher.is_empty() {
            let _ = self.raw_write.write_all(&cipher).await;
        }
        self.raw_write.shutdown().await
    }
}

impl StreamConn for VisionWriteHalf {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vision write half cannot read",
            ))
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(self.write_inner(buf))
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(self.shutdown_inner())
    }
}

struct VisionStream {
    reader: VisionReadHalf,
    writer: VisionWriteHalf,
}

impl StreamConn for VisionStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        self.reader.read(buf)
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        self.writer.write_all(buf)
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        self.writer.shutdown()
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        Some((Box::new(self.reader), Box::new(self.writer)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uuid_accepts_hyphenated_and_compact() {
        let a = parse_uuid("0cba6bad-7533-4a49-a150-819f5880b098").unwrap();
        let b = parse_uuid("0cba6bad75334a49a150819f5880b098").unwrap();
        assert_eq!(a, b);
        assert_eq!(a[0], 0x0c);
        assert_eq!(a[15], 0x98);
        assert!(parse_uuid("not-a-uuid").is_err());
        assert!(parse_uuid(&format!("界{}", "0".repeat(29))).is_err());
    }

    #[test]
    fn encode_request_wire_format_matches_vless_v0() {
        let uuid = parse_uuid("0cba6bad-7533-4a49-a150-819f5880b098").unwrap();
        let target = Target::domain("example.com", 443).unwrap();
        let req = encode_request(&uuid, Some(FLOW_VISION), CMD_TCP, &target).unwrap();
        assert_eq!(req[0], 0x00);
        assert_eq!(&req[1..17], &uuid);
        // addons: [0x0a, 16, "xtls-rprx-vision"] -> 18 bytes
        assert_eq!(req[17], 18);
        assert_eq!(req[18], 0x0a);
        assert_eq!(req[19], 16);
        assert_eq!(&req[20..36], b"xtls-rprx-vision");
        // cmd=TCP, port=443, atyp=DOMAIN(2), len=11, "example.com"
        assert_eq!(req[36], CMD_TCP);
        assert_eq!(&req[37..39], &443u16.to_be_bytes());
        assert_eq!(req[39], ATYP_DOMAIN);
        assert_eq!(req[40], 11);
        assert_eq!(&req[41..52], b"example.com");
    }

    #[test]
    fn vision_padder_and_unpadder_round_trip_and_direct_switch() {
        let uuid = parse_uuid("0cba6bad-7533-4a49-a150-819f5880b098").unwrap();
        let mut padder = VisionPadder::new();
        let mut unpadder = VisionUnpadder::new();

        // 非 TLS 首包：携带 UUID + END，后续直接透传。
        let mut wire = padder.encode(&uuid, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(unpadder.feed(&uuid, &mut wire), FeedResult::OutputReady);
        let mut out = [0u8; 64];
        let n = unpadder.take_output(&mut out);
        assert_eq!(&out[..n], b"GET / HTTP/1.1\r\n\r\n");

        // 模拟服务端下发 DIRECT 帧。
        let mut unpadder2 = VisionUnpadder::new();
        let mut frame = Vec::new();
        frame.extend_from_slice(&uuid);
        frame.push(VISION_CMD_DIRECT);
        frame.extend_from_slice(&5u16.to_be_bytes());
        frame.extend_from_slice(&3u16.to_be_bytes());
        frame.extend_from_slice(b"hello");
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        assert_eq!(unpadder2.feed(&uuid, &mut frame), FeedResult::SwitchDirect);
        let n2 = unpadder2.take_output(&mut out);
        assert_eq!(&out[..n2], b"hello");
    }

    #[test]
    fn vision_short_fragments_make_progress_in_two_feeds() {
        let uuid = [42; 16];
        let mut frames = uuid.to_vec();
        frames.extend_from_slice(b"\x00\0\x01\0\x01a_\x02\0\x01\0\0btail");
        for split in 1..=20 {
            let mut decoder = VisionUnpadder::new();
            let mut plain = frames[..split].to_vec();
            assert_eq!(decoder.feed(&uuid, &mut plain), FeedResult::NeedMore);
            assert_eq!(plain.len(), split % 16);
            plain.extend_from_slice(&frames[split..]);
            assert_eq!(decoder.feed(&uuid, &mut plain), FeedResult::SwitchDirect);
            assert!(plain.is_empty());
            assert_eq!(decoder.pending_out, b"abtail");
        }
    }

    #[test]
    fn vision_eof_in_header_content_or_padding_is_an_error() {
        let uuid = [42; 16];
        let frame = b"\x01\0\x02\0\x02ab__";
        for end in 0..frame.len() {
            let mut decoder = VisionUnpadder::new();
            let mut plain = uuid.to_vec();
            plain.extend_from_slice(&frame[..end]);
            decoder.feed(&uuid, &mut plain);
            assert_eq!(
                decoder.finish(&mut plain).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut decoder = VisionUnpadder::new();
        decoder.finish(&mut b"short".to_vec()).unwrap();
        assert_eq!(decoder.pending_out, b"short");
    }
}
