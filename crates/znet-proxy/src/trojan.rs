//! Trojan 客户端：TLS 承载 + `sha224(password)` 请求头。
//!
//! 移植自 `surge/surge-rs/crates/rea-proto-trojan`，建连走 [`Transport`]。
//!
//! 与公开规范一致，只有两处要小心：
//!
//! 1. **密码摘要写的是 `hex(SHA224(password))` 的 ASCII，不是 28 字节二进制**。
//! 2. 域名长度只有 1 字节；超过 255 字节时显式报错，不静默截断。
//!
//! 请求头之后就是裸的应用数据，因此 Trojan 的"握手"等价于
//! "TLS 建连（+ 可选 WebSocket 升级）+ 写一次请求头"。

use std::{io, net::SocketAddr, sync::Arc};

use sha2::{Digest, Sha224};
use znet_core::{Endpoint, NetError, NetResult, ServerAddr, Target, TrojanOutbound};
use znet_transport::{BoxFuture, BoxStreamConn, Datagram, HostResolver, StreamConn, Transport};

use crate::ws::{upgrade, WsConfig};
use crate::{socks5, tls, PendingDatagram};

/// 命令字节：CONNECT。
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// `hex(SHA224(password))`，56 个 ASCII 字符。
pub fn password_hash_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = String::with_capacity(56);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 编码完整请求头：
///
/// ```text
/// hex(SHA224(pw)) CRLF 0x01 ATYP ADDR PORT(2B) CRLF
/// ```
pub fn encode_request(target: &Target, password: &str) -> NetResult<Vec<u8>> {
    encode_command(target, password, CMD_CONNECT)
}

fn encode_command(target: &Target, password: &str, command: u8) -> NetResult<Vec<u8>> {
    let hex = password_hash_hex(password);
    let mut out = Vec::with_capacity(hex.len() + 32);
    out.extend_from_slice(hex.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.push(command);
    socks5::encode_address(&mut out, target)?;
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Trojan 客户端。
#[derive(Clone)]
pub struct TrojanClient {
    transport: Arc<dyn Transport>,
    server: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    ws_path: Option<String>,
    ws_host: Option<String>,
}

impl TrojanClient {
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
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
        }
    }

    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &TrojanOutbound) -> Self {
        Self {
            transport,
            server: outbound.server.clone(),
            resolver: None,
            password: outbound.password.clone(),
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

    /// 建立一条 Trojan 流并写入请求头。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        self.connect_command(target, CMD_CONNECT).await
    }

    async fn connect_command(&self, target: &Target, command: u8) -> NetResult<BoxStreamConn> {
        if self.password.is_empty() {
            return Err(NetError::Config("trojan password must not be empty".into()));
        }
        // SNI 缺省由服务端地址推导；WebSocket 的 Host 也一样。
        let sni = self
            .sni
            .clone()
            .unwrap_or_else(|| self.server.host_string());

        let tls_stream = tls::open_tls(
            Arc::clone(&self.transport),
            &self.server,
            self.resolver.clone(),
            &sni,
            self.skip_cert_verify,
            &self.alpn,
        )
        .await?;
        let mut conn = tls::boxed(tls_stream);

        // 可选的 WebSocket 承载：先升级，再把 Trojan 请求头写进 ws 帧。
        if let Some(path) = &self.ws_path {
            let host = self.ws_host.clone().unwrap_or_else(|| sni.clone());
            conn = upgrade(conn, &WsConfig::new(host, path.clone())).await?;
        }

        let request = encode_command(target, &self.password, command)?;
        conn.write_all(&request).await.map_err(NetError::Io)?;
        Ok(conn)
    }
    pub async fn connect_udp(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<TrojanUdpSocket> {
        let conn = self.connect_command(target, CMD_UDP_ASSOCIATE).await?;
        let (read, write) = conn.split_conn().ok_or_else(|| {
            NetError::Unsupported("Trojan UDP requires a splittable stream".into())
        })?;
        Ok(TrojanUdpSocket {
            read: Some(read),
            pending: None,
            write: Some(write),
            target: target.clone(),
            logical_dest,
        })
    }
}

fn encode_udp_packet(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Trojan UDP payload too large"))?;
    let mut wire = Vec::new();
    socks5::encode_address(&mut wire, target).map_err(io::Error::other)?;
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(payload);
    Ok(wire)
}

fn udp_read_error(error: NetError) -> io::Error {
    match error {
        NetError::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

async fn read_udp_packet(read: &mut BoxStreamConn) -> io::Result<Vec<u8>> {
    let mut atyp = [0];
    crate::util::read_exact(read, &mut atyp)
        .await
        .map_err(udp_read_error)?;
    socks5::read_address(read, atyp[0])
        .await
        .map_err(udp_read_error)?;
    let mut header = [0; 4];
    crate::util::read_exact(read, &mut header)
        .await
        .map_err(udp_read_error)?;
    if &header[2..] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Trojan UDP delimiter",
        ));
    }
    let mut payload = vec![0; usize::from(u16::from_be_bytes([header[0], header[1]]))];
    crate::util::read_exact(read, &mut payload)
        .await
        .map_err(udp_read_error)?;
    Ok(payload)
}

/// A Trojan UDP association for one target.
pub struct TrojanUdpSocket {
    read: Option<BoxStreamConn>,
    pending: Option<PendingDatagram<BoxStreamConn>>,
    write: Option<BoxStreamConn>,
    target: Target,
    logical_dest: SocketAddr,
}

impl Datagram for TrojanUdpSocket {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            crate::check_udp_destination(dst, self.logical_dest)?;
            let wire = encode_udp_packet(&self.target, buf)?;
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
                self.pending = Some(Box::pin(async move {
                    let result = read_udp_packet(&mut read).await;
                    (read, result)
                }));
            }
            let (read, result) = self.pending.as_mut().expect("pending read").await;
            self.pending = None;
            let payload = result?;
            self.read = Some(read);
            Ok((
                crate::copy_udp_payload(&payload, buf)?,
                Endpoint::direct(self.logical_dest),
            ))
        })
    }
}

/// 一条已建好的 Trojan 流（用于 UDP 时保留类型信息）。
pub struct TrojanStream {
    inner: BoxStreamConn,
}

impl TrojanStream {
    pub fn new(inner: BoxStreamConn) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> BoxStreamConn {
        self.inner
    }
}

impl StreamConn for TrojanStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        self.inner.read(buf)
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        self.inner.write_all(buf)
    }

    fn shutdown(&mut self) -> BoxFuture<'_, std::io::Result<()>> {
        self.inner.shutdown()
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        self.inner.split_conn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn password_hash_is_hex_sha224() {
        let hex = password_hash_hex("password");
        assert_eq!(hex.len(), 56);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(hex, password_hash_hex("password"));
        assert_ne!(hex, password_hash_hex("other"));
    }

    #[test]
    fn request_layout_for_ipv4() {
        let target = Target::Ip(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 9), 8443)));
        let req = encode_request(&target, "password").unwrap();
        let hex = password_hash_hex("password");
        assert!(req.starts_with(hex.as_bytes()));
        let after = &req[56..];
        assert_eq!(&after[..2], b"\r\n");
        assert_eq!(after[2], CMD_CONNECT);
        assert_eq!(after[3], 0x01, "IPv4 ATYP");
        assert_eq!(&after[4..8], &[192, 0, 2, 9]);
        assert_eq!(&after[8..10], &8443u16.to_be_bytes());
        assert_eq!(&after[10..12], b"\r\n");
        assert_eq!(req.len(), 56 + 2 + 1 + 1 + 4 + 2 + 2);
    }

    #[test]
    fn request_layout_for_domain_and_ipv6() {
        let d = Target::domain("example.org", 443).unwrap();
        let req = encode_request(&d, "pw").unwrap();
        let after = &req[56..];
        assert_eq!(after[3], 0x03);
        assert_eq!(after[4] as usize, "example.org".len());
        assert_eq!(&after[5..5 + "example.org".len()], b"example.org");

        let v6 = Target::Ip("[2001:db8::1]:53".parse().unwrap());
        let req = encode_request(&v6, "pw").unwrap();
        assert_eq!(req[56 + 2 + 1], 0x04);
    }

    #[test]
    fn oversize_domain_is_rejected() {
        let bad = Target::Domain {
            host: "a".repeat(256),
            port: 1,
        };
        assert!(encode_request(&bad, "pw").is_err());
    }

    #[test]
    fn outbound_configuration_is_honoured() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut outbound = TrojanOutbound::new(
            "node",
            ServerAddr::parse_direct("proxy.example:443").unwrap(),
            "secret",
        );
        outbound.sni = Some("node.example".into());
        outbound.skip_cert_verify = true;
        outbound.alpn = vec!["h2".into()];
        let client = TrojanClient::from_outbound(transport, &outbound);
        assert_eq!(client.password, "secret");
        assert_eq!(client.sni.as_deref(), Some("node.example"));
        assert!(client.skip_cert_verify);
        assert_eq!(client.alpn, vec!["h2".to_string()]);
    }
}

#[cfg(test)]
mod udp_tests {
    use super::*;

    #[tokio::test]
    async fn udp_frames_encode_and_validate_delimiters() {
        let target = Target::domain("dns.example", 53).unwrap();
        let payload = b"hello";
        let packet = encode_udp_packet(&target, payload).unwrap();
        assert_eq!(&packet, b"\x03\x0bdns.example\x00\x35\x00\x05\r\nhello");
        assert!(encode_udp_packet(&target, &vec![0; 65536]).is_err());

        let transport = znet_transport::MockTransport::new();
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut listener = transport.listen_addr(addr).await.unwrap();
        let mut writer = transport
            .dial(listener.local_endpoint().unwrap())
            .await
            .unwrap();
        let (mut reader, _) = listener.accept().await.unwrap();
        writer.write_all(&packet).await.unwrap();
        assert_eq!(read_udp_packet(&mut reader).await.unwrap(), payload);

        let mut corrupt = packet;
        corrupt[18] = b'!';
        writer.write_all(&corrupt).await.unwrap();
        assert_eq!(
            read_udp_packet(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
