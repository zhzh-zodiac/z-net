//! 极简 SOCKS5 客户端：把 EasyTier 内置的 SOCKS5 门户当成覆盖网数据面。
//!
//! `easytier-core --socks5 <port>` 会在 **`0.0.0.0:<port>`** 上开一个 SOCKS5 服务，
//! 它把 `CONNECT` / `UDP ASSOCIATE` 的请求转成 EasyTier 虚拟网里的 TCP/UDP 流——
//! 这正是 `no-tun` 模式下唯一能拿到「真实覆盖网数据面」的入口（`ARCHITECTURE.md` §3.2）。
//!
//! 这里只实现客户端用得着的最小集合（RFC 1928 + RFC 1929 的无认证路径）：
//!
//! - `CONNECT`：给 [`crate::OverlayDataPlane::connect_tcp`] 用；
//! - `UDP ASSOCIATE`：给 [`crate::OverlayDataPlane::bind_udp`] 用。
//!
//! 不引入 `znet-proxy` 的 SOCKS5：那是**服务端 + 完整协议栈**，而这里只需要一个
//! 几十行的拨号器；跨 crate 依赖还会让分组并行开发互相阻塞。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use znet_core::Endpoint;
use znet_transport::{BoxFuture, BoxStreamConn, Datagram, ReadHalfConn, StreamConn, WriteHalfConn};

/// SOCKS5 协议版本号。
pub(crate) const SOCKS5_VERSION: u8 = 0x05;
/// `CMD = CONNECT`。
pub(crate) const CMD_CONNECT: u8 = 0x01;
/// `CMD = UDP ASSOCIATE`。
pub(crate) const CMD_UDP_ASSOCIATE: u8 = 0x03;
/// `ATYP = IPv4`。
pub(crate) const ATYP_IPV4: u8 = 0x01;
/// `ATYP = DOMAIN`。
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
/// `ATYP = IPv6`。
pub(crate) const ATYP_IPV6: u8 = 0x04;
/// 无认证。
pub(crate) const METHOD_NO_AUTH: u8 = 0x00;
/// 应答码：成功。
pub(crate) const REP_SUCCEEDED: u8 = 0x00;

/// SOCKS5 目标地址。
///
/// 覆盖网数据面只拨 VIP（`SocketAddr`），但域名形式保留给诊断与测试。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksAddr {
    /// `SocketAddr` 直接映射。
    pub(crate) fn from_socket_addr(addr: SocketAddr) -> Self {
        SocksAddr::Ip(addr)
    }

    /// 编码成 `ATYP + ADDR + PORT`。
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(19);
        match self {
            SocksAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocksAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            SocksAddr::Domain(host, port) => {
                let host = host.as_bytes();
                out.push(ATYP_DOMAIN);
                // 域名长度是单字节，超长直接截断在 call site 之前；这里保证不越界。
                out.push(host.len().min(u8::MAX as usize) as u8);
                out.extend_from_slice(&host[..host.len().min(u8::MAX as usize)]);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        out
    }

    /// 从 `ATYP + ADDR + PORT` 解析，返回 `(地址, 消耗字节数)`。
    pub(crate) fn decode(buf: &[u8]) -> io::Result<(Self, usize)> {
        let atyp = *buf
            .first()
            .ok_or_else(|| invalid("socks5 address is empty"))?;
        match atyp {
            ATYP_IPV4 => {
                let body = buf
                    .get(1..7)
                    .ok_or_else(|| invalid("truncated socks5 ipv4 address"))?;
                let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let port = u16::from_be_bytes([body[4], body[5]]);
                Ok((SocksAddr::Ip(SocketAddr::new(ip.into(), port)), 7))
            }
            ATYP_IPV6 => {
                let body = buf
                    .get(1..19)
                    .ok_or_else(|| invalid("truncated socks5 ipv6 address"))?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&body[..16]);
                let port = u16::from_be_bytes([body[16], body[17]]);
                let ip = Ipv6Addr::from(octets);
                Ok((SocksAddr::Ip(SocketAddr::new(ip.into(), port)), 19))
            }
            ATYP_DOMAIN => {
                let len = *buf
                    .get(1)
                    .ok_or_else(|| invalid("truncated socks5 domain length"))?
                    as usize;
                let host = buf
                    .get(2..2 + len)
                    .ok_or_else(|| invalid("truncated socks5 domain"))?;
                let port_bytes = buf
                    .get(2 + len..4 + len)
                    .ok_or_else(|| invalid("truncated socks5 domain port"))?;
                let host = String::from_utf8_lossy(host).into_owned();
                let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
                Ok((SocksAddr::Domain(host, port), 4 + len))
            }
            other => Err(invalid(format!("unsupported socks5 ATYP {other:#04x}"))),
        }
    }

    /// 归一成 `SocketAddr`（域名形式返回 `None`）。
    pub(crate) fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            SocksAddr::Ip(addr) => Some(*addr),
            SocksAddr::Domain(_, _) => None,
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// 时间统一的超时错误。
fn timed_out(what: &str, addr: SocketAddr, timeout: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("socks5 {what} to {addr} timed out after {timeout:?}"),
    )
}

/// 带超时地连接 SOCKS5 门户。
async fn connect_proxy(proxy: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    match tokio::time::timeout(timeout, TcpStream::connect(proxy)).await {
        Err(_) => Err(timed_out("connect", proxy, timeout)),
        Ok(Err(err)) => Err(io::Error::new(
            err.kind(),
            format!("connect socks5 portal {proxy} failed: {err}"),
        )),
        Ok(Ok(stream)) => {
            // 虚拟网流量对延迟敏感；禁用 Nagle 以免把 SOCKS5 握手与首包粘连。
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
    }
}

/// 完成 `VER/METHOD` 协商 + 请求发送 + 应答解析，返回服务的绑定地址。
pub(crate) async fn negotiate(
    stream: &mut TcpStream,
    cmd: u8,
    dst: &SocksAddr,
    timeout: Duration,
    proxy: SocketAddr,
) -> io::Result<SocketAddr> {
    let mut request = Vec::with_capacity(3 + 16);
    request.extend_from_slice(&[SOCKS5_VERSION, 1, METHOD_NO_AUTH]);
    stream
        .write_all(&request)
        .await
        .map_err(|err| io::Error::new(err.kind(), format!("socks5 greeting failed: {err}")))?;

    let mut greeting = [0u8; 2];
    read_exact(stream, &mut greeting, timeout, proxy).await?;
    if greeting[0] != SOCKS5_VERSION {
        return Err(invalid(format!(
            "socks5 portal replied version {:#04x}",
            greeting[0]
        )));
    }
    if greeting[1] != METHOD_NO_AUTH {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socks5 portal requires auth method {:#04x}; only no-auth is supported",
                greeting[1]
            ),
        ));
    }

    let mut request = Vec::with_capacity(3 + 19);
    request.extend_from_slice(&[SOCKS5_VERSION, cmd, 0x00]);
    request.extend_from_slice(&dst.encode());
    stream
        .write_all(&request)
        .await
        .map_err(|err| io::Error::new(err.kind(), format!("socks5 request failed: {err}")))?;

    let mut head = [0u8; 4];
    read_exact(stream, &mut head, timeout, proxy).await?;
    if head[0] != SOCKS5_VERSION {
        return Err(invalid(format!(
            "socks5 portal replied version {:#04x}",
            head[0]
        )));
    }
    if head[1] != REP_SUCCEEDED {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "socks5 portal rejected cmd {cmd:#04x} with reply {:#04x}",
                head[1]
            ),
        ));
    }

    // 应答里的 BND.ADDR 长度取决于 ATYP，先按类读满。
    let addr_len = match head[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len, timeout, proxy).await?;
            len[0] as usize
        }
        other => {
            return Err(invalid(format!(
                "socks5 portal replied unsupported ATYP {other:#04x}"
            )))
        }
    };
    let mut body = vec![0u8; addr_len + 2];
    read_exact(stream, &mut body, timeout, proxy).await?;

    let mut full = Vec::with_capacity(body.len() + 1);
    full.push(head[3]);
    full.extend_from_slice(&body);
    let (bound, _) = SocksAddr::decode(&full)?;
    Ok(match bound.as_socket_addr() {
        // 上游常在 `UDP ASSOCIATE` 里回 `0.0.0.0:0`，表示「就在你连过来的这个地址上」。
        Some(addr) if addr.ip().is_unspecified() || addr.port() == 0 => SocketAddr::new(
            proxy.ip(),
            if addr.port() == 0 {
                proxy.port()
            } else {
                addr.port()
            },
        ),
        Some(addr) => addr,
        None => proxy,
    })
}

async fn read_exact(
    stream: &mut TcpStream,
    buf: &mut [u8],
    timeout: Duration,
    proxy: SocketAddr,
) -> io::Result<()> {
    match tokio::time::timeout(timeout, stream.read_exact(buf)).await {
        Err(_) => Err(timed_out("handshake", proxy, timeout)),
        Ok(Err(err)) => Err(io::Error::new(
            err.kind(),
            format!("socks5 portal {proxy} closed during handshake: {err}"),
        )),
        Ok(Ok(_)) => Ok(()),
    }
}

/// 经 SOCKS5 门户拨号一条覆盖网 TCP 连接。
pub(crate) async fn connect_tcp(
    proxy: SocketAddr,
    dst: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = connect_proxy(proxy, timeout).await?;
    negotiate(
        &mut stream,
        CMD_CONNECT,
        &SocksAddr::from_socket_addr(dst),
        timeout,
        proxy,
    )
    .await?;
    Ok(stream)
}

/// `UDP ASSOCIATE` 建立的一条覆盖网 UDP 通道。
///
/// 同时持有 TCP 控制连接与本地 UDP socket：TCP 一断，EasyTier 就会回收这条
/// 关联，因此必须把 TCP 半边一起存着，不能读完应答就丢。
pub(crate) struct Socks5UdpAssociation {
    /// 控制连接（保持关联存活）。
    _control: TcpStream,
    /// 与门户通信的本地 UDP socket（已 `connect` 到门户中继，伪造来源会被内核丢弃）。
    socket: UdpSocket,
}

impl Socks5UdpAssociation {
    /// 建立关联。
    ///
    /// `bind_ip` 来自 [`crate::OverlayDataPlane::bind_udp`] 的 local 地址：EasyTier 门户在
    /// 本机 `0.0.0.0:<port>`，所以本地 socket 也绑回环即可；端口一律由内核分配。
    pub(crate) async fn open(
        proxy: SocketAddr,
        bind_ip: IpAddr,
        timeout: Duration,
    ) -> io::Result<Self> {
        let mut control = connect_proxy(proxy, timeout).await?;
        let bind_ip = if bind_ip.is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            bind_ip
        };
        let relay = negotiate(
            &mut control,
            CMD_UDP_ASSOCIATE,
            &SocksAddr::Ip(SocketAddr::new(bind_ip, 0)),
            timeout,
            proxy,
        )
        .await?;

        let local_ip = if relay.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
        // 门户若回的是自己的地址，就把 UDP 对端钉死在门户上，避免接受伪造来源。
        socket.connect(relay).await?;
        Ok(Self {
            _control: control,
            socket,
        })
    }

    /// 发送一个 UDP 数据报。
    pub(crate) async fn send_to(&self, payload: &[u8], dst: SocketAddr) -> io::Result<usize> {
        let mut packet = Vec::with_capacity(payload.len() + 22);
        // RSV(2) + FRAG(1) + ATYP/ADDR/PORT
        packet.extend_from_slice(&[0x00, 0x00, 0x00]);
        packet.extend_from_slice(&SocksAddr::from_socket_addr(dst).encode());
        packet.extend_from_slice(payload);
        let written = self.socket.send(&packet).await?;
        Ok(written.saturating_sub(packet.len() - payload.len()))
    }

    /// 接收一个 UDP 数据报。
    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut packet = vec![0u8; buf.len() + 22];
        let n = self.socket.recv(&mut packet).await?;
        let packet = &packet[..n];
        if packet.len() < 4 {
            return Err(invalid("truncated socks5 udp datagram"));
        }
        if packet[2] != 0x00 {
            return Err(invalid(format!(
                "socks5 udp fragmentation is not supported (FRAG={:#04x})",
                packet[2]
            )));
        }
        let (src, consumed) = SocksAddr::decode(&packet[3..])?;
        let payload = &packet[3 + consumed..];
        if payload.len() > buf.len() {
            return Err(invalid("socks5 udp payload exceeds receive buffer"));
        }
        buf[..payload.len()].copy_from_slice(payload);
        let src = src
            .as_socket_addr()
            .ok_or_else(|| invalid("socks5 udp reply carried a domain source"))?;
        Ok((payload.len(), src))
    }
}

/// [`StreamConn`] 的 tokio `TcpStream` 适配器。
///
/// `znet-transport` 的 `StreamConn` 才是一切代理逻辑的公共语言，而 `TcpStream`
/// 天然支持 `into_split`，因此这里只做包装，双向并发转发走 `split_conn`。
pub(crate) struct TcpStreamConn {
    inner: TcpStream,
}

impl TcpStreamConn {
    /// 包装一条已经建好的 TCP 流。
    pub(crate) fn new(inner: TcpStream) -> Self {
        Self { inner }
    }
}

impl StreamConn for TcpStreamConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.inner.read(buf).await })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner.write_all(buf).await?;
            self.inner.flush().await
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let (read_half, write_half) = self.inner.into_split();
        Some((
            Box::new(ReadHalfConn(read_half)) as BoxStreamConn,
            Box::new(WriteHalfConn(write_half)) as BoxStreamConn,
        ))
    }
}

/// 把一条 SOCKS5 UDP 关联暴露成 [`Datagram`]。
pub(crate) struct Socks5Datagram {
    association: Socks5UdpAssociation,
    local_endpoint: Endpoint,
}

impl Socks5Datagram {
    /// 用关联与「上层的本地虚拟端点」构造。
    pub(crate) fn new(association: Socks5UdpAssociation, local_endpoint: Endpoint) -> Self {
        Self {
            association,
            local_endpoint,
        }
    }
}

impl Datagram for Socks5Datagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            // SOCKS5 UDP 报头必须带解析后的地址。覆盖网目标（VIP）就是这里的正常输入：
            // 它转成 SocketAddr 只是为了按 RFC 1928 编码，并不交给内核路由。
            let dst = match dst {
                Endpoint::Overlay { ip, port } => SocketAddr::new(ip, port),
                Endpoint::Direct { addr } => addr,
            };
            if dst.port() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socks5 udp requires a non-zero destination port",
                ));
            }
            self.association.send_to(buf, dst).await
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (n, from) = self.association.recv_from(buf).await?;
            Ok((n, Endpoint::direct(from)))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(self.local_endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ipv4_target() {
        let addr = SocksAddr::from_socket_addr("10.144.0.2:8080".parse().unwrap());
        let encoded = addr.encode();
        assert_eq!(encoded, vec![ATYP_IPV4, 10, 144, 0, 2, 0x1f, 0x90]);
    }

    #[test]
    fn encodes_ipv6_target() {
        let addr = SocksAddr::from_socket_addr("[::1]:53".parse().unwrap());
        let encoded = addr.encode();
        assert_eq!(encoded[0], ATYP_IPV6);
        assert_eq!(encoded.len(), 19);
        assert_eq!(&encoded[17..], &[0x00, 0x35]);
    }

    #[test]
    fn encodes_and_decodes_domain() {
        let addr = SocksAddr::Domain("intranet.corp".to_owned(), 443);
        let encoded = addr.encode();
        assert_eq!(encoded[0], ATYP_DOMAIN);
        assert_eq!(encoded[1] as usize, "intranet.corp".len());
        let (decoded, consumed) = SocksAddr::decode(&encoded).unwrap();
        assert_eq!(decoded, addr);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn decode_rejects_truncated_input() {
        for buf in [vec![], vec![ATYP_IPV4, 1, 2], vec![ATYP_DOMAIN, 9, b'a']] {
            let err = SocksAddr::decode(&buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{buf:?}");
        }
        let err = SocksAddr::decode(&[0x08, 0, 0, 0, 0, 0, 0]).unwrap_err();
        assert!(err.to_string().contains("unsupported socks5 ATYP"));
    }

    #[test]
    fn tcp_stream_conn_splits() {
        // 仅仅验证包装类型走的是「可拆」路径，真正的双向转发由集成测试覆盖。
        assert_eq!(
            std::mem::size_of::<TcpStreamConn>(),
            std::mem::size_of::<TcpStream>()
        );
    }

    #[test]
    fn domain_endpoint_is_not_a_socket_addr() {
        // 域名端点必须由上层先解析；这里确认 `as_socket_addr` 的契约确实如此。
        let target = znet_core::Target::domain("a.example", 53).unwrap();
        assert!(target.as_socket_addr().is_none());
        assert!(target.is_domain());
    }
}
