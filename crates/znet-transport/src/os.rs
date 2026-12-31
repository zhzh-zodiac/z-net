//! 基于操作系统 socket 的传输实现。
//!
//! 承载 [`Endpoint::Direct`]：本机回环（`docker-atrust`、旁路由）与物理网卡直连。
//! [`Endpoint::Overlay`] 属于 EasyTier 虚拟 Socket，由 `znet-overlay` 的
//! `OverlayTransport` 负责，这里显式报 `Unsupported` 而不是悄悄走内核路由——
//! 虚拟 IP 一旦被内核处理就等于回灌隧道。
//!
//! # 物理接口绑定（防环路）
//!
//! TUN 接管全局流量后，若本机出站 socket 仍由内核选路，流量可能被自己的 TUN
//! 再抓回来。因此这里支持把 socket 绑定到物理接口：macOS 用 `IP_BOUND_IF`
//! （socket2 的 `bind_device_by_index_v4/v6`），Linux 用 `SO_BINDTOIFINDEX`，Windows 用 `IP_UNICAST_IF` / `IPV6_UNICAST_IF`。
//! 绑定对回环地址自动跳过——回环流量本就不会进 TUN。
//!
//! 接口既可以用**索引**指定（零解析成本），也可以用**名字**（经 `nix::if_nametoindex`
//! 解析，安全封装，不引入 unsafe）。

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use znet_core::{Endpoint, NetError, NetResult, Target};

use crate::datagram::Datagram;
use crate::stream::{
    BoxStreamAcceptor, BoxStreamConn, ReadHalfConn, StreamAcceptor, StreamConn, WriteHalfConn,
};
use crate::BoxFuture;

/// 监听 backlog。出口机可能同时被大量设备连接，给足队列。
pub const DEFAULT_LISTEN_BACKLOG: u32 = 1024;

/// 物理接口绑定方式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceBinding {
    /// 接口名，例如 `en0`。构造后首次使用时解析为索引。
    Name(String),
    /// 已解析的接口索引（`if_nametoindex` 的结果）。
    Index(NonZeroU32),
}

impl InterfaceBinding {
    /// 解析成接口索引。
    fn resolve(&self) -> NetResult<NonZeroU32> {
        match self {
            InterfaceBinding::Index(index) => Ok(*index),
            InterfaceBinding::Name(name) => resolve_interface_name(name),
        }
    }
}

#[cfg(unix)]
fn resolve_interface_name(name: &str) -> NetResult<NonZeroU32> {
    let index = nix::net::if_::if_nametoindex(name)
        .map_err(|err| NetError::InvalidEndpoint(format!("unknown interface {name:?}: {err}")))?;
    NonZeroU32::new(index)
        .ok_or_else(|| NetError::InvalidEndpoint(format!("interface {name:?} resolved to index 0")))
}

#[cfg(not(unix))]
fn resolve_interface_name(name: &str) -> NetResult<NonZeroU32> {
    Err(NetError::Unsupported(format!(
        "interface binding by name is not implemented on this platform: {name:?}"
    )))
}

/// 把 socket 绑定到物理接口。
///
/// 以 `AsFd` 泛型实现，因此 `tokio::net::TcpSocket` 与 `socket2::Socket`
/// 可以共用同一段代码。索引为 `None` 时不做任何事。
#[cfg(unix)]
fn apply_binding<S>(sock: &S, index: Option<NonZeroU32>, ipv4: bool) -> io::Result<()>
where
    S: std::os::fd::AsFd,
{
    let Some(index) = index else {
        return Ok(());
    };
    let sock = socket2::SockRef::from(sock);
    if ipv4 {
        sock.bind_device_by_index_v4(Some(index))
    } else {
        sock.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(not(any(unix, windows)))]
fn apply_binding<S>(_sock: &S, index: Option<NonZeroU32>, _ipv4: bool) -> io::Result<()> {
    match index {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface binding is not implemented on this platform",
        )),
        None => Ok(()),
    }
}

/// Winsock requires the interface index as a network-order IPv4 index and a host-order IPv6 index.
#[cfg(windows)]
fn apply_binding<S>(sock: &S, index: Option<NonZeroU32>, ipv4: bool) -> io::Result<()>
where
    S: std::os::windows::io::AsSocket,
{
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, len: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }
    let Some(index) = index else {
        return Ok(());
    };
    let value = if ipv4 {
        index.get().to_be_bytes()
    } else {
        index.get().to_ne_bytes()
    };
    let level = if ipv4 { 0 } else { 41 }; // IPPROTO_IP / IPPROTO_IPV6
                                           // SAFETY: `sock` is live and `value` points to four bytes for the duration of setsockopt.
    let rc = unsafe {
        setsockopt(
            sock.as_socket().as_raw_socket() as usize,
            level,
            31,
            value.as_ptr().cast(),
            4,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        // SAFETY: WSAGetLastError reads this thread's most recent Winsock error.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}

/// Only local ENETUNREACH on several distinct public IPv4 networks is
/// evidence of a broken bound default route. Do not probe any third party.
#[derive(Debug, Default)]
struct RouteFailures {
    first: Option<std::time::Instant>,
    networks: Vec<u32>,
}
impl RouteFailures {
    fn record(&mut self, ip: std::net::Ipv4Addr, error: Option<io::ErrorKind>) {
        let [a, b, _, _] = ip.octets();
        if a == 0
            || a >= 240
            || (a == 100 && (64..=127).contains(&b))
            || (a == 198 && (18..=19).contains(&b))
            || ip.is_documentation()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
            || ip.is_broadcast()
        {
            return;
        }
        if self.expired() || error.is_none() {
            *self = Self::default();
        }
        if error == Some(io::ErrorKind::NetworkUnreachable) && self.networks.len() < 3 {
            let network = u32::from(ip) >> 8;
            if !self.networks.contains(&network) {
                self.first.get_or_insert_with(std::time::Instant::now);
                self.networks.push(network);
            }
        }
    }
    fn expired(&self) -> bool {
        self.first
            .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(5))
    }
    fn unreachable(&self) -> bool {
        self.networks.len() >= 3 && !self.expired()
    }
}

/// 基于系统 socket 的 [`Transport`](crate::Transport) 实现。
#[derive(Debug, Default, Clone)]
pub struct OsTransport {
    require_interface: bool,
    failures: Arc<std::sync::Mutex<RouteFailures>>,
    interface: Arc<RwLock<Option<InterfaceBinding>>>,
}

impl OsTransport {
    /// 不绑定任何接口（回环与本机默认路由）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 覆盖网模式下每个 socket 都必须绑定，包括监听与回环地址。
    pub fn requiring_interface() -> Self {
        Self {
            require_interface: true,
            ..Self::default()
        }
    }

    /// 绑定到指定接口名（macOS 的 `en0`、`utun3` 等）。
    pub fn with_interface_name(name: impl Into<String>) -> Self {
        Self {
            failures: Default::default(),
            require_interface: false,
            interface: Arc::new(RwLock::new(Some(InterfaceBinding::Name(name.into())))),
        }
    }

    /// 绑定到已解析的接口索引。
    pub fn with_interface_index(index: NonZeroU32) -> Self {
        Self {
            failures: Default::default(),
            require_interface: false,
            interface: Arc::new(RwLock::new(Some(InterfaceBinding::Index(index)))),
        }
    }

    /// 设置接口绑定，用于切网后热更新。
    pub fn set_interface(&mut self, interface: Option<InterfaceBinding>) {
        self.update_interface(interface);
    }

    pub fn update_interface(&self, interface: Option<InterfaceBinding>) {
        let mut current = self.interface.write().expect("interface lock poisoned");
        *current = interface;
        *self.failures.lock().unwrap() = RouteFailures::default();
    }

    pub fn bound_route_unreachable(&self) -> bool {
        self.failures.lock().unwrap().unreachable()
    }

    /// 当前接口绑定。
    pub fn interface(&self) -> Option<InterfaceBinding> {
        self.interface
            .read()
            .expect("interface lock poisoned")
            .clone()
    }

    // 单次读取，解析后的索引直接用于本次 socket，不再查询可变绑定。
    fn index_for(&self, addr: SocketAddr) -> NetResult<Option<NonZeroU32>> {
        match self.interface() {
            None if self.require_interface => Err(NetError::Unsupported(
                "overlay interface not ready (anti-loop guard)".into(),
            )),
            Some(binding) if self.require_interface || !addr.ip().is_loopback() => {
                binding.resolve().map(Some)
            }
            _ => Ok(None),
        }
    }

    async fn dial_direct(&self, addr: SocketAddr) -> NetResult<BoxStreamConn> {
        let index = self.index_for(addr)?;
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        apply_binding(&sock, index, addr.is_ipv4())?;
        let result = sock.connect(addr).await;
        if let (Some(index), std::net::IpAddr::V4(ip)) = (index, addr.ip()) {
            let binding = self.interface.read().unwrap();
            if matches!(&*binding, Some(InterfaceBinding::Index(i)) if *i == index) {
                self.failures
                    .lock()
                    .unwrap()
                    .record(ip, result.as_ref().err().map(io::Error::kind));
            }
        }
        let stream = result?;
        // 代理隧道里小包多，Nagle 会放大延迟；失败不影响功能。
        let _ = stream.set_nodelay(true);
        Ok(Box::new(TcpConn { stream }))
    }

    async fn listen_direct(&self, addr: SocketAddr) -> NetResult<BoxStreamAcceptor> {
        let index = self.index_for(addr)?;
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        apply_binding(&sock, index, addr.is_ipv4())?;
        sock.set_reuseaddr(true)?;
        sock.bind(addr)?;
        let listener = sock.listen(DEFAULT_LISTEN_BACKLOG)?;
        Ok(Box::new(TcpAcceptor { listener }))
    }

    fn bind_std_udp_direct(&self, addr: SocketAddr) -> NetResult<std::net::UdpSocket> {
        let index = self.index_for(addr)?;
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        apply_binding(&sock, index, addr.is_ipv4())?;
        sock.bind(&addr.into())?;
        sock.set_nonblocking(true)?;
        Ok(sock.into())
    }

    async fn bind_udp_direct(&self, addr: SocketAddr) -> NetResult<Box<dyn Datagram>> {
        let std_sock = self.bind_std_udp_direct(addr)?;
        let udp = UdpSocket::from_std(std_sock)?;
        Ok(Box::new(OsDatagram { udp }))
    }
}

fn require_direct(endpoint: Endpoint) -> NetResult<SocketAddr> {
    endpoint.as_socket_addr().ok_or_else(|| {
        NetError::Unsupported(format!("OsTransport 只能承载 Direct 端点，收到 {endpoint}"))
    })
}

impl crate::Transport for OsTransport {
    fn name(&self) -> &str {
        "os"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        let addr = require_direct(dst);
        Box::pin(async move { self.dial_direct(addr?).await })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        let addr = require_direct(local);
        Box::pin(async move { self.listen_direct(addr?).await })
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
        let addr = require_direct(local);
        Box::pin(async move { self.bind_udp_direct(addr?).await })
    }

    fn bind_std_udp(&self, local: SocketAddr) -> NetResult<std::net::UdpSocket> {
        self.bind_std_udp_direct(local)
    }
}

/// 系统 TCP 连接。
struct TcpConn {
    stream: TcpStream,
}

impl StreamConn for TcpConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.stream.read(buf))
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(self.stream.write_all(buf))
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.stream.shutdown().await })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        // `TcpStream::into_split` 得到的是 `OwnedReadHalf`/`OwnedWriteHalf`，
        // 生命周期独立，适合双向并发转发。
        let (read, write) = self.stream.into_split();
        Some((Box::new(ReadHalfConn(read)), Box::new(WriteHalfConn(write))))
    }
}

/// 系统 TCP 监听器。
struct TcpAcceptor {
    listener: TcpListener,
}

impl StreamAcceptor for TcpAcceptor {
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
        Box::pin(async move {
            let (stream, peer) = self.listener.accept().await?;
            let _ = stream.set_nodelay(true);
            Ok((
                Box::new(TcpConn { stream }) as BoxStreamConn,
                Target::Ip(peer),
            ))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.listener.local_addr().ok().map(Endpoint::direct)
    }
}

/// 系统 UDP 通道。
struct OsDatagram {
    udp: UdpSocket,
}

impl Datagram for OsDatagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        let addr = match dst {
            Endpoint::Direct { addr } => Ok(addr),
            Endpoint::Overlay { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "OsTransport 不能发送到 Overlay 端点",
            )),
        };
        Box::pin(async move { self.udp.send_to(buf, addr?).await })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (n, from) = self.udp.recv_from(buf).await?;
            Ok((n, Endpoint::direct(from)))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.udp.local_addr().ok().map(Endpoint::direct)
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    #[test]
    fn requires_multiple_networks_and_clears_on_success() {
        let mut failures = RouteFailures::default();
        for i in 1..=4 {
            failures.record([8, 8, 8, i].into(), Some(io::ErrorKind::NetworkUnreachable));
            failures.record([9, 9, i, 1].into(), Some(io::ErrorKind::TimedOut));
        }
        assert!(!failures.unreachable());
        for i in [1, 2] {
            failures.record([9, 9, i, 1].into(), Some(io::ErrorKind::NetworkUnreachable));
        }
        assert!(failures.unreachable());
        failures.record([8, 8, 4, 4].into(), None);
        assert!(!failures.unreachable());
    }
}
