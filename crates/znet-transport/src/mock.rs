//! 内存传输实现：脱离 EasyTier 与真实网卡做全链路测试。
//!
//! 设计目标只有一个——**让 `znet-proxy` / `znet-stack` 的端到端测试不碰真网络**，
//! 同时保持与 `OsTransport` 完全一致的 `Transport` 语义：
//!
//! - `listen` 在虚拟网络里注册一个地址，`dial` 到同一地址即得到配对的字节流；
//! - `bind_udp` 注册一个虚拟 UDP 端口，`send_to` 直接投递到目标端口队列；
//! - 所有端点都在同一进程内，`MockTransport::clone()` 共享同一张虚拟网。
//!
//! 地址语义仍是普通 `SocketAddr`，因此代理协议代码完全意识不到自己跑在内存里。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use znet_core::{Endpoint, NetError, NetResult, Target};

use crate::datagram::Datagram;
use crate::stream::{BoxStreamAcceptor, BoxStreamConn, StreamAcceptor, StreamConn};
use crate::BoxFuture;

/// 每条内存 TCP 连接的缓冲区。够跑百 KB 级转发测试，又不至于让并发测试吃满内存。
const STREAM_BUF: usize = 64 * 1024;
/// 监听 backlog：dial 与 accept 解耦，允许并发建连而不立即阻塞。
const LISTEN_BACKLOG: usize = 64;
/// 每个 UDP 端点的待收队列深度。
const UDP_QUEUE: usize = 256;
/// 内存 UDP 单包上限。真实链路由 MTU 决定，这里只防测试里无界增长。
const UDP_MAX_DATAGRAM: usize = 64 * 1024;
/// 端口 0 分配时的起始端口，避开系统常用端口。
const EPHEMERAL_BASE: u16 = 20_000;

/// 一条等待被 `accept` 的连接。
struct PendingConn {
    conn: BoxStreamConn,
    peer: Target,
}

/// 一个等待被 `recv_from` 取走的数据报。
type PendingDatagram = (Vec<u8>, Endpoint);

/// 共享的虚拟网络。多个 `MockTransport` 可以挂在同一张网上。
#[derive(Default)]
struct MockState {
    tcp: HashMap<SocketAddr, mpsc::Sender<PendingConn>>,
    udp: HashMap<SocketAddr, mpsc::Sender<PendingDatagram>>,
    /// 给 dial 的调用方分配一个合成的本地地址，让 `accept` 能回报合理对端。
    next_client_port: u16,
}

impl MockState {
    fn alloc_client_addr(&mut self) -> SocketAddr {
        let port = self.next_client_port.max(40_000);
        // 40000..=65535 循环；真实测试里不可能用尽。
        self.next_client_port = if port >= u16::MAX { 40_000 } else { port + 1 };
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    /// 为 `port == 0` 的绑定分配一个尚未占用的端口。
    fn alloc_port(&self, ip: IpAddr, used: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        let total = u16::MAX - EPHEMERAL_BASE + 1;
        for offset in 0..total {
            let candidate = SocketAddr::new(ip, EPHEMERAL_BASE + offset);
            if !used(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// 一张可克隆的虚拟网络。
#[derive(Clone, Default)]
pub struct MockNet {
    inner: Arc<Mutex<MockState>>,
}

impl MockNet {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MockState> {
        // 只有在本进程内持有锁时短暂 panic 才会中毒；直接恢复而不是二次 panic。
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 内存 [`Transport`](crate::Transport) 实现。
#[derive(Clone, Default)]
pub struct MockTransport {
    net: MockNet,
}

impl MockTransport {
    /// 新建一张独立虚拟网。
    pub fn new() -> Self {
        Self::default()
    }

    /// 挂到已有虚拟网（与服务端共享同一张网）。
    pub fn with_net(net: MockNet) -> Self {
        Self { net }
    }

    /// 当前虚拟网，可用于构造第二个 transport。
    pub fn net(&self) -> MockNet {
        self.net.clone()
    }

    /// 便捷方法：拨号到 `addr`。
    pub fn dial_addr(&self, addr: SocketAddr) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        crate::Transport::dial(self, Endpoint::direct(addr))
    }

    /// 便捷方法：监听 `addr`。
    pub fn listen_addr(&self, addr: SocketAddr) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        crate::Transport::listen(self, Endpoint::direct(addr))
    }

    /// 便捷方法：绑定 `addr` 的 UDP 通道。
    pub fn bind_udp_addr(&self, addr: SocketAddr) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
        crate::Transport::bind_udp(self, Endpoint::direct(addr))
    }
}

/// 真实 socket 的语义：绑定在 `0.0.0.0`（或 `::`）的端点接受任意本机地址的
/// 连接/数据报。代理服务端常用 `0.0.0.0:port` 作为 UDP 中继地址，客户端却按
/// 代理的实际 IP 发送，因此查找时要有一次通配回退。
fn wildcard_of(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port()),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port()),
    }
}

fn require_direct(endpoint: Endpoint) -> NetResult<SocketAddr> {
    endpoint.as_socket_addr().ok_or_else(|| {
        NetError::Unsupported(format!(
            "MockTransport 只能承载 Direct 端点，收到 {endpoint}"
        ))
    })
}

impl crate::Transport for MockTransport {
    fn name(&self) -> &str {
        "mock"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            let addr = require_direct(dst)?;
            let sender = {
                let mut state = self.net.lock();
                let sender = state
                    .tcp
                    .get(&addr)
                    .or_else(|| state.tcp.get(&wildcard_of(addr)))
                    .cloned();
                sender.map(|s| (s, state.alloc_client_addr()))
            };
            let Some((sender, client_addr)) = sender else {
                return Err(NetError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("mock: no listener at {addr}"),
                )));
            };

            let (client, server) = tokio::io::duplex(STREAM_BUF);
            let pending = PendingConn {
                conn: Box::new(MockStream { inner: server }),
                peer: Target::Ip(client_addr),
            };
            sender.send(pending).await.map_err(|_| {
                NetError::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("mock: listener at {addr} went away"),
                ))
            })?;
            Ok(Box::new(MockStream { inner: client }) as BoxStreamConn)
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        Box::pin(async move {
            let addr = require_direct(local)?;
            let mut state = self.net.lock();
            let addr = if addr.port() == 0 {
                let used = |candidate: &SocketAddr| {
                    state.tcp.contains_key(candidate) || state.udp.contains_key(candidate)
                };
                state.alloc_port(addr.ip(), used).ok_or_else(|| {
                    NetError::Io(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "mock: no free ephemeral port",
                    ))
                })?
            } else {
                addr
            };
            if state.tcp.contains_key(&addr) || state.udp.contains_key(&addr) {
                return Err(NetError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("mock: {addr} already bound"),
                )));
            }
            let (tx, rx) = mpsc::channel(LISTEN_BACKLOG);
            state.tcp.insert(addr, tx);
            Ok(Box::new(MockAcceptor { rx, local: addr }) as BoxStreamAcceptor)
        })
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
        Box::pin(async move {
            let addr = require_direct(local)?;
            let mut state = self.net.lock();
            let addr = if addr.port() == 0 {
                let used = |candidate: &SocketAddr| {
                    state.tcp.contains_key(candidate) || state.udp.contains_key(candidate)
                };
                state.alloc_port(addr.ip(), used).ok_or_else(|| {
                    NetError::Io(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "mock: no free ephemeral port",
                    ))
                })?
            } else {
                addr
            };
            if state.tcp.contains_key(&addr) || state.udp.contains_key(&addr) {
                return Err(NetError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("mock: {addr} already bound"),
                )));
            }
            let (tx, rx) = mpsc::channel(UDP_QUEUE);
            state.udp.insert(addr, tx);
            Ok(Box::new(MockDatagram {
                net: self.net.clone(),
                local: addr,
                rx,
            }) as Box<dyn Datagram>)
        })
    }
}

/// 内存 TCP 连接。
struct MockStream {
    inner: DuplexStream,
}

impl StreamConn for MockStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.inner.read(buf))
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(self.inner.write_all(buf))
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    fn into_split(
        self: Box<Self>,
    ) -> Option<(
        Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    )> {
        let (read, write) = tokio::io::split(self.inner);
        Some((Box::new(read), Box::new(write)))
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let (read, write) = tokio::io::split(self.inner);
        Some((
            Box::new(MockHalf {
                inner: MockHalfInner::Read(read),
            }),
            Box::new(MockHalf {
                inner: MockHalfInner::Write(write),
            }),
        ))
    }
}

/// 内存连接的一半：`tokio::io::split` 的两侧分别是纯读/纯写，
/// 统一用一个枚举包住，避免为两个方向各写一份实现。
struct MockHalf {
    inner: MockHalfInner,
}

enum MockHalfInner {
    Read(tokio::io::ReadHalf<DuplexStream>),
    Write(tokio::io::WriteHalf<DuplexStream>),
}

impl StreamConn for MockHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match &mut self.inner {
                MockHalfInner::Read(r) => r.read(buf).await,
                MockHalfInner::Write(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "write half cannot read",
                )),
            }
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            match &mut self.inner {
                MockHalfInner::Write(w) => w.write_all(buf).await,
                MockHalfInner::Read(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "read half cannot write",
                )),
            }
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            match &mut self.inner {
                MockHalfInner::Write(w) => w.shutdown().await,
                MockHalfInner::Read(_) => Ok(()),
            }
        })
    }
}

/// 内存 TCP 监听器。
struct MockAcceptor {
    rx: mpsc::Receiver<PendingConn>,
    local: SocketAddr,
}

impl StreamAcceptor for MockAcceptor {
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
        Box::pin(async move {
            let pending =
                self.rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "mock listener closed")
                })?;
            Ok((pending.conn, pending.peer))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::direct(self.local))
    }
}

/// 内存 UDP 通道。
struct MockDatagram {
    net: MockNet,
    local: SocketAddr,
    rx: mpsc::Receiver<PendingDatagram>,
}

impl Datagram for MockDatagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let Endpoint::Direct { addr } = dst else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "MockTransport 不能发送到 Overlay 端点",
                ));
            };
            if buf.len() > UDP_MAX_DATAGRAM {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("mock datagram of {} bytes exceeds limit", buf.len()),
                ));
            }
            let sender = {
                let state = self.net.lock();
                state
                    .udp
                    .get(&addr)
                    .or_else(|| state.udp.get(&wildcard_of(addr)))
                    .cloned()
            };
            let Some(sender) = sender else {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("mock: no udp endpoint at {addr}"),
                ));
            };
            let len = buf.len();
            sender
                .send((buf.to_vec(), Endpoint::direct(self.local)))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("mock: udp endpoint {addr} went away"),
                    )
                })?;
            Ok(len)
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (data, from) = self.rx.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "mock udp channel closed")
            })?;
            if data.len() > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "mock: receive buffer of {} bytes too small for {}-byte datagram",
                        buf.len(),
                        data.len()
                    ),
                ));
            }
            buf[..data.len()].copy_from_slice(&data);
            Ok((data.len(), from))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::direct(self.local))
    }
}
