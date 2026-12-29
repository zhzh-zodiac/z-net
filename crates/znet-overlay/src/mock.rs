//! 内存 Mock 覆盖网：让 daemon / transport 的测试**不依赖 EasyTier**。
//!
//! 提供两件东西：
//!
//! - [`MockEasyTierProvider`]：可编程的对端列表 / 子网路由 / 启动失败注入，
//!   用来测实例生命周期与路由汇总；
//! - [`MockDataPlane`]：内存虚拟 Socket（TCP 回显流、可注入入站连接、UDP 端口互通），
//!   用来测 `OverlayTransport`。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use znet_core::{Endpoint, NetResult, Target};
use znet_transport::{
    BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, StreamAcceptor, StreamConn,
};

use crate::config::EasyTierConfig;
use crate::provider::{EasyTierProvider, OverlayDataPlane, OverlayStatus, PeerInfo};
use crate::routes::SubnetRoute;

// --------------------------------------------------------------- provider mock

struct MockState {
    running: bool,
    config: Option<EasyTierConfig>,
    peers: Vec<PeerInfo>,
    extra_routes: Vec<SubnetRoute>,
    fail_start: Option<String>,
    fail_stop: Option<String>,
}

/// 可编程的 EasyTier provider 替身。
pub struct MockEasyTierProvider {
    state: Mutex<MockState>,
    plane: Arc<MockDataPlane>,
    start_calls: AtomicUsize,
    stop_calls: AtomicUsize,
}

impl Default for MockEasyTierProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEasyTierProvider {
    /// 空实例：未启动、无对端。
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockState {
                running: false,
                config: None,
                peers: Vec::new(),
                extra_routes: Vec::new(),
                fail_start: None,
                fail_stop: None,
            }),
            plane: Arc::new(MockDataPlane::new()),
            start_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
        }
    }

    /// 预设对端列表。
    pub fn with_peers<I>(self, peers: I) -> Self
    where
        I: IntoIterator<Item = PeerInfo>,
    {
        self.state.lock().unwrap().peers = peers.into_iter().collect();
        self
    }

    /// 追加「不挂在任何 peer 上」的路由（模拟上游路由表直出）。
    pub fn with_routes<I>(self, routes: I) -> Self
    where
        I: IntoIterator<Item = SubnetRoute>,
    {
        self.state.lock().unwrap().extra_routes = routes.into_iter().collect();
        self
    }

    /// 让下一次 `start` 失败（测生命周期回滚）。
    pub fn failing_start(self, message: impl Into<String>) -> Self {
        self.fail_next_start(message);
        self
    }

    pub fn fail_next_start(&self, message: impl Into<String>) {
        self.state.lock().unwrap().fail_start = Some(message.into());
    }

    pub fn fail_next_stop(&self, message: impl Into<String>) {
        self.state.lock().unwrap().fail_stop = Some(message.into());
    }

    /// 底层数据面，便于测试注入入站连接。
    pub fn plane(&self) -> Arc<MockDataPlane> {
        Arc::clone(&self.plane)
    }

    /// 最近一次 `start` 收到的配置。
    pub fn started_config(&self) -> Option<EasyTierConfig> {
        self.state.lock().unwrap().config.clone()
    }

    pub fn start_calls(&self) -> usize {
        self.start_calls.load(Ordering::SeqCst)
    }

    pub fn stop_calls(&self) -> usize {
        self.stop_calls.load(Ordering::SeqCst)
    }
}

impl EasyTierProvider for MockEasyTierProvider {
    fn name(&self) -> &str {
        "easytier-mock"
    }

    fn start(&self, config: &EasyTierConfig) -> NetResult<()> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        let mut state = self.state.lock().unwrap();
        if let Some(message) = state.fail_start.take() {
            return Err(znet_core::NetError::Other(message));
        }
        state.config = Some(config.clone());
        state.running = true;
        Ok(())
    }

    fn stop(&self) -> NetResult<()> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        let mut state = self.state.lock().unwrap();
        if let Some(message) = state.fail_stop.take() {
            return Err(znet_core::NetError::Other(message));
        }
        state.running = false;
        Ok(())
    }

    fn is_alive(&self) -> bool {
        self.state.lock().unwrap().running
    }

    fn status(&self) -> NetResult<OverlayStatus> {
        let state = self.state.lock().unwrap();
        let virtual_ipv4 = state.config.as_ref().map(|c| c.ipv4.trunc());
        Ok(OverlayStatus {
            running: state.running,
            virtual_ipv4,
            peer_count: if state.running { state.peers.len() } else { 0 },
            subnet_route_count: if state.running {
                state.extra_routes.len()
                    + state
                        .peers
                        .iter()
                        .map(|p| p.subnet_routes.len())
                        .sum::<usize>()
            } else {
                0
            },
        })
    }

    fn peers(&self) -> NetResult<Vec<PeerInfo>> {
        let state = self.state.lock().unwrap();
        if state.running {
            Ok(state.peers.clone())
        } else {
            Ok(Vec::new())
        }
    }

    fn subnet_routes(&self) -> NetResult<Vec<SubnetRoute>> {
        let state = self.state.lock().unwrap();
        if !state.running {
            return Ok(Vec::new());
        }
        let mut routes = state.extra_routes.clone();
        for peer in &state.peers {
            for cidr in &peer.subnet_routes {
                routes.push(SubnetRoute::new(*cidr, peer.peer_id, peer.vip));
            }
        }
        Ok(routes)
    }

    fn data_plane(&self) -> Option<Arc<dyn OverlayDataPlane>> {
        if self.state.lock().unwrap().running {
            Some(self.plane.clone())
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------- data plane

#[derive(Default)]
struct PlaneState {
    listeners: HashMap<u16, tokio::sync::mpsc::UnboundedSender<(BoxStreamConn, Target)>>,
    udp: HashMap<u16, Arc<UdpInbox>>,
    dialed: Vec<SocketAddr>,
}

/// 内存虚拟 Socket 数据面。
#[derive(Default)]
pub struct MockDataPlane {
    inner: Arc<Mutex<PlaneState>>,
}

impl MockDataPlane {
    pub fn new() -> Self {
        Self::default()
    }

    /// 最近一次 `connect_tcp` 的目标。
    pub fn last_dial(&self) -> Option<SocketAddr> {
        self.inner.lock().unwrap().dialed.last().copied()
    }

    /// 已发生的拨号次数。
    pub fn dial_count(&self) -> usize {
        self.inner.lock().unwrap().dialed.len()
    }

    /// 向某个已监听的虚拟端口注入一条入站连接。
    pub fn enqueue_inbound(&self, port: u16, conn: BoxStreamConn, target: Target) -> bool {
        let state = self.inner.lock().unwrap();
        match state.listeners.get(&port) {
            Some(tx) => tx.send((conn, target)).is_ok(),
            None => false,
        }
    }
}

impl OverlayDataPlane for MockDataPlane {
    fn connect_tcp(&self, dst: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamConn>> {
        let mut state = self.inner.lock().unwrap();
        state.dialed.push(dst);
        drop(state);
        Box::pin(async move { Ok(Box::new(MockStream::new()) as BoxStreamConn) })
    }

    fn listen_tcp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamAcceptor>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.inner
            .lock()
            .unwrap()
            .listeners
            .insert(local.port(), tx);
        Box::pin(async move { Ok(Box::new(MockAcceptor { rx, local }) as BoxStreamAcceptor) })
    }

    fn bind_udp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxDatagram>> {
        let inbox = Arc::new(UdpInbox::default());
        self.inner
            .lock()
            .unwrap()
            .udp
            .insert(local.port(), Arc::clone(&inbox));
        let plane = Arc::clone(&self.inner);
        Box::pin(async move {
            Ok(Box::new(MockDatagram {
                local,
                inbox,
                plane,
            }) as BoxDatagram)
        })
    }
}

/// 内存回显流：写入的字节立即可被读出。
///
/// 足以验证 `StreamConn` 契约（读写 / 关闭 / 半关闭语义），不模拟时序。
pub struct MockStream {
    buf: Arc<Mutex<VecDeque<u8>>>,
    closed: Arc<AtomicBool>,
}

impl Default for MockStream {
    fn default() -> Self {
        Self::new()
    }
}

impl MockStream {
    pub fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(VecDeque::new())),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 直接预置待读数据（模拟对端已发送）。
    pub fn with_input(bytes: &[u8]) -> Self {
        let stream = Self::new();
        stream.buf.lock().unwrap().extend(bytes);
        stream
    }

    /// 从外部关闭（模拟对端 FIN）。
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// 缓冲区现有字节数。
    pub fn pending(&self) -> usize {
        self.buf.lock().unwrap().len()
    }
}

impl StreamConn for MockStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        let available = {
            let mut queue = self.buf.lock().unwrap();
            let n = queue.len().min(buf.len());
            for slot in buf.iter_mut().take(n) {
                *slot = queue.pop_front().unwrap_or(0);
            }
            n
        };
        let closed = self.closed.load(Ordering::SeqCst);
        Box::pin(async move {
            if available == 0 && closed {
                return Ok(0);
            }
            Ok(available)
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        let closed = self.closed.load(Ordering::SeqCst);
        Box::pin(async move {
            if closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mock stream closed",
                ));
            }
            self.buf.lock().unwrap().extend(buf.iter().copied());
            Ok(())
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        self.closed.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

struct MockAcceptor {
    rx: tokio::sync::mpsc::UnboundedReceiver<(BoxStreamConn, Target)>,
    local: SocketAddr,
}

impl StreamAcceptor for MockAcceptor {
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
        Box::pin(async move {
            self.rx.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "mock acceptor closed")
            })
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::overlay(self.local.ip(), self.local.port()))
    }
}

#[derive(Default)]
struct UdpInbox {
    queue: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
}

impl UdpInbox {
    fn push(&self, payload: Vec<u8>, from: SocketAddr) {
        self.queue.lock().unwrap().push_back((payload, from));
    }

    fn pop(&self) -> Option<(Vec<u8>, SocketAddr)> {
        self.queue.lock().unwrap().pop_front()
    }
}

struct MockDatagram {
    local: SocketAddr,
    inbox: Arc<UdpInbox>,
    plane: Arc<Mutex<PlaneState>>,
}

impl Datagram for MockDatagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        let local = self.local;
        let target = match dst {
            Endpoint::Overlay { ip, port } => Some(SocketAddr::new(ip, port)),
            Endpoint::Direct { .. } => None,
        };
        let peer = target.and_then(|target| {
            self.plane
                .lock()
                .unwrap()
                .udp
                .get(&target.port())
                .cloned()
                .map(|inbox| (inbox, target))
        });
        Box::pin(async move {
            match peer {
                Some((inbox, target)) => {
                    inbox.push(buf.to_vec(), local);
                    let _ = target;
                    Ok(buf.len())
                }
                None => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no mock udp socket bound on that virtual port",
                )),
            }
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        let datagram = self.inbox.pop();
        Box::pin(async move {
            match datagram {
                Some((payload, from)) => {
                    let n = payload.len().min(buf.len());
                    buf[..n].copy_from_slice(&payload[..n]);
                    Ok((n, Endpoint::overlay(from.ip(), from.port())))
                }
                None => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "no pending mock datagram",
                )),
            }
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::overlay(self.local.ip(), self.local.port()))
    }
}

/// 便捷构造：虚拟 IP + 端口。
pub fn overlay_endpoint(ip: &str, port: u16) -> Endpoint {
    let ip: IpAddr = ip.parse().expect("valid ip literal");
    Endpoint::overlay(ip, port)
}
