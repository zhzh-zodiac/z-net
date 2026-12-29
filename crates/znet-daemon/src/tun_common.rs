//! Windows 与 macOS 共用的单 TUN 数据面工具。
//!
//! 包含：
//! - Fake-IP 判定与虚拟 DNS 地址（`198.18.0.1`）
//! - 组播/广播/链路本地 UDP 忽略过滤
//! - 有界可复用 `UdpSessionTable`（稳定本地端口、多回包、空闲/满容回收）
//! - 并发受限的 Bypass DNS 上游异步转发（经物理网卡绑定 `Transport` 防环路）
//! - ICMP Port Unreachable 构造（让浏览器对 Fake-IP / 代理 QUIC `<1ms` 回退 TCP）

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use znet_core::{Endpoint, NetError, Target};
use znet_daemon::conns::{Cancellation, ConnectionRegistry};
use znet_daemon::diagnostics::{self, Counter, Observation, Observer};
use znet_daemon::forward::{LineRouter, UdpDialPlan, UdpRegistration};
use znet_daemon::metrics::MetricHandle;
use znet_daemon::pipeline::{SceneRoute, SceneRouter, SharedDns};
use znet_overlay::OverlayRoutes;
use znet_platform::SocketProto;
use znet_stack::dns::is_fake_ip;
use znet_stack::{build_udp, UdpDatagram, UdpKey, UDP_MTU};
use znet_transport::{BoxDatagram, Transport};

/// z-net 代理 TUN 专用内部链路地址（`100.127.255.1/30`）。
///
/// 独立于 `FakeIpPool`（`198.18.0.0/15`）以及 EasyTier 虚拟网段（如 `10.144.0.0/24`），
/// 避免把假 IP 或组网 VIP 当成本机回环地址。
#[allow(dead_code)]
pub(super) const PROXY_TUN_IPV4: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 1);
#[allow(dead_code)]
pub(super) const PROXY_TUN_PREFIX: u8 = 30;
#[allow(dead_code)]
pub(super) const PROXY_TUN_NET: &str = "100.127.255.0/30";

/// 系统 DNS 接管后指向的虚拟 DNS 地址（位于 Fake-IP 网段 `198.18.0.0/15` 内）。
///
/// 发往该地址的 UDP:53 请求进入 TUN 后由内置 `DnsInterceptor` 拦截；
/// 不占用宿主机 53 端口，也不会走回环 `lo0` 绕过 TUN。
#[allow(dead_code)]
pub(super) const FAKE_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Virtual routes owned by the proxy TUN on macOS and Windows.
#[cfg(any(target_os = "macos", windows, test))]
pub(super) fn proxy_virtual_routes(dns: &znet_daemon::config::DnsConfig) -> Vec<IpNet> {
    use znet_stack::dns::{FAKE_IP_BASE, FAKE_IP_PREFIX_LEN};

    let mut routes = vec![PROXY_TUN_NET.parse().expect("valid proxy TUN network")];
    if dns.enabled {
        let configured = dns.fake_ip_range.trunc();
        let pool = IpNet::new(FAKE_IP_BASE.into(), FAKE_IP_PREFIX_LEN).expect("valid fake IP pool");
        // The built-in allocator and system DNS both use the pool's network.
        if !configured.contains(&pool) {
            routes.push(pool);
        }
        if !routes.iter().any(|route| route.contains(&configured)) {
            routes.push(configured);
        }
    }
    routes
}

/// 并发 Bypass DNS 请求上限，防止 DNS 风暴堆积无界任务。
pub(super) const MAX_BYPASS_DNS_CONCURRENCY: usize = 64;

/// 判定原始 IP 报文是否为 TCP（IPv4 proto=6 或 IPv6 next-header=6）。
pub(super) fn is_tcp(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&6),
        Some(6) => packet.get(6) == Some(&6),
        _ => false,
    }
}

/// 判定 UDP 目的地址是否为无需转发的本地链路/组播/广播/回环地址。
pub(super) fn is_ignored_udp_dst(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.segments()[0] & 0xffc0 == 0xfe80,
        }
}

/// 仅提取远端对端公告的子网（跳过 `/0`、`/1` 出口接管路由，并排除与本机发布子网重叠的网段，
/// 防止本机发布的 LAN 网段被误写入本机 TUN 路由从而劫持本机局域网）。
pub(super) fn remote_overlay_subnets(
    routes: &OverlayRoutes,
    local_subnets: &[IpNet],
) -> Vec<IpNet> {
    let mut out = Vec::new();
    for route in routes.sorted() {
        let cidr = route.cidr.trunc();
        if cidr.prefix_len() <= 1 {
            continue;
        }
        let overlaps_local = local_subnets.iter().any(|local| {
            let local = local.trunc();
            local.contains(&cidr) || cidr.contains(&local)
        });
        if overlaps_local || out.contains(&cidr) {
            continue;
        }
        out.push(cidr);
    }
    out
}

/// 将未命中的 DNS 查询（如 `fake_ip_filter` 放行的内网域名）经绑定物理网卡的
/// `transport` 转发给上游真实 DNS 服务器，并封装成 UDP/IP 回包写回 TUN。
pub(super) async fn bypass_dns(
    transport: &Arc<dyn Transport>,
    packet: &UdpDatagram,
    upstreams: &[SocketAddr],
) -> Result<Vec<u8>, String> {
    let query = forwarding_question(&packet.payload)?;
    let deadline = Instant::now() + DNS_FORWARD_TIMEOUT;
    let mut errors = Vec::new();
    for (index, &addr) in upstreams.iter().enumerate() {
        let upstream = Endpoint::direct(addr);
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // Reserve time for fallback servers within the same total budget.
        let attempt = now + (deadline - now) / (upstreams.len() - index) as u32;
        match tokio::time::timeout_at(
            attempt,
            forward_dns(
                transport,
                packet,
                &query,
                Endpoint::direct(wildcard(addr)),
                upstream,
            ),
        )
        .await
        {
            Ok(Ok(reply)) => return Ok(reply),
            Ok(Err(err)) => errors.push(format!("{upstream}: {err}")),
            Err(_) => errors.push(format!("{upstream}: timed out")),
        }
    }
    Err(format!("no DNS upstream answered: {}", errors.join(", ")))
}

const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(3);

fn forwarding_question(payload: &[u8]) -> Result<znet_stack::dns::DnsQuery, String> {
    let query = znet_stack::dns::parse_query(payload).map_err(|err| err.to_string())?;
    if payload[4..6] != [0, 1] {
        return Err("DNS forwarding requires exactly one question".into());
    }
    // With one question there is no preceding domain name to reference.
    let mut name = &query.question()[..query.question().len() - 4];
    loop {
        match name.split_first() {
            Some((&0, [])) => break,
            Some((&len, labels)) if (1..=63).contains(&len) => {
                name = labels
                    .get(usize::from(len)..)
                    .ok_or("truncated DNS question name")?;
            }
            _ => return Err("invalid DNS question name".into()),
        }
    }
    Ok(query)
}

fn matches_dns_response(query: &znet_stack::dns::DnsQuery, answer: &[u8]) -> bool {
    answer.len() >= 12
        && answer[0..2] == query.id.to_be_bytes()
        && answer[2] & 0x80 != 0
        && answer[2] & 0x78 == (query.flags >> 8) as u8 & 0x78
        && answer[4..6] == [0, 1]
        && answer
            .get(12..12 + query.question().len())
            .is_some_and(|question| {
                let name_end = question.len() - 4;
                question[..name_end].eq_ignore_ascii_case(&query.question()[..name_end])
                    && question[name_end..] == query.question()[name_end..]
            })
}

async fn forward_dns(
    transport: &Arc<dyn Transport>,
    packet: &UdpDatagram,
    query: &znet_stack::dns::DnsQuery,
    bind: Endpoint,
    upstream: Endpoint,
) -> Result<Vec<u8>, String> {
    let mut socket = transport
        .bind_udp(bind)
        .await
        .map_err(|err| err.to_string())?;
    socket
        .send_to(&packet.payload, upstream)
        .await
        .map_err(|err| err.to_string())?;
    // Use a full UDP payload buffer so a truncated datagram cannot pass as a valid reply.
    let mut answer = vec![0; 65_535];
    loop {
        let (size, source) = socket
            .recv_from(&mut answer)
            .await
            .map_err(|err| err.to_string())?;
        if source == upstream && matches_dns_response(query, &answer[..size]) {
            return build_udp(packet.dst, packet.src, &answer[..size])
                .map_err(|err| err.to_string());
        }
        // A continuously ready transport must still yield to the timeout and cancellation.
        tokio::task::yield_now().await;
    }
}

/// EasyTier 内置 MagicDNS 监听地址。
pub(super) const EASYTIER_MAGIC_DNS_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 101)), 53);

/// 判定 DNS 查询域名是否命中 EasyTier MagicDNS 后缀（默认 `et.net`）。
pub(super) fn matches_magic_dns_zone(payload: &[u8], zone: &str) -> bool {
    let zone = zone.trim().trim_matches('.').to_ascii_lowercase();
    if zone.is_empty() {
        return false;
    }
    let Ok(query) = znet_stack::dns::parse_query(payload) else {
        return false;
    };
    let domain = query.name.trim_end_matches('.').to_ascii_lowercase();
    domain == zone || domain.ends_with(&format!(".{zone}"))
}

pub(super) type DnsJobs = JoinSet<(
    u64,
    Option<Vec<u8>>,
    Option<znet_daemon::desktop_links::DnsGuard>,
)>;

/// Forward MagicDNS through EasyTier's overlay interface.
pub(super) fn spawn_magic_dns(
    jobs: &mut DnsJobs,
    generation: u64,
    transport: Arc<dyn Transport>,
    datagram: UdpDatagram,
) {
    if jobs.len() >= MAX_BYPASS_DNS_CONCURRENCY {
        return;
    }
    jobs.spawn(async move {
        let result = tokio::time::timeout(DNS_FORWARD_TIMEOUT, async {
            let query = forwarding_question(&datagram.payload)?;
            let upstream =
                Endpoint::overlay(EASYTIER_MAGIC_DNS_ADDR.ip(), EASYTIER_MAGIC_DNS_ADDR.port());
            forward_dns(&transport, &datagram, &query, upstream, upstream).await
        })
        .await;
        (generation, result.ok().and_then(Result::ok), None)
    });
}

pub(super) fn spawn_bypass_dns(
    jobs: &mut DnsJobs,
    generation: u64,
    transport: Arc<dyn Transport>,
    datagram: UdpDatagram,
    upstreams: Vec<SocketAddr>,
) {
    if jobs.len() >= MAX_BYPASS_DNS_CONCURRENCY {
        return;
    }
    jobs.spawn(async move {
        let reply = bypass_dns(&transport, &datagram, &upstreams).await.ok();
        (generation, reply, None)
    });
}

fn wildcard(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    }
}

// Both the routing task and the shared cone socket can advance a flow's deadline.
struct FlowActivity {
    start: Instant,
    elapsed_us: AtomicU64,
}

impl FlowActivity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            elapsed_us: AtomicU64::new(0),
        })
    }

    fn touch(&self, now: Instant) {
        self.elapsed_us.fetch_max(
            now.duration_since(self.start).as_micros() as u64,
            Ordering::Relaxed,
        );
    }

    fn last(&self) -> Instant {
        self.start + Duration::from_micros(self.elapsed_us.load(Ordering::Relaxed))
    }
}

struct UdpSession {
    uplink: mpsc::Sender<Vec<u8>>,
    activity: Arc<FlowActivity>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

/// 有界可复用的 UDP 会话表：按四元组 `(src, dst)` 维持单一出站 socket 与后台收发任务。
pub(super) struct UdpSessionTable {
    sessions: HashMap<UdpKey, UdpSession>,
    capacity: usize,
    idle: Duration,
    transport: Arc<dyn Transport>,
    overlay: bool,
    replies: mpsc::Sender<Vec<u8>>,
}

impl UdpSessionTable {
    pub(super) fn new(
        transport: Arc<dyn Transport>,
        overlay: bool,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::with_limits(transport, overlay, replies, 512, Duration::from_secs(60))
    }

    pub(super) fn with_limits(
        transport: Arc<dyn Transport>,
        overlay: bool,
        replies: mpsc::Sender<Vec<u8>>,
        capacity: usize,
        idle: Duration,
    ) -> Self {
        Self {
            sessions: HashMap::new(),
            capacity: capacity.max(1),
            idle,
            transport,
            overlay,
            replies,
        }
    }

    pub(super) fn clear(&mut self) {
        self.sessions.clear();
    }

    pub(super) fn purge_finished(&mut self) {
        self.sessions.retain(|_, s| !s.worker.is_finished());
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.sessions.len()
    }

    pub(super) fn forward(&mut self, packet: UdpDatagram) {
        if packet.check_mtu().is_err() {
            return;
        }
        let key = UdpKey::new(packet.src, packet.dst);
        if let Some(session) = self.sessions.get(&key) {
            if !session.uplink.is_closed() {
                let _ = session.uplink.try_send(packet.payload);
                return;
            }
            self.sessions.remove(&key);
        }
        if self.sessions.len() >= self.capacity {
            self.purge_finished();
            if self.sessions.len() >= self.capacity {
                if let Some(oldest) = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.activity.last())
                    .map(|(k, _)| *k)
                {
                    self.sessions.remove(&oldest);
                }
            }
        }
        let (uplink, rx) = mpsc::channel(32);
        let _ = uplink.try_send(packet.payload);
        let activity = FlowActivity::new();
        let worker = tokio::spawn(udp_worker(
            key,
            Arc::clone(&self.transport),
            self.overlay,
            self.replies.clone(),
            rx,
            Arc::clone(&activity),
            self.idle,
        ));
        self.sessions.insert(
            key,
            UdpSession {
                uplink,
                activity,
                worker,
            },
        );
    }
}

async fn udp_worker(
    key: UdpKey,
    transport: Arc<dyn Transport>,
    overlay: bool,
    replies: mpsc::Sender<Vec<u8>>,
    mut uplink: mpsc::Receiver<Vec<u8>>,
    activity: Arc<FlowActivity>,
    idle: Duration,
) {
    let endpoint = |addr: SocketAddr| {
        if overlay {
            Endpoint::overlay(addr.ip(), addr.port())
        } else {
            Endpoint::direct(addr)
        }
    };
    let remote = endpoint(key.remote);
    let Ok(Ok(mut socket)) =
        tokio::time::timeout(idle, transport.bind_udp(endpoint(wildcard(key.remote)))).await
    else {
        return;
    };
    // One extra byte makes an oversized/truncated reply fail the MTU check.
    let mut buf = vec![0u8; UDP_MTU + 1];
    let mut deadline = Instant::now() + idle;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return,
            payload = uplink.recv() => {
                let Some(payload) = payload else { return; };
                if !matches!(
                    tokio::time::timeout_at(deadline, socket.send_to(&payload, remote)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
            }
            result = socket.recv_from(&mut buf) => {
                let Ok((len, source)) = result else { return; };
                if source != remote {
                    continue;
                }
                if let Ok(packet) = build_udp(key.remote, key.client, &buf[..len]) {
                    let _ = replies.try_send(packet);
                }
            }
        }
        let now = Instant::now();
        activity.touch(now);
        deadline = now + idle;
    }
}

const ROUTED_UDP_CAPACITY: usize = 512;
const ROUTED_UDP_IDLE: Duration = Duration::from_secs(60);
const UDP_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_PENDING_PACKETS: usize = 16;
const UDP_PENDING_FLOWS: usize = 64;

const CONE_POOL_CAPACITY: usize = 256;
const CONE_PENDING_BINDS: usize = 32;
const CONE_UPLINK_QUEUE: usize = 128;
const CONE_ALLOWED_IPS_PER_SOCKET: usize = 1024;
const CONE_SOCKET_IDLE: Duration = Duration::from_secs(120);
const CONE_PERMISSION_TTL: Duration = Duration::from_secs(120);
const CONE_SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ConeKey {
    path_token: u64,
    client: SocketAddr,
    is_ipv6: bool,
}

impl ConeKey {
    fn new(client: SocketAddr, remote: SocketAddr) -> Option<Self> {
        let mapped = |ip| matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
        (client.is_ipv4() == remote.is_ipv4() && !mapped(client.ip()) && !mapped(remote.ip()))
            .then_some(Self {
                client,
                path_token: 0,
                is_ipv6: remote.is_ipv6(),
            })
    }
}

#[derive(Clone)]
struct ConeSocketHandle {
    uplink: mpsc::Sender<ConeMsg>,
}

enum ConeMsg {
    Send {
        remote: SocketAddr,
        payload: Vec<u8>,
        flow: ConeFlow,
    },
    RemoveFlow {
        flow_id: u64,
        remote: SocketAddr,
    },
}

#[derive(Clone)]
struct ConeFlow {
    activity: Arc<FlowActivity>,
    id: u64,
    metric: Option<MetricHandle>,
    cancel: Arc<Cancellation>,
}

struct ConePermission {
    flow: ConeFlow,
    last_activity: Instant,
}

impl ConePermission {
    fn allows_reply(&self, now: Instant) -> bool {
        !self.flow.cancel.is_cancelled()
            && now.duration_since(self.last_activity) < CONE_PERMISSION_TTL
    }
}

enum ConeSocketState {
    Pending(watch::Receiver<Option<ConeSocketHandle>>),
    Ready(ConeSocketHandle),
}

struct ConeSocketEntry {
    id: u64,
    cancel: Arc<Cancellation>,
    state: ConeSocketState,
}

impl Drop for ConeSocketEntry {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[derive(Default)]
struct DirectConePoolInner {
    next_socket_id: u64,
    next_flow_id: u64,
    rejected_binds: u64,
    sockets: HashMap<ConeKey, ConeSocketEntry>,
}

impl DirectConePoolInner {
    fn purge_finished(&mut self) {
        self.sockets.retain(|_, entry| match &entry.state {
            ConeSocketState::Ready(handle) => !handle.uplink.is_closed(),
            ConeSocketState::Pending(_) => true,
        });
    }

    fn remove_socket(&mut self, key: ConeKey, id: u64) {
        if self.sockets.get(&key).is_some_and(|entry| entry.id == id) {
            self.sockets.remove(&key);
        }
    }
}

#[derive(Clone, Default)]
struct DirectConePool(Arc<Mutex<DirectConePoolInner>>, Arc<AtomicU64>);

impl DirectConePool {
    fn generation(&self) -> u64 {
        self.1.load(Ordering::Acquire)
    }

    fn clear(&self) {
        let mut inner = self.0.lock().unwrap();
        self.1.fetch_add(1, Ordering::AcqRel);
        inner.sockets.clear();
    }

    fn purge_finished(&self) {
        self.0.lock().unwrap().purge_finished();
    }

    async fn get_or_bind(
        &self,
        key: ConeKey,
        generation: u64,
        transport: &Arc<dyn Transport>,
        replies: &mpsc::Sender<RoutedReply>,
        flow_cancel: &Cancellation,
        diagnostics: Option<&Observer>,
    ) -> Option<ConeSocketHandle> {
        let (mut pending, bind) = {
            let mut inner = self.0.lock().unwrap();
            if self.generation() != generation || flow_cancel.is_cancelled() {
                return None;
            }
            if let Some(entry) = inner.sockets.get(&key) {
                if matches!(&entry.state, ConeSocketState::Ready(handle) if handle.uplink.is_closed())
                {
                    inner.sockets.remove(&key);
                }
            }
            if let Some(entry) = inner.sockets.get(&key) {
                match &entry.state {
                    ConeSocketState::Ready(handle) => return Some(handle.clone()),
                    ConeSocketState::Pending(rx) => (rx.clone(), None),
                }
            } else {
                let pending_binds = inner
                    .sockets
                    .values()
                    .filter(|entry| matches!(entry.state, ConeSocketState::Pending(_)))
                    .count();
                if pending_binds >= CONE_PENDING_BINDS {
                    inner.rejected_binds += 1;
                    drop(inner);
                    record_counter(diagnostics, Counter::PendingLimit);
                    return None;
                }
                if inner.sockets.len() >= CONE_POOL_CAPACITY {
                    inner.purge_finished();
                }
                if inner.sockets.len() >= CONE_POOL_CAPACITY {
                    let idle = inner
                        .sockets
                        .iter()
                        .find_map(|(key, entry)| match &entry.state {
                            ConeSocketState::Ready(handle) if handle.uplink.strong_count() == 1 => {
                                Some(*key)
                            }
                            _ => None,
                        });
                    let Some(idle) = idle else {
                        inner.rejected_binds += 1;
                        drop(inner);
                        record_counter(diagnostics, Counter::PoolNoIdle);
                        return None;
                    };
                    inner.sockets.remove(&idle);
                }
                let id = inner.next_socket_id;
                inner.next_socket_id += 1;
                let cancel = Cancellation::new();
                let (publish, rx) = watch::channel(None);
                inner.sockets.insert(
                    key,
                    ConeSocketEntry {
                        id,
                        cancel: Arc::clone(&cancel),
                        state: ConeSocketState::Pending(rx.clone()),
                    },
                );
                let worker = ConeSocketWorker {
                    key,
                    id,
                    generation,
                    pool: self.clone(),
                    cancel,
                    replies: replies.clone(),
                    diagnostics: diagnostics.cloned(),
                };
                (rx, Some((worker, publish)))
            }
        };

        if let Some((worker, publish)) = bind {
            tokio::spawn(worker.bind_and_run(Arc::clone(transport), publish));
        }

        tokio::select! {
            biased;
            _ = flow_cancel.cancelled() => None,
            result = tokio::time::timeout(UDP_SETUP_TIMEOUT, pending.wait_for(Option::is_some)) => {
                let handle = result.ok()?.ok()?.clone()?;
                (self.generation() == generation).then_some(handle)
            }
        }
    }
}

fn record_counter(observer: Option<&Observer>, counter: Counter) {
    if let Some(observer) = observer {
        observer.record(Observation::Counter(counter));
    }
}

struct ConeSocketWorker {
    diagnostics: Option<Observer>,
    key: ConeKey,
    id: u64,
    generation: u64,
    pool: DirectConePool,
    cancel: Arc<Cancellation>,
    replies: mpsc::Sender<RoutedReply>,
}

impl Drop for ConeSocketWorker {
    fn drop(&mut self) {
        self.pool.0.lock().unwrap().remove_socket(self.key, self.id);
    }
}

impl ConeSocketWorker {
    async fn bind_and_run(
        self,
        transport: Arc<dyn Transport>,
        publish: watch::Sender<Option<ConeSocketHandle>>,
    ) {
        let bind = if self.key.is_ipv6 {
            Endpoint::direct(SocketAddr::from(([0; 8], 0)))
        } else {
            Endpoint::direct(SocketAddr::from(([0; 4], 0)))
        };
        let result = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return,
            result = tokio::time::timeout(UDP_SETUP_TIMEOUT, async { transport.bind_udp(bind).await }) => result,
        };
        let Ok(Ok(socket)) = result else {
            record_counter(
                self.diagnostics.as_ref(),
                if result.is_err() {
                    Counter::BindTimeout
                } else {
                    Counter::BindError
                },
            );
            // Drop the pending entry before notifying waiters so the next flow can retry.
            drop(self);
            return;
        };
        let (uplink, rx) = mpsc::channel(CONE_UPLINK_QUEUE);
        {
            let mut inner = self.pool.0.lock().unwrap();
            if self.pool.generation() != self.generation {
                return;
            }
            let Some(entry) = inner
                .sockets
                .get_mut(&self.key)
                .filter(|entry| entry.id == self.id)
            else {
                return;
            };
            let handle = ConeSocketHandle { uplink };
            entry.state = ConeSocketState::Ready(handle.clone());
            publish.send_replace(Some(handle));
        }
        drop(publish);
        self.run(socket, rx).await;
    }

    async fn run(&self, mut socket: BoxDatagram, mut rx: mpsc::Receiver<ConeMsg>) {
        let mut permissions: HashMap<SocketAddr, ConePermission> = HashMap::new();
        let mut removed = RemovedPermissions::default();
        let mut last_path_sample = None;
        let mut stranger_run = None;
        let mut deadline = Instant::now() + CONE_SOCKET_IDLE;
        let mut buf = vec![0; UDP_MTU + 1];
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => return,
                msg = rx.recv() => match msg {
                    Some(ConeMsg::Send { remote, payload, flow }) => {
                        let result = tokio::select! {
                            biased;
                            _ = self.cancel.cancelled() => return,
                            _ = flow.cancel.cancelled() => continue,
                            result = tokio::time::timeout_at(
                                deadline.min(Instant::now() + CONE_SEND_TIMEOUT),
                                socket.send_to(&payload, Endpoint::direct(remote)),
                            ) => result,
                        };
                        if !matches!(result, Ok(Ok(_))) || flow.cancel.is_cancelled() {
                            continue;
                        }
                        if self.pool.generation() != self.generation || self.cancel.is_cancelled() {
                            return;
                        }
                        let now = Instant::now();
                        let mut evicted = false;
                        permissions.retain(|addr, p| {
                            let current = now.duration_since(p.last_activity) < CONE_PERMISSION_TTL;
                            if !current && self.diagnostics.is_some() {
                                removed.remember(addr.ip(), now, Counter::PermissionExpired);
                            }
                            current
                        });
                        if permissions.len() >= CONE_ALLOWED_IPS_PER_SOCKET
                            && !permissions.contains_key(&remote)
                        {
                            let oldest = permissions.iter().min_by_key(|(_, p)| p.last_activity)
                                .map(|(remote, _)| remote.ip());
                            // Evict the IP together with its exact-port cancellation records.
                            if let Some(ip) = oldest {
                                if permissions.iter().any(|(addr, p)| addr.ip() == ip && p.allows_reply(now)) {
                                    evicted = true;
                                    if self.diagnostics.is_some() {
                                        removed.remember(ip, now, Counter::RecentlyEvicted);
                                    }
                                }
                                permissions.retain(|addr, _| addr.ip() != ip);
                            }
                        }
                        if let Some(metric) = &flow.metric {
                            metric.add_up(payload.len() as u64);
                        }
                        let live = self.diagnostics.as_ref().map(|_| {
                            Arc::downgrade(&flow.cancel)
                                as std::sync::Weak<dyn znet_daemon::diagnostics::FlowLiveness>
                        });
                        permissions.insert(remote, ConePermission { flow, last_activity: now });
                        if evicted {
                            record_counter(self.diagnostics.as_ref(), Counter::AllowedIpEvicted);
                        }
                        if let (Some(observer), Some(live)) = (&self.diagnostics, live) {
                            if sample_path(&mut last_path_sample, now, stun_evidence(remote.port(), &payload)) {
                                observer.record(Observation::ConeSent {
                                    client: self.key.client, socket: self.id, live,
                                });
                            }
                        }
                        deadline = now + CONE_SOCKET_IDLE;
                    }
                    Some(ConeMsg::RemoveFlow { flow_id, remote }) => {
                        if let Some(permission) = permissions.get_mut(&remote)
                            .filter(|p| p.flow.id == flow_id)
                        {
                            // Keep the exact endpoint marked cancelled until expiry so
                            // another flow to the same IP cannot admit its late replies.
                            permission.flow.cancel.cancel();
                            permission.flow.metric = None;
                        }
                    }
                    None => return,
                },
                result = socket.recv_from(&mut buf) => {
                    let Ok((len, source)) = result else { return; };
                    let Endpoint::Direct { addr: source } = source else { continue; };
                    if len > UDP_MTU || ConeKey::new(self.key.client, source).is_none() {
                        continue;
                    }
                    let now = Instant::now();
                    let exact = permissions.get(&source);
                    let exact_live = exact.is_some_and(|p| p.allows_reply(now));
                    // Keep the flow that admitted this reply, including an IP-only
                    // match for a different port. The shared socket can outlive it.
                    let permission = match exact {
                        Some(p) if exact_live => Some(p),
                        Some(p) if p.flow.cancel.is_cancelled() => None,
                        _ => permissions.iter().find_map(|(addr, p)| {
                            (addr.ip() == source.ip() && p.allows_reply(now)).then_some(p)
                        }),
                    };
                    if let Some(observer) = &self.diagnostics {
                        if permission.is_some() {
                            stranger_run = None;
                        } else {
                            let reason = if exact.is_some_and(|p| p.flow.cancel.is_cancelled()) {
                                Counter::ExactCancelled
                            } else if permissions.keys().any(|addr| addr.ip() == source.ip()) {
                                Counter::PermissionExpired
                            } else {
                                removed.reason(source.ip(), now).unwrap_or(Counter::SourceIpUnpermitted)
                            };
                            record_counter(Some(observer), reason);
                            if matches!(reason, Counter::SourceIpUnpermitted)
                                && removed.complete_at(now)
                                && permissions.values().any(|p| p.allows_reply(now))
                            {
                                if unpermitted_burst(&mut stranger_run, source.ip(), now) {
                                    observer.record(Observation::AdfBurst { client: self.key.client });
                                }
                            } else {
                                stranger_run = None;
                            }
                        }
                    }
                    let Some(flow) = permission.map(|p| p.flow.cancel.clone()) else { continue; };
                    if let Ok(packet) = build_udp(source, self.key.client, &buf[..len]) {
                        if self.pool.generation() != self.generation || self.cancel.is_cancelled() {
                            return;
                        }
                        if let Some(permission) = permissions.get_mut(&source) {
                            if permission.flow.cancel.is_cancelled() {
                                continue;
                            }
                            if exact_live {
                                // Never renew an IP-only match for another port.
                                permission.flow.activity.touch(now);
                                permission.last_activity = now;
                                if let Some(metric) = &permission.flow.metric {
                                    metric.add_down(len as u64);
                                }
                            }
                        }
                        let _ = self.replies.try_send(RoutedReply {
                            packet, path_token: self.key.path_token, cancel: Some(flow),
                            socket: Some(self.cancel.clone()),
                        });
                        deadline = now + CONE_SOCKET_IDLE;
                    }
                }
            }
        }
    }
}

struct ConeFlowHandle {
    socket: ConeSocketHandle,
    flow: ConeFlow,
    remote: SocketAddr,
}

impl Drop for ConeFlowHandle {
    fn drop(&mut self) {
        // Cancellation takes effect even if the bounded mailbox cannot accept RemoveFlow.
        self.flow.cancel.cancel();
        let _ = self.socket.uplink.try_send(ConeMsg::RemoveFlow {
            flow_id: self.flow.id,
            remote: self.remote,
        });
    }
}

enum RoutedUdpSetup {
    Cone {
        key: ConeKey,
        socket: ConeSocketHandle,
        transport: Arc<dyn Transport>,
    },
    Routed(BoxDatagram),
}

struct RoutedUdpSession {
    io: UdpSession,
    registration: Arc<UdpRegistration>,
    pending: std::sync::Weak<()>,
}

impl Drop for RoutedUdpSession {
    fn drop(&mut self) {
        self.registration.cancellation.cancel();
        self.registration.remove();
    }
}

struct RemoveUdpRegistration(Arc<UdpRegistration>);

impl Drop for RemoveUdpRegistration {
    fn drop(&mut self) {
        self.0.remove();
    }
}

/// A bounded table of non-DNS UDP flows keyed by their original TUN addresses.
fn unpermitted_burst(
    run: &mut Option<(IpAddr, Instant, u8)>,
    source: IpAddr,
    now: Instant,
) -> bool {
    let current = run.get_or_insert((source, now, 0));
    if current.0 != source || now.duration_since(current.1) > Duration::from_secs(3) {
        *current = (source, now, 0);
    }
    current.2 += 1;
    if current.2 == 3 {
        *run = None;
        true
    } else {
        false
    }
}

#[derive(Default)]
struct RemovedPermissions {
    entries: VecDeque<(IpAddr, Instant, Counter)>,
    incomplete_until: Option<Instant>,
}

impl RemovedPermissions {
    fn remember(&mut self, ip: IpAddr, now: Instant, reason: Counter) {
        if self.entries.len() == 128 {
            if let Some((_, at, _)) = self.entries.pop_front() {
                self.incomplete_until = Some(at + CONE_PERMISSION_TTL);
            }
        }
        self.entries.push_back((ip, now, reason));
    }

    fn reason(&self, ip: IpAddr, now: Instant) -> Option<Counter> {
        self.entries
            .iter()
            .rev()
            .take_while(|(_, at, _)| now.duration_since(*at) < CONE_PERMISSION_TTL)
            .find_map(|(old, _, reason)| (*old == ip).then_some(*reason))
    }

    fn complete_at(&self, now: Instant) -> bool {
        self.incomplete_until.is_none_or(|until| now >= until)
    }
}

fn stun_evidence(port: u16, payload: &[u8]) -> bool {
    matches!(port, 3478 | 5349 | 19302) || diagnostics::stun_packet(payload)
}

fn sample_path(last: &mut Option<(Instant, bool)>, now: Instant, stun: bool) -> bool {
    if last.is_none_or(|(at, observed_stun)| {
        now.duration_since(at) >= Duration::from_secs(1) || stun && !observed_stun
    }) {
        *last = Some((now, stun));
        true
    } else {
        false
    }
}

const UDP_PORT_WINDOW: Duration = Duration::from_secs(30);
const UDP_PORT_LIMIT: usize = 48;
const UDP_GUARD_TARGET_LIMIT: usize = 4096;

fn normalize_udp_guard_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

fn is_public_udp_guard_ip(ip: IpAddr) -> bool {
    match normalize_udp_guard_ip(ip) {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    (a, b, c),
                    (0 | 224..=255, _, _)
                        | (100, 64..=127, _)
                        | (192, 0, 0)
                        | (192, 88, 99)
                        | (198, 18 | 19, _)
                )
        }
        IpAddr::V6(ip) => {
            let [a, b, c, ..] = ip.segments();
            // Global unicast, excluding special-purpose, documentation and deprecated ranges.
            a & 0xe000 == 0x2000
                && !matches!(
                    (a, b, c),
                    (0x2001, 0..=0x1ff | 0xdb8, _) | (0x2002, _, _) | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[derive(Default)]
struct UdpPortGuard {
    targets: HashMap<IpAddr, Vec<(u16, Instant)>>,
    last_purge: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum PortAdmission {
    Allowed,
    PortLimit,
    TargetLimit,
}

impl UdpPortGuard {
    fn purge(&mut self, now: Instant) {
        if self
            .last_purge
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        self.last_purge = Some(now);
        self.targets.retain(|_, ports| {
            ports.retain(|&(_, seen)| now.duration_since(seen) < UDP_PORT_WINDOW);
            !ports.is_empty()
        });
    }

    fn admit(&mut self, ip: IpAddr, port: u16, now: Instant) -> PortAdmission {
        self.purge(now);
        if !self.targets.contains_key(&ip) && self.targets.len() >= UDP_GUARD_TARGET_LIMIT {
            return PortAdmission::TargetLimit;
        }
        let ports = self.targets.entry(ip).or_default();
        ports.retain(|&(_, seen)| now.duration_since(seen) < UDP_PORT_WINDOW);
        if let Some((_, seen)) = ports.iter_mut().find(|(existing, _)| *existing == port) {
            *seen = now;
        } else if ports.len() == UDP_PORT_LIMIT {
            return PortAdmission::PortLimit;
        } else {
            ports.push((port, now));
        }
        PortAdmission::Allowed
    }
}

/// A datagram may already be in the TUN queue when its path is retired.
/// A cone socket is shared, so its lifetime and the flow permission differ.
pub(super) struct RoutedReply {
    packet: Vec<u8>,
    path_token: u64,
    cancel: Option<Arc<Cancellation>>,
    socket: Option<Arc<Cancellation>>,
}
impl RoutedReply {
    fn icmp(packet: Vec<u8>) -> Self {
        Self {
            packet,
            path_token: 0,
            cancel: None,
            socket: None,
        }
    }
    fn live(&self, router: &LineRouter) -> bool {
        !self.cancel.as_ref().is_some_and(|c| c.is_cancelled())
            && !self.socket.as_ref().is_some_and(|c| c.is_cancelled())
            && router.live_path(self.path_token)
    }
}
impl std::ops::Deref for RoutedReply {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.packet
    }
}

pub(super) struct RoutedUdpTable {
    pub(super) diagnostics: Option<Observer>,
    pub(super) fake_ip_enabled: bool,
    pub(super) diagnostics_scope: Arc<str>,
    port_guard: Arc<Mutex<UdpPortGuard>>,
    sessions: HashMap<UdpKey, RoutedUdpSession>,
    cone_pool: DirectConePool,
    router: Arc<LineRouter>,
    scene_router: Arc<SceneRouter>,
    dns: Arc<SharedDns>,
    registry: Arc<ConnectionRegistry>,
    replies: mpsc::Sender<RoutedReply>,
    setup_slots: Arc<Semaphore>,
    last_fallback_log: Arc<Mutex<Option<Instant>>>,
    capacity: usize,
    idle: Duration,
}

impl Drop for RoutedUdpTable {
    fn drop(&mut self) {
        self.clear();
    }
}

impl RoutedUdpTable {
    pub(super) fn accepts(&self, reply: &RoutedReply) -> bool {
        reply.live(&self.router)
    }

    pub(super) fn new(
        router: Arc<LineRouter>,
        scene_router: Arc<SceneRouter>,
        dns: Arc<SharedDns>,
        registry: Arc<ConnectionRegistry>,
        replies: mpsc::Sender<RoutedReply>,
    ) -> Self {
        Self {
            diagnostics: None,
            fake_ip_enabled: true,
            diagnostics_scope: Arc::from("physical"),
            port_guard: Arc::default(),
            sessions: HashMap::new(),
            cone_pool: DirectConePool::default(),
            router,
            scene_router,
            dns,
            registry,
            replies,
            setup_slots: Arc::new(Semaphore::new(UDP_PENDING_FLOWS)),
            last_fallback_log: Arc::new(Mutex::new(None)),
            capacity: ROUTED_UDP_CAPACITY,
            idle: ROUTED_UDP_IDLE,
        }
    }

    /// Keep interface-bound sockets and their queued replies alive.
    pub(super) fn reset_automatic(&mut self) {
        self.cone_pool
            .0
            .lock()
            .unwrap()
            .sockets
            .retain(|key, _| key.path_token != 0);
        self.purge_finished();
    }

    /// A worker racing the generation change can only publish into the old channel.
    pub(super) fn reset_network(&mut self) -> mpsc::Receiver<RoutedReply> {
        self.clear();
        let (tx, rx) = mpsc::channel(self.replies.max_capacity());
        self.replies = tx;
        rx
    }

    pub(super) fn update_routing(
        &mut self,
        router: Arc<LineRouter>,
        scene_router: Arc<SceneRouter>,
        dns: Arc<SharedDns>,
    ) {
        self.sessions.retain(|_, session| {
            session.pending.strong_count() == 0 && !session.registration.cancellation.is_cancelled()
        });
        self.router = router;
        self.scene_router = scene_router;
        self.dns = dns;
    }

    pub(super) fn clear(&mut self) {
        self.cone_pool.clear();
        self.sessions.clear();
        self.port_guard = Arc::default();
    }

    pub(super) fn purge_finished(&mut self) {
        self.sessions.retain(|_, session| {
            !session.io.worker.is_finished() && !session.registration.cancellation.is_cancelled()
        });
        self.cone_pool.purge_finished();
        self.cone_pool
            .0
            .lock()
            .unwrap()
            .sockets
            .retain(|k, _| self.router.live_path(k.path_token));
        self.port_guard.lock().unwrap().purge(Instant::now());
    }

    pub(super) fn forward(&mut self, mut packet: UdpDatagram, raw_packet: Vec<u8>) {
        if packet.check_mtu().is_err() {
            return;
        }
        let key = UdpKey::new(packet.src, packet.dst);
        if let Some(session) = self.sessions.get(&key) {
            if !session.registration.cancellation.is_cancelled() {
                match session.io.uplink.try_send(packet.payload) {
                    Ok(()) => {
                        session.io.activity.touch(Instant::now());
                        return;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => return,
                    Err(mpsc::error::TrySendError::Closed(payload)) => packet.payload = payload,
                }
            }
            self.sessions.remove(&key);
        }

        let fake_ip = is_fake_ip(packet.dst.ip());
        let target = if fake_ip {
            let Some(host) = self.dns.lookup_flow_domain(
                packet.src,
                packet.dst,
                true,
                self.diagnostics.as_ref().filter(|_| self.fake_ip_enabled),
            ) else {
                udp_fallback(
                    &self.replies,
                    &self.last_fallback_log,
                    &raw_packet,
                    packet.dst,
                    "fake-IP mapping missing",
                );
                return;
            };
            Target::Domain {
                host,
                port: packet.dst.port(),
            }
        } else {
            Target::Ip(packet.dst)
        };
        let Ok(permit) = Arc::clone(&self.setup_slots).try_acquire_owned() else {
            return;
        };
        if self.sessions.len() >= self.capacity {
            self.purge_finished();
            if self.sessions.len() >= self.capacity {
                let oldest = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.io.activity.last())
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    self.sessions.remove(&oldest);
                }
            }
        }

        let route = self
            .scene_router
            .decide_without_process(&target, packet.dst);
        let registration = Arc::new(UdpRegistration::new(Arc::clone(&self.registry), &target));
        let cleanup = RemoveUdpRegistration(Arc::clone(&registration));
        let (uplink, rx) = mpsc::channel(UDP_PENDING_PACKETS);
        let _ = uplink.try_send(packet.payload);
        let activity = FlowActivity::new();
        let pending = Arc::new(());
        let session_pending = Arc::downgrade(&pending);
        let worker = RoutedUdpWorker {
            port_guard: self.port_guard.clone(),
            diagnostics_scope: self.diagnostics_scope.clone(),
            diagnostics: self.diagnostics.clone(),
            key,
            generation: self.cone_pool.generation(),
            cone_pool: self.cone_pool.clone(),
            target,
            route,
            raw_packet,
            router: Arc::clone(&self.router),
            scene_router: Arc::clone(&self.scene_router),
            replies: self.replies.clone(),
            last_fallback_log: Arc::clone(&self.last_fallback_log),
            activity: Arc::clone(&activity),
            idle: self.idle,
        };
        let worker = tokio::spawn(async move {
            let cancellation = Arc::clone(&cleanup.0.cancellation);
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => {}
                () = worker.run(&cleanup.0, rx, pending, permit) => {}
            }
        });
        self.sessions.insert(
            key,
            RoutedUdpSession {
                io: UdpSession {
                    uplink,
                    activity,
                    worker,
                },
                registration,
                pending: session_pending,
            },
        );
    }
}

struct RoutedUdpWorker {
    port_guard: Arc<Mutex<UdpPortGuard>>,
    diagnostics_scope: Arc<str>,
    diagnostics: Option<Observer>,
    key: UdpKey,
    generation: u64,
    cone_pool: DirectConePool,
    target: Target,
    route: Option<Option<SceneRoute>>,
    raw_packet: Vec<u8>,
    router: Arc<LineRouter>,
    scene_router: Arc<SceneRouter>,
    replies: mpsc::Sender<RoutedReply>,
    last_fallback_log: Arc<Mutex<Option<Instant>>>,
    activity: Arc<FlowActivity>,
    idle: Duration,
}

impl RoutedUdpWorker {
    async fn run(
        mut self,
        registration: &UdpRegistration,
        mut uplink: mpsc::Receiver<Vec<u8>>,
        pending: Arc<()>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let remote = Endpoint::direct(self.key.remote);
        let mut process = None;
        let mut path_token = 0;
        let setup = async {
            let route = match self.route.take() {
                Some(route) => route,
                None => {
                    self.scene_router
                        .decide_async(
                            &self.target,
                            self.key.client,
                            self.key.remote,
                            SocketProto::Udp,
                        )
                        .await
                }
            };
            if self.diagnostics.is_some() {
                process = route
                    .as_ref()
                    .and_then(|route| route.process.as_deref())
                    .map(Arc::<str>::from);
            }
            let outbound = route.as_ref().map(|route| route.outbound.as_str());
            let (plan, line) = self.router.plan_udp_dial_with_line(outbound)?;
            if let UdpDialPlan::Direct {
                path_token: token, ..
            } = &plan
            {
                path_token = *token;
            }
            let finish = |name: String| {
                let member = self.router.udp_member(&name, line);
                let interface = self
                    .router
                    .path_description(&member, Some(&self.diagnostics_scope));
                registration.finish_route(route.as_ref(), name, member, interface)
            };
            if matches!(self.target, Target::Ip(_)) {
                let Some(mut key) = ConeKey::new(self.key.client, self.key.remote) else {
                    return Ok(None);
                };
                match plan {
                    UdpDialPlan::Direct {
                        requested_name,
                        transport,
                        path_token,
                    } => {
                        key.path_token = path_token;
                        if path_token != 0 {
                            if let znet_daemon::forward::Line::Interface { links, id } = line {
                                let path = links.get(id)?;
                                if path.token != path_token {
                                    return Ok(None);
                                }
                                path.check(self.key.remote.ip())?;
                            }
                        }
                        let ip = normalize_udp_guard_ip(self.key.remote.ip());
                        if is_public_udp_guard_ip(ip) {
                            let admission = {
                                let mut guard = self.port_guard.lock().unwrap();
                                guard.admit(ip, self.key.remote.port(), Instant::now())
                            };
                            if admission != PortAdmission::Allowed {
                                uplink.close();
                                let rejected = uplink.len() as u32;
                                if let Some(observer) = &self.diagnostics {
                                    observer.udp_port_throttled(
                                        self.diagnostics_scope.clone(),
                                        ip,
                                        self.key.remote.port(),
                                        process.clone(),
                                        rejected,
                                        admission == PortAdmission::PortLimit,
                                    );
                                }
                                return Ok(None);
                            }
                        }
                        if !finish(requested_name) {
                            return Ok(None);
                        }
                        return Ok(self
                            .cone_pool
                            .get_or_bind(
                                key,
                                self.generation,
                                &transport,
                                &self.replies,
                                &registration.cancellation,
                                self.diagnostics.as_ref(),
                            )
                            .await
                            .map(|socket| RoutedUdpSetup::Cone {
                                key,
                                socket,
                                transport,
                            }));
                    }
                    UdpDialPlan::Routed { requested_name } => {
                        if !finish(requested_name) {
                            return Ok(None);
                        }
                        return line
                            .connect_udp_target(&self.target, self.key.remote)
                            .await
                            .map(|socket| Some(RoutedUdpSetup::Routed(socket)));
                    }
                }
            }
            let (UdpDialPlan::Direct { requested_name, .. }
            | UdpDialPlan::Routed { requested_name }) = plan;
            if !finish(requested_name) {
                return Ok(None);
            }
            line.connect_udp_target(&self.target, self.key.remote)
                .await
                .map(|socket| Some(RoutedUdpSetup::Routed(socket)))
        };
        let result = tokio::time::timeout(UDP_SETUP_TIMEOUT, setup).await;
        let socket = match result {
            Ok(Ok(Some(socket))) => socket,
            Ok(Err(NetError::Unsupported(reason)))
                if self.key.remote.port() == 443 || is_fake_ip(self.key.remote.ip()) =>
            {
                udp_fallback(
                    &self.replies,
                    &self.last_fallback_log,
                    &self.raw_packet,
                    self.key.remote,
                    &reason,
                );
                return;
            }
            _ => return,
        };
        drop(std::mem::take(&mut self.raw_packet));
        drop(pending);
        drop(permit);

        let mut socket = match socket {
            RoutedUdpSetup::Cone {
                key,
                socket,
                transport,
            } => {
                self.run_cone(registration, key, socket, transport, uplink)
                    .await;
                return;
            }
            RoutedUdpSetup::Routed(socket) => socket,
        };
        let metric_handle = registration.metric_handle();
        // Allocate a full datagram so an oversized UoT reply can be discarded without losing framing.
        let mut buf = vec![0; usize::from(u16::MAX)];
        let domain = match &self.target {
            Target::Domain { host, .. } if self.diagnostics.is_some() => {
                Some(Arc::<str>::from(host.as_str()))
            }
            _ => None,
        };
        let mut last_path_sample = None;
        loop {
            let deadline = self.activity.last() + self.idle;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    if self.activity.last().elapsed() >= self.idle {
                        return;
                    }
                    continue;
                }
                payload = uplink.recv() => {
                    let Some(payload) = payload else { return; };
                    let up_len = payload.len() as u64;
                    if !matches!(
                        tokio::time::timeout_at(deadline, socket.send_to(&payload, remote)).await,
                        Ok(Ok(_))
                    ) {
                        return;
                    }
                    if let (Some(observer), Some(domain)) = (&self.diagnostics, &domain) {
                        let stun = stun_evidence(self.key.remote.port(), &payload);
                        if sample_path(&mut last_path_sample, Instant::now(), stun) {
                            observer.record(Observation::RoutedSent {
                                client: self.key.client, domain: domain.clone(), process: process.clone(), stun,
                                live: Arc::downgrade(&registration.cancellation)
                                    as std::sync::Weak<dyn znet_daemon::diagnostics::FlowLiveness>,
                            });
                        }
                    }
                    if let Some(m) = &metric_handle {
                        m.add_up(up_len);
                    }
                }
                result = socket.recv_from(&mut buf) => {
                    let Ok((len, source)) = result else { return; };
                    if source != remote || len > UDP_MTU {
                        continue;
                    }
                    if let Some(m) = &metric_handle {
                        m.add_down(len as u64);
                    }
                    if let Ok(packet) = build_udp(self.key.remote, self.key.client, &buf[..len]) {
                        let _ = self.replies.try_send(RoutedReply {
                            packet, path_token, cancel: Some(registration.cancellation.clone()), socket: None,
                        });
                    }
                }
            }
            self.activity.touch(Instant::now());
        }
    }

    async fn run_cone(
        &self,
        registration: &UdpRegistration,
        key: ConeKey,
        socket: ConeSocketHandle,
        transport: Arc<dyn Transport>,
        mut uplink: mpsc::Receiver<Vec<u8>>,
    ) {
        let id = {
            let mut inner = self.cone_pool.0.lock().unwrap();
            let id = inner.next_flow_id;
            inner.next_flow_id += 1;
            id
        };
        let mut handle = ConeFlowHandle {
            socket,
            flow: ConeFlow {
                activity: self.activity.clone(),
                id,
                metric: registration.metric_handle(),
                cancel: Arc::clone(&registration.cancellation),
            },
            remote: self.key.remote,
        };
        loop {
            let deadline = self.activity.last() + self.idle;
            let payload = tokio::select! {
                payload = uplink.recv() => {
                    let Some(payload) = payload else { return; };
                    payload
                }
                _ = tokio::time::sleep_until(deadline) => {
                    if self.activity.last().elapsed() >= self.idle {
                        return;
                    }
                    continue;
                }
            };
            let mut message = ConeMsg::Send {
                remote: handle.remote,
                payload,
                flow: handle.flow.clone(),
            };
            // Retry the same packet once if the physical worker exited.
            if let Err(mpsc::error::TrySendError::Closed(returned)) =
                handle.socket.uplink.try_send(message)
            {
                message = returned;
                let Some(socket) = self
                    .cone_pool
                    .get_or_bind(
                        key,
                        self.generation,
                        &transport,
                        &self.replies,
                        &handle.flow.cancel,
                        self.diagnostics.as_ref(),
                    )
                    .await
                else {
                    return;
                };
                handle.socket = socket;
                let _ = handle.socket.uplink.try_send(message);
            }
        }
    }
}

fn udp_fallback(
    replies: &mpsc::Sender<RoutedReply>,
    last_log: &Mutex<Option<Instant>>,
    packet: &[u8],
    dst: SocketAddr,
    reason: &str,
) {
    if let Some(reply) = build_icmp_port_unreachable(packet) {
        let _ = replies.try_send(RoutedReply::icmp(reply));
    }
    if znet_daemon::logging::is_enabled() {
        let mut last_log = last_log.lock().unwrap();
        if last_log.is_none_or(|last| last.elapsed() >= Duration::from_secs(1)) {
            *last_log = Some(Instant::now());
            znet_daemon::logging::debug("udp", format!("port unreachable for {dst}: {reason}"));
        }
    }
}

/// 构造 IPv4 或 IPv6 ICMP Port Unreachable。
///
/// 浏览器收到后会在 `<1ms` 内中止 QUIC (UDP:443) 并回退到 TCP/HTTP2。
pub(super) fn build_icmp_port_unreachable(original: &[u8]) -> Option<Vec<u8>> {
    if original.first().is_some_and(|byte| byte >> 4 == 6) {
        return build_icmpv6_port_unreachable(original);
    }
    if original.len() < 20 || (original[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((original[0] & 0x0f) as usize) * 4;
    if ihl < 20 || original.len() < ihl {
        return None;
    }
    let quoted_len = original.len().min(ihl + 8);
    let icmp_len = 8 + quoted_len;
    let total_len = 20 + icmp_len;
    let mut out = vec![0u8; total_len];
    // IPv4 header: src = original dst, dst = original src, protocol = ICMP(1)
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&original[16..20]);
    out[16..20].copy_from_slice(&original[12..16]);
    let ip_cksum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    // ICMP header: Type 3 (Dest Unreachable), Code 3 (Port Unreachable)
    out[20] = 3;
    out[21] = 3;
    out[28..28 + quoted_len].copy_from_slice(&original[..quoted_len]);
    let icmp_cksum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

fn build_icmpv6_port_unreachable(original: &[u8]) -> Option<Vec<u8>> {
    if original.len() < 40 {
        return None;
    }
    // Keep the response within IPv6's minimum MTU, including both headers.
    let quote = &original[..original.len().min(1280 - 40 - 8)];
    let payload_len = (8 + quote.len()) as u16;
    let mut out = vec![0u8; 40 + usize::from(payload_len)];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&payload_len.to_be_bytes());
    out[6] = 58;
    out[7] = 64;
    out[8..24].copy_from_slice(&original[24..40]);
    out[24..40].copy_from_slice(&original[8..24]);
    out[40] = 1;
    out[41] = 4;
    out[48..].copy_from_slice(quote);
    let mut checksum_input = out[8..40].to_vec();
    checksum_input.extend_from_slice(&u32::from(payload_len).to_be_bytes());
    checksum_input.extend_from_slice(&[0, 0, 0, 58]);
    checksum_input.extend_from_slice(&out[40..]);
    out[42..44].copy_from_slice(&internet_checksum(&checksum_input).to_be_bytes());
    Some(out)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use znet_core::{NetError, NetResult};
    use znet_daemon::forward::Line;
    use znet_overlay::SubnetRoute;
    use znet_stack::parse_udp;
    use znet_transport::{
        BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, MockTransport,
    };

    use znet_core::SceneRuleGroup;
    use znet_platform::MockProcessResolver;
    use znet_proxy::rules::{RuleEngine, RuleTable};
    use znet_proxy::socks5::udp::{decode_datagram, encode_datagram};
    use znet_stack::dns::{encode_a_response, parse_query, DnsDecision};

    const TEST_HOST: &str = "udp.example.com";
    const TEST_PAYLOAD: &[u8] = b"quic";
    const TEST_WAIT: Duration = Duration::from_secs(2);

    async fn direct_line(transport: &Arc<MockTransport>) -> (Line, tokio::task::JoinHandle<()>) {
        let upstream = Endpoint::direct("192.0.2.53:53".parse::<SocketAddr>().unwrap());
        let ip = Ipv4Addr::new(192, 0, 2, 9);
        let mut dns = transport.bind_udp(upstream).await.unwrap();
        let mut echo = transport
            .bind_udp(Endpoint::direct(SocketAddr::from((ip, 443))))
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = dns.recv_from(&mut buf).await.unwrap();
            let query = parse_query(&buf[..len]).unwrap();
            assert_eq!(query.name.trim_end_matches('.'), TEST_HOST);
            dns.send_to(&encode_a_response(&query, ip, 60), from)
                .await
                .unwrap();
            let (len, from) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], TEST_PAYLOAD);
            echo.send_to(b"reply", from).await.unwrap();
        });
        (
            Line::direct_with_dns(transport.clone(), endpoint_addr(upstream)),
            server,
        )
    }

    fn endpoint_addr(endpoint: Endpoint) -> SocketAddr {
        let Endpoint::Direct { addr } = endpoint else {
            panic!("expected direct endpoint")
        };
        addr
    }

    async fn socks_line(
        transport: &Arc<MockTransport>,
        expected: Target,
    ) -> (Line, tokio::task::JoinHandle<()>) {
        let proxy = Endpoint::direct("192.0.2.10:1080".parse::<SocketAddr>().unwrap());
        let relay = Endpoint::direct("192.0.2.10:1081".parse::<SocketAddr>().unwrap());
        let mut listener = transport.listen(proxy).await.unwrap();
        let mut udp = transport.bind_udp(relay).await.unwrap();
        let server = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            read_test_stream(&mut control, &mut greeting).await;
            assert_eq!(greeting, [5, 1, 0]);
            control.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            read_test_stream(&mut control, &mut request).await;
            assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut response = vec![5, 0, 0];
            znet_proxy::socks5::encode_address(&mut response, &Target::Ip(endpoint_addr(relay)))
                .unwrap();
            control.write_all(&response).await.unwrap();

            let mut buf = [0u8; 512];
            let (len, from) = udp.recv_from(&mut buf).await.unwrap();
            let (target, payload) = decode_datagram(&buf[..len]).unwrap();
            assert_eq!(target, expected);
            assert_eq!(payload, TEST_PAYLOAD);
            for source in [target, Target::Ip("192.0.2.9:443".parse().unwrap())] {
                udp.send_to(&encode_datagram(&source, b"reply").unwrap(), from)
                    .await
                    .unwrap();
            }
            // The table or caller must close the control socket without waiting for the proxy.
            assert_eq!(control.read(&mut buf).await.unwrap(), 0);
        });
        (Line::socks5(transport.clone(), proxy), server)
    }

    async fn read_test_stream(conn: &mut BoxStreamConn, mut buf: &mut [u8]) {
        while !buf.is_empty() {
            let n = conn.read(buf).await.unwrap();
            assert_ne!(n, 0);
            buf = &mut buf[n..];
        }
    }

    async fn check_udp_line(socks: bool) {
        tokio::time::timeout(TEST_WAIT, async {
            let transport = Arc::new(MockTransport::new());
            let (line, server) = if socks {
                socks_line(&transport, Target::domain(TEST_HOST, 443).unwrap()).await
            } else {
                direct_line(&transport).await
            };
            let mut router = LineRouter::new();
            router.insert("test", line);
            assert!(router.supports_udp(Some("test")));
            let dest = "198.18.0.2:443".parse().unwrap();
            let (name, mut socket) = router
                .dial_udp_target(Some("test"), &Target::domain(TEST_HOST, 443).unwrap(), dest)
                .await
                .unwrap();
            assert_eq!(name, "test");
            socket
                .send_to(TEST_PAYLOAD, Endpoint::direct(dest))
                .await
                .unwrap();
            let mut buf = [0; 512];
            for _ in 0..if socks { 2 } else { 1 } {
                let (len, source) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(
                    (source, &buf[..len]),
                    (Endpoint::direct(dest), &b"reply"[..])
                );
            }
            drop(socket);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn bounded_adf_history_tracks_expiry_and_eviction_and_detects_lost_evidence() {
        let now = Instant::now();
        let mut removed = RemovedPermissions::default();
        let old = IpAddr::from([192, 0, 2, 1]);
        let evicted = IpAddr::from([192, 0, 2, 2]);
        removed.remember(old, now, Counter::PermissionExpired);
        removed.remember(evicted, now, Counter::RecentlyEvicted);
        assert!(matches!(
            removed.reason(old, now),
            Some(Counter::PermissionExpired)
        ));
        assert!(matches!(
            removed.reason(evicted, now),
            Some(Counter::RecentlyEvicted)
        ));
        for i in 0..128 {
            removed.remember(
                IpAddr::from([198, 51, 100, i]),
                now,
                Counter::RecentlyEvicted,
            );
        }
        assert!(removed.reason(old, now).is_none());
        assert!(!removed.complete_at(now));
        assert!(removed.complete_at(now + CONE_PERMISSION_TTL));
    }

    #[test]
    fn adf_bursts_require_three_consecutive_packets_from_one_source() {
        let mut run = None;
        let start = Instant::now();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        assert!(!unpermitted_burst(&mut run, a, start));
        assert!(!unpermitted_burst(&mut run, b, start));
        assert!(!unpermitted_burst(&mut run, a, start));
        assert!(!unpermitted_burst(
            &mut run,
            a,
            start + Duration::from_secs(4)
        ));
        assert!(!unpermitted_burst(
            &mut run,
            a,
            start + Duration::from_secs(5)
        ));
        assert!(unpermitted_burst(
            &mut run,
            a,
            start + Duration::from_secs(7)
        ));
        assert!(run.is_none());
    }

    #[tokio::test]
    async fn dial_udp_target_direct_resolves_domain() {
        check_udp_line(false).await;
    }

    #[tokio::test]
    async fn dial_udp_target_socks5_preserves_domain() {
        check_udp_line(true).await;
    }

    #[tokio::test]
    async fn dial_udp_target_rejects_http_and_udp_disabled_anytls() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let server = Endpoint::loopback(1080);
        let mut anytls = Line::anytls(Arc::clone(&transport), server, "password");
        if let Line::AnyTls { udp, .. } = &mut anytls {
            *udp = false;
        }
        let mut router = LineRouter::new();
        router
            .insert("http", Line::http(transport, server))
            .insert("anytls", anytls);
        let dest = "198.18.0.2:443".parse().unwrap();
        for name in ["http", "anytls"] {
            assert!(!router.supports_udp(Some(name)));
            assert!(matches!(
                router
                    .dial_udp_target(Some(name), &Target::Ip(dest), dest)
                    .await,
                Err(NetError::Unsupported(_))
            ));
        }
    }

    fn test_routed_table(line: Line, rule: &str) -> (RoutedUdpTable, mpsc::Receiver<RoutedReply>) {
        test_routed_table_with_process(line, rule, MockProcessResolver::new())
    }

    fn test_routed_table_with_process(
        line: Line,
        rule: &str,
        process: impl znet_platform::ProcessResolver + 'static,
    ) -> (RoutedUdpTable, mpsc::Receiver<RoutedReply>) {
        let dns = Arc::new(SharedDns::with_settings(60, 16, &[]));
        let mut router = LineRouter::new();
        router.insert(
            "default",
            Line::http(Arc::new(MockTransport::new()), Endpoint::loopback(9)),
        );
        router.set_default("default");
        router.insert("selected", line);
        let scenes = [SceneRuleGroup::enabled("udp-scene", "UDP", "selected").with_rules([rule])];
        let engine = Arc::new(RuleEngine::new(RuleTable::compile(&scenes, None).unwrap()));
        let scene_router = Arc::new(SceneRouter::new(
            engine,
            Arc::new(process),
            Arc::clone(&dns),
        ));
        let (tx, rx) = mpsc::channel(16);
        (
            RoutedUdpTable::new(
                Arc::new(router),
                scene_router,
                dns,
                Arc::new(ConnectionRegistry::new()),
                tx,
            ),
            rx,
        )
    }

    fn test_fake_dest(dns: &SharedDns) -> SocketAddr {
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in TEST_HOST.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(matches!(
            dns.handle_query(&query, 1000).unwrap(),
            DnsDecision::FakeIp { .. }
        ));
        SocketAddr::new(dns.lookup_ip(TEST_HOST, 1000).unwrap(), 443)
    }

    fn forward_test_packet(
        table: &mut RoutedUdpTable,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Vec<u8> {
        let packet = build_udp(src, dst, TEST_PAYLOAD).unwrap();
        table.forward(parse_udp(&packet).unwrap(), packet.clone());
        packet
    }

    async fn check_routed_fake_ip(socks: bool) {
        tokio::time::timeout(TEST_WAIT, async {
            let transport = Arc::new(MockTransport::new());
            let (line, server) = if socks {
                socks_line(&transport, Target::domain(TEST_HOST, 443).unwrap()).await
            } else {
                direct_line(&transport).await
            };
            let (mut table, mut replies) = test_routed_table(line, "DOMAIN,udp.example.com");
            let dst = test_fake_dest(&table.dns);
            let src = "100.127.255.1:50000".parse().unwrap();
            forward_test_packet(&mut table, src, dst);
            for _ in 0..if socks { 2 } else { 1 } {
                let reply = parse_udp(&replies.recv().await.unwrap()).unwrap();
                assert_eq!(
                    (reply.src, reply.dst, &reply.payload[..]),
                    (dst, src, &b"reply"[..])
                );
            }

            assert!(table.cone_pool.0.lock().unwrap().sockets.is_empty());
            let records = table.registry.snapshot();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].target, "udp:udp.example.com:443");
            assert_eq!(records[0].scene.as_deref(), Some("udp-scene"));
            assert_eq!(records[0].outbound.as_deref(), Some("selected"));
            table.update_routing(
                Arc::clone(&table.router),
                Arc::clone(&table.scene_router),
                Arc::clone(&table.dns),
            );
            assert_eq!(table.sessions.len(), 1);
            assert_eq!(table.registry.converge_scene("other"), 0);
            assert_eq!(table.registry.converge_scene("udp-scene"), 1);
            assert!(table.registry.is_empty());

            // For SOCKS5 the server only terminates when convergence closes its control socket.
            server.await.unwrap();
            table.purge_finished();
            assert!(table.sessions.is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routed_fake_ip_socks5_rewrites_replies_and_converges() {
        check_routed_fake_ip(true).await;
    }

    #[tokio::test]
    async fn routed_real_ip_proxy_stays_out_of_cone_pool() {
        tokio::time::timeout(TEST_WAIT, async {
            let transport = Arc::new(MockTransport::new());
            let dst = "8.8.8.8:443".parse().unwrap();
            let src = "10.0.0.1:50000".parse().unwrap();
            let (line, server) = socks_line(&transport, Target::Ip(dst)).await;
            let (mut table, mut replies) = test_routed_table(line, "IP-CIDR,8.8.8.8/32");
            {
                let mut guard = table.port_guard.lock().unwrap();
                for port in 1..=48 {
                    assert_eq!(
                        guard.admit(dst.ip(), port, Instant::now()),
                        PortAdmission::Allowed
                    );
                }
            }
            forward_test_packet(&mut table, src, dst);
            assert_cone_reply(&mut replies, dst, src, b"reply").await;
            assert!(table.cone_pool.0.lock().unwrap().sockets.is_empty());
            table.clear();
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routed_fake_ip_direct_resolves_and_rewrites_replies() {
        check_routed_fake_ip(false).await;
    }

    #[tokio::test]
    async fn routed_udp_returns_icmp_for_unsupported_quic_and_unknown_fake_ip() {
        let transport = Arc::new(MockTransport::new());
        let line = Line::http(transport, Endpoint::loopback(8080));
        let (mut table, mut replies) = test_routed_table(line, "IP-CIDR,192.0.2.0/24");
        let src = "100.127.255.1:50000".parse().unwrap();
        for dst in ["192.0.2.9:443", "198.18.0.8:9000"] {
            let packet = forward_test_packet(&mut table, src, dst.parse().unwrap());
            let reply = tokio::time::timeout(TEST_WAIT, replies.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply[20..22], &[3, 3]);
            assert_eq!(&reply[12..20], &[&packet[16..20], &packet[12..16]].concat());
            assert_eq!(&reply[28..], &packet[..28]);
            assert_eq!(internet_checksum(&reply[20..]), 0);
        }
    }

    #[tokio::test]
    async fn routed_udp_coalesces_packets_while_resolving_the_process() {
        use znet_platform::{PlatformError, ProcessMatch, ProcessResolver, SocketKey};

        struct Resolver {
            key: SocketKey,
            calls: Arc<AtomicUsize>,
        }

        impl ProcessResolver for Resolver {
            fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
                assert_eq!(*key, self.key);
                self.calls.fetch_add(1, Ordering::Relaxed);
                Ok(Some(ProcessMatch::new(42, "Browser", "/test/Browser")))
            }
        }

        tokio::time::timeout(TEST_WAIT, async {
            let transport = Arc::new(MockTransport::new());
            let dst: SocketAddr = "192.0.2.9:443".parse().unwrap();
            let src = "100.127.255.1:50000".parse().unwrap();
            let mut echo = transport.bind_udp(Endpoint::direct(dst)).await.unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0; 128];
                let (len, first) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..len], first).await.unwrap();
                let (len, second) = echo.recv_from(&mut buf).await.unwrap();
                assert_eq!(first, second);
                echo.send_to(&buf[..len], second).await.unwrap();
            });
            let calls = Arc::new(AtomicUsize::new(0));
            let process = Resolver {
                key: SocketKey::connection(SocketProto::Udp, src, dst),
                calls: Arc::clone(&calls),
            };
            let (mut table, mut replies) = test_routed_table_with_process(
                Line::direct(transport),
                "PROCESS-NAME,Browser",
                process,
            );
            for _ in 0..2 {
                forward_test_packet(&mut table, src, dst);
            }
            for _ in 0..2 {
                let reply = parse_udp(&replies.recv().await.unwrap()).unwrap();
                assert_eq!(
                    (reply.src, reply.dst, &reply.payload[..]),
                    (dst, src, TEST_PAYLOAD)
                );
            }
            server.await.unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert_eq!(
                table.registry.snapshot()[0].scene.as_deref(),
                Some("udp-scene")
            );
            table.clear();
            assert!(table.registry.is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routed_ipv6_quic_gets_icmpv6_port_unreachable() {
        let transport = Arc::new(MockTransport::new());
        let line = Line::http(transport, Endpoint::loopback(8080));
        let (mut table, mut replies) = test_routed_table(line, "IP-CIDR6,2001:db8::/32");
        let packet = forward_test_packet(
            &mut table,
            "[2001:db8::1]:50000".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        );
        let reply = tokio::time::timeout(TEST_WAIT, replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[6], 58);
        assert_eq!(&reply[40..42], &[1, 4]);
        assert_eq!(&reply[8..24], &packet[24..40]);
        assert_eq!(&reply[24..40], &packet[8..24]);
        assert_eq!(&reply[48..], &packet);
    }

    async fn recv_mock(socket: &mut BoxDatagram) -> Endpoint {
        let mut buf = [0; 128];
        let (len, source) = tokio::time::timeout(TEST_WAIT, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], TEST_PAYLOAD);
        source
    }

    async fn assert_cone_reply(
        replies: &mut mpsc::Receiver<RoutedReply>,
        source: SocketAddr,
        client: SocketAddr,
        payload: &[u8],
    ) {
        let packet = tokio::time::timeout(TEST_WAIT, replies.recv())
            .await
            .unwrap()
            .unwrap();
        let reply = parse_udp(&packet).unwrap();
        assert_eq!(
            (reply.src, reply.dst, &reply.payload[..]),
            (source, client, payload)
        );
    }

    #[test]
    fn port_guard_classifies_public_unicast_and_mapped_addresses() {
        for address in ["8.8.8.8", "::ffff:8.8.8.8", "2001:4860::1"] {
            assert!(
                is_public_udp_guard_ip(address.parse().unwrap()),
                "{address}"
            );
        }
        for address in [
            "0.0.0.1",
            "10.0.0.1",
            "100.127.0.1",
            "127.0.0.1",
            "169.254.1.2",
            "172.16.0.1",
            "192.0.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
        ] {
            assert!(
                !is_public_udp_guard_ip(address.parse().unwrap()),
                "{address}"
            );
        }
    }

    #[test]
    fn port_guard_slides_by_last_admission_and_bounds_targets() {
        let mut guard = UdpPortGuard::default();
        let start = Instant::now();
        let ip = "8.8.8.8".parse().unwrap();
        for port in 1..=48 {
            assert_eq!(guard.admit(ip, port, start), PortAdmission::Allowed);
        }
        let mapped = normalize_udp_guard_ip("::ffff:8.8.8.8".parse().unwrap());
        assert_eq!(
            guard.admit(mapped, 1, start + Duration::from_secs(1)),
            PortAdmission::Allowed
        );
        assert_eq!(guard.targets[&ip].len(), 48);
        assert_eq!(
            guard.admit(ip, 49, start + UDP_PORT_WINDOW - Duration::from_millis(1)),
            PortAdmission::PortLimit
        );
        assert_eq!(
            guard.admit(ip, 49, start + UDP_PORT_WINDOW),
            PortAdmission::Allowed
        );
        assert_eq!(guard.targets[&ip].len(), 2);

        let now = start + UDP_PORT_WINDOW;
        for n in 0..UDP_GUARD_TARGET_LIMIT - 1 {
            assert_eq!(
                guard.admit(Ipv4Addr::from(0x0900_0000 + n as u32).into(), 1, now),
                PortAdmission::Allowed
            );
        }
        let extra = "11.0.0.1".parse().unwrap();
        assert_eq!(guard.admit(extra, 1, now), PortAdmission::TargetLimit);
        assert_eq!(
            guard.admit(extra, 1, now + UDP_PORT_WINDOW),
            PortAdmission::Allowed
        );
        assert_eq!(guard.targets.len(), 1);
    }

    #[tokio::test]
    async fn direct_port_guard_rejects_before_bind_and_preserves_existing_sessions() {
        let transport = Arc::new(CountingTransport::new());
        let (mut table, _) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,8.8.8.8/32");
        let diagnostics = Arc::new(diagnostics::DiagnosticsAggregator::default());
        table.diagnostics = Some(diagnostics.observer());
        let client = "10.0.0.1:50000".parse().unwrap();
        let other_client = "10.0.0.1:50001".parse().unwrap();
        let first: SocketAddr = "8.8.8.8:1".parse().unwrap();
        let rejected = SocketAddr::new(first.ip(), 49);
        let mut first_peer = transport
            .inner
            .bind_udp(Endpoint::direct(first))
            .await
            .unwrap();
        let mut rejected_peer = transport
            .inner
            .bind_udp(Endpoint::direct(rejected))
            .await
            .unwrap();
        forward_test_packet(&mut table, client, first);
        let mapping = recv_mock(&mut first_peer).await;
        {
            let mut guard = table.port_guard.lock().unwrap();
            let now = Instant::now();
            for port in 2..=48 {
                assert_eq!(guard.admit(first.ip(), port, now), PortAdmission::Allowed);
            }
        }
        forward_test_packet(&mut table, other_client, rejected);
        tokio::time::timeout(
            TEST_WAIT,
            &mut table
                .sessions
                .get_mut(&UdpKey::new(other_client, rejected))
                .unwrap()
                .io
                .worker,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(transport.binds.load(Ordering::SeqCst), 1);
        assert_eq!(table.registry.snapshot().len(), 1);
        assert_eq!(
            diagnostics.details(None, None).counters[Counter::UdpPortSprayThrottled as usize],
            1
        );
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            rejected_peer.recv_from(&mut [0; 32])
        )
        .await
        .is_err());

        forward_test_packet(&mut table, client, first);
        assert_eq!(recv_mock(&mut first_peer).await, mapping);
        forward_test_packet(&mut table, other_client, first);
        assert_ne!(recv_mock(&mut first_peer).await, mapping);
        table.clear();
        forward_test_packet(&mut table, other_client, rejected);
        recv_mock(&mut rejected_peer).await;
    }

    #[tokio::test]
    async fn direct_cone_reuses_port_and_filters_unsolicited_ips() {
        let transport = Arc::new(CountingTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let diagnostics = Arc::new(diagnostics::DiagnosticsAggregator::default());
        table.diagnostics = Some(diagnostics.observer());
        let client = "10.0.0.1:50000".parse().unwrap();
        let first = "192.0.2.10:1000".parse().unwrap();
        let second = "192.0.2.11:1000".parse().unwrap();
        let changed = "192.0.2.10:2000".parse().unwrap();
        let mut first_peer = transport
            .inner
            .bind_udp(Endpoint::direct(first))
            .await
            .unwrap();
        let mut second_peer = transport
            .inner
            .bind_udp(Endpoint::direct(second))
            .await
            .unwrap();
        let mut changed_peer = transport
            .inner
            .bind_udp(Endpoint::direct(changed))
            .await
            .unwrap();
        let mut stranger = transport
            .inner
            .bind_udp(Endpoint::direct(
                "192.0.2.12:1000".parse::<SocketAddr>().unwrap(),
            ))
            .await
            .unwrap();

        forward_test_packet(&mut table, client, first);
        forward_test_packet(&mut table, client, second);
        let mapping = recv_mock(&mut first_peer).await;
        assert_eq!(recv_mock(&mut second_peer).await, mapping);
        assert_eq!(transport.binds.load(Ordering::SeqCst), 1);

        for _ in 0..3 {
            stranger.send_to(b"unsolicited", mapping).await.unwrap();
        }
        changed_peer.send_to(b"new port", mapping).await.unwrap();
        assert_cone_reply(&mut replies, changed, client, b"new port").await;
        tokio::time::timeout(TEST_WAIT, async {
            loop {
                let details = diagnostics.details(None, None);
                if let Some(alert) = details.summary.top_alerts.first() {
                    assert_eq!(alert.code, diagnostics::AlertCode::AdfBlockedInbound);
                    assert_eq!(details.counters[Counter::SourceIpUnpermitted as usize], 3);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_cone_send_never_grants_adf_or_counts_bytes() {
        use znet_daemon::metrics::{AtomicTraffic, ConnTraffic};

        let pool = DirectConePool::default();
        let (tx, mut replies) = mpsc::channel(8);
        let transport = Arc::new(MockTransport::new());
        let outbound: Arc<dyn Transport> = transport.clone();
        let client = "10.0.0.1:50000".parse().unwrap();
        let failed = "192.0.2.10:1000".parse().unwrap();
        let good = "192.0.2.11:1000".parse().unwrap();
        let mut good_peer = transport.bind_udp(Endpoint::direct(good)).await.unwrap();
        let cancel = Cancellation::new();
        let socket = pool
            .get_or_bind(
                ConeKey::new(client, good).unwrap(),
                pool.generation(),
                &outbound,
                &tx,
                &cancel,
                None,
            )
            .await
            .unwrap();
        let failed_traffic = ConnTraffic::new();
        for (id, remote, conn) in [
            (1, failed, failed_traffic.clone()),
            (2, good, ConnTraffic::new()),
        ] {
            assert!(socket
                .uplink
                .try_send(ConeMsg::Send {
                    remote,
                    payload: TEST_PAYLOAD.to_vec(),
                    flow: ConeFlow {
                        activity: FlowActivity::new(),
                        id,
                        cancel: cancel.clone(),
                        metric: Some(MetricHandle {
                            conn,
                            proxy_total: Arc::default(),
                            proxy_origin: Arc::<AtomicTraffic>::default(),
                            outbound: None,
                            scene: None,
                        }),
                    },
                })
                .is_ok());
        }
        let mapping = recv_mock(&mut good_peer).await;
        let mut failed_peer = transport.bind_udp(Endpoint::direct(failed)).await.unwrap();
        failed_peer.send_to(b"failed", mapping).await.unwrap();
        good_peer.send_to(b"good", mapping).await.unwrap();
        assert_cone_reply(&mut replies, good, client, b"good").await;
        assert_eq!(failed_traffic.totals(), (0, 0));
        pool.clear();
    }

    #[tokio::test]
    async fn cone_converge_isolates_late_replies_even_on_same_ip() {
        let transport = Arc::new(MockTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let first = "192.0.2.10:1000".parse().unwrap();
        let second = "192.0.2.10:2000".parse().unwrap();
        let mut first_peer = transport.bind_udp(Endpoint::direct(first)).await.unwrap();
        let mut second_peer = transport.bind_udp(Endpoint::direct(second)).await.unwrap();
        forward_test_packet(&mut table, client, first);
        forward_test_packet(&mut table, client, second);
        let mapping = recv_mock(&mut first_peer).await;
        assert_eq!(recv_mock(&mut second_peer).await, mapping);
        let target = format!("udp:{first}");
        assert_eq!(
            table
                .registry
                .converge_where("test", |record| record.target == target),
            1
        );

        first_peer
            .send_to(b"late before cleanup", mapping)
            .await
            .unwrap();
        second_peer.send_to(b"active", mapping).await.unwrap();
        assert_cone_reply(&mut replies, second, client, b"active").await;
        table.purge_finished();
        first_peer
            .send_to(b"late after cleanup", mapping)
            .await
            .unwrap();
        second_peer.send_to(b"still active", mapping).await.unwrap();
        assert_cone_reply(&mut replies, second, client, b"still active").await;
        assert_eq!(table.sessions.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cone_same_client_shares_only_one_live_physical_binding() {
        let transport = Arc::new(CountingTransport::new());
        let outbound: Arc<dyn Transport> = transport.clone();
        let pool = DirectConePool::default();
        let (tx, _rx) = mpsc::channel(8);
        let cancel = Cancellation::new();
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let bind = |path_token: u64, addr| {
            let key = ConeKey {
                path_token,
                ..ConeKey::new(client, addr).unwrap()
            };
            pool.get_or_bind(key, pool.generation(), &outbound, &tx, &cancel, None)
        };
        let one = bind(1, remote).await.unwrap();
        let two = bind(2, remote).await.unwrap();
        let same = bind(1, "192.0.2.11:2000".parse().unwrap()).await.unwrap();
        assert!(!one.uplink.same_channel(&two.uplink));
        assert!(one.uplink.same_channel(&same.uplink));
        assert_eq!(transport.binds.load(Ordering::SeqCst), 2);
        pool.clear();
    }

    #[tokio::test]
    async fn cone_bind_singleflight_failure_and_generation_reset() {
        let transport = Arc::new(CountingTransport {
            bind_gate: Some(Semaphore::new(0)),
            ..CountingTransport::new()
        });
        let outbound: Arc<dyn Transport> = transport.clone();
        let pool = DirectConePool::default();
        let (tx, _replies) = mpsc::channel(8);
        let generation = pool.generation();
        let cancel = Cancellation::new();
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let key = ConeKey::new(client, remote).unwrap();
        let gate = transport.bind_gate.as_ref().unwrap();
        let bind = |generation| pool.get_or_bind(key, generation, &outbound, &tx, &cancel, None);

        transport.fail_first_bind.store(1, Ordering::SeqCst);
        gate.add_permits(1);
        let (one, two) = tokio::join!(bind(generation), bind(generation));
        assert!(one.is_none() && two.is_none());
        assert_eq!(transport.binds.load(Ordering::SeqCst), 1);

        gate.add_permits(1);
        let (one, two) = tokio::join!(bind(generation), bind(generation));
        let (one, two) = (one.unwrap(), two.unwrap());
        assert!(one.uplink.same_channel(&two.uplink));
        assert_eq!(transport.binds.load(Ordering::SeqCst), 2);
        pool.clear();

        let pending_generation = pool.generation();
        let (old, new) = tokio::join!(bind(pending_generation), async {
            tokio::task::yield_now().await;
            assert_eq!(transport.binds.load(Ordering::SeqCst), 3);
            pool.clear();
            assert!(bind(pending_generation).await.is_none());
            gate.add_permits(1);
            bind(pool.generation()).await.unwrap()
        });
        assert!(old.is_none());
        assert!(one.uplink.is_closed());
        assert!(!new.uplink.is_closed());
        assert_eq!(transport.binds.load(Ordering::SeqCst), 4);
        assert!(pool.0.lock().unwrap().sockets.contains_key(&key));
        pool.clear();
    }

    #[tokio::test]
    async fn cone_clear_discards_queued_datagrams_from_old_socket() {
        let transport = Arc::new(MockTransport::new());
        let (mut table, previous_rx) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let mut peer = transport.bind_udp(Endpoint::direct(remote)).await.unwrap();
        forward_test_packet(&mut table, client, remote);
        let old = recv_mock(&mut peer).await;
        peer.send_to(b"stale", old).await.unwrap();
        let previous = table.replies.clone();
        let mut replies = table.reset_network();
        drop(previous_rx);
        assert!(previous
            .try_send(RoutedReply::icmp(b"late".to_vec()))
            .is_err());

        forward_test_packet(&mut table, client, remote);
        let new = recv_mock(&mut peer).await;
        assert_ne!(old, new);
        peer.send_to(b"current", new).await.unwrap();
        assert_cone_reply(&mut replies, remote, client, b"current").await;
    }

    #[tokio::test]
    async fn queued_cone_replies_expire_with_the_authorizing_flow() {
        let transport = Arc::new(znet_transport::MockTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let mut peer = transport.bind_udp(Endpoint::direct(remote)).await.unwrap();
        let mut alt = transport
            .bind_udp(Endpoint::direct(
                "192.0.2.10:1001".parse::<SocketAddr>().unwrap(),
            ))
            .await
            .unwrap();
        forward_test_packet(&mut table, client, remote);
        let endpoint = recv_mock(&mut peer).await;
        peer.send_to(b"exact", endpoint).await.unwrap();
        alt.send_to(b"same IP", endpoint).await.unwrap();
        let mut queued = Vec::new();
        for _ in 0..2 {
            let reply = tokio::time::timeout(TEST_WAIT, replies.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(table.accepts(&reply));
            queued.push(reply);
        }
        assert_eq!(table.registry.converge_outbound("selected"), 1);
        assert!(queued.iter().all(|q| !table.accepts(q)));
    }

    #[tokio::test]
    async fn automatic_interface_reset_rejects_already_queued_replies() {
        let transport = Arc::new(znet_transport::MockTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let mut peer = transport.bind_udp(Endpoint::direct(remote)).await.unwrap();
        forward_test_packet(&mut table, client, remote);
        let endpoint = recv_mock(&mut peer).await;
        peer.send_to(b"queued", endpoint).await.unwrap();
        let queued = tokio::time::timeout(TEST_WAIT, replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(table.accepts(&queued));
        table.reset_automatic();
        assert!(!table.accepts(&queued));
    }

    #[tokio::test(start_paused = true)]
    async fn cone_socket_idle_rebuilds_for_a_surviving_logical_flow() {
        let transport = Arc::new(CountingTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR6,2001:db8::/32");
        // Keep this logical flow alive across the physical deadline to exercise Closed retry.
        table.idle = CONE_SOCKET_IDLE + ROUTED_UDP_IDLE;
        let client = "[2001:db8::1]:50000".parse().unwrap();
        let remote = "[2001:db8::2]:1000".parse().unwrap();
        let mut peer = transport
            .inner
            .bind_udp(Endpoint::direct(remote))
            .await
            .unwrap();
        forward_test_packet(&mut table, client, remote);
        let old = recv_mock(&mut peer).await;
        tokio::time::advance(CONE_SOCKET_IDLE).await;
        tokio::task::yield_now().await;
        table.purge_finished();
        assert!(table.cone_pool.0.lock().unwrap().sockets.is_empty());
        assert_eq!(table.sessions.len(), 1);

        forward_test_packet(&mut table, client, remote);
        let new = recv_mock(&mut peer).await;
        assert_ne!(old, new);
        peer.send_to(b"rebuilt", new).await.unwrap();
        assert_cone_reply(&mut replies, remote, client, b"rebuilt").await;
        assert_eq!(transport.binds.load(Ordering::SeqCst), 2);
        assert_eq!(table.registry.snapshot().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn exact_downlink_keeps_logical_flow_active_across_idle_deadlines() {
        let transport = Arc::new(MockTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let mut peer = transport.bind_udp(Endpoint::direct(remote)).await.unwrap();
        forward_test_packet(&mut table, client, remote);
        let mapping = recv_mock(&mut peer).await;
        for _ in 0..5 {
            tokio::time::advance(ROUTED_UDP_IDLE / 2).await;
            peer.send_to(b"stream", mapping).await.unwrap();
            assert_cone_reply(&mut replies, remote, client, b"stream").await;
            table.purge_finished();
            assert_eq!(table.sessions.len(), 1);
        }
        tokio::time::advance(ROUTED_UDP_IDLE).await;
        tokio::task::yield_now().await;
        table.purge_finished();
        assert!(table.sessions.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cone_logical_idle_releases_permission_and_preserves_mapping() {
        let transport = Arc::new(CountingTransport::new());
        let (mut table, mut replies) =
            test_routed_table(Line::direct(transport.clone()), "IP-CIDR,192.0.2.0/24");
        let client = "10.0.0.1:50000".parse().unwrap();
        let remote = "192.0.2.10:1000".parse().unwrap();
        let mut peer = transport
            .inner
            .bind_udp(Endpoint::direct(remote))
            .await
            .unwrap();
        forward_test_packet(&mut table, client, remote);
        let mapping = recv_mock(&mut peer).await;

        tokio::time::advance(ROUTED_UDP_IDLE).await;
        tokio::task::yield_now().await;
        table.purge_finished();
        assert!(table.sessions.is_empty());
        assert!(table.registry.is_empty());
        assert_eq!(table.cone_pool.0.lock().unwrap().sockets.len(), 1);
        peer.send_to(b"late", mapping).await.unwrap();
        assert!(tokio::time::timeout(TEST_WAIT, replies.recv())
            .await
            .is_err());

        forward_test_packet(&mut table, client, remote);
        assert_eq!(recv_mock(&mut peer).await, mapping);
        assert_eq!(transport.binds.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cone_pool_caps_ready_and_pending_sockets() {
        let transport = Arc::new(CountingTransport::new());
        let outbound: Arc<dyn Transport> = transport.clone();
        let pool = DirectConePool::default();
        let cancel = Cancellation::new();
        let (tx, _replies) = mpsc::channel(8);
        let key = |port| {
            ConeKey::new(
                SocketAddr::from(([10, 0, 0, 1], port)),
                "192.0.2.10:1000".parse().unwrap(),
            )
            .unwrap()
        };
        let bind = |port| pool.get_or_bind(key(port), 0, &outbound, &tx, &cancel, None);
        let mut active = Vec::new();
        for port in 1..=CONE_POOL_CAPACITY as u16 {
            active.push(bind(port).await.unwrap());
        }
        let extra_port = CONE_POOL_CAPACITY as u16 + 1;
        assert!(bind(extra_port).await.is_none());
        assert_eq!(transport.binds.load(Ordering::SeqCst), CONE_POOL_CAPACITY);
        assert_eq!(pool.0.lock().unwrap().rejected_binds, 1);
        active.pop();
        assert!(bind(extra_port).await.is_some());
        assert_eq!(pool.0.lock().unwrap().sockets.len(), CONE_POOL_CAPACITY);
        pool.clear();

        let hanging = Arc::new(CountingTransport {
            bind_gate: Some(Semaphore::new(0)),
            ..CountingTransport::new()
        });
        let outbound: Arc<dyn Transport> = hanging.clone();
        let generation = pool.generation();
        let mut pending = JoinSet::new();
        for port in 1..=CONE_PENDING_BINDS as u16 {
            let (pool, outbound, tx, cancel) =
                (pool.clone(), outbound.clone(), tx.clone(), cancel.clone());
            let key = key(port);
            pending.spawn(async move {
                pool.get_or_bind(key, generation, &outbound, &tx, &cancel, None)
                    .await
            });
        }
        while hanging.binds.load(Ordering::SeqCst) < CONE_PENDING_BINDS {
            tokio::task::yield_now().await;
        }
        assert!(pool
            .get_or_bind(key(extra_port), generation, &outbound, &tx, &cancel, None)
            .await
            .is_none());
        assert_eq!(pool.0.lock().unwrap().sockets.len(), CONE_PENDING_BINDS);
        assert_eq!(pool.0.lock().unwrap().rejected_binds, 2);
        while let Some(result) = pending.join_next().await {
            assert!(result.unwrap().is_none());
        }
        // Waiter deadlines start before the spawned bind tasks begin polling.
        tokio::time::advance(UDP_SETUP_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(pool.0.lock().unwrap().sockets.is_empty());
    }

    #[test]
    fn cone_key_rejects_mixed_families_and_mapped_ipv6() {
        let v4 = "10.0.0.1:50000".parse().unwrap();
        let v6 = "[2001:db8::1]:50000".parse().unwrap();
        let mapped = "[::ffff:10.0.0.1]:50000".parse().unwrap();
        assert!(!ConeKey::new(v4, v4).unwrap().is_ipv6);
        assert!(ConeKey::new(v6, v6).unwrap().is_ipv6);
        for (client, remote) in [(v4, v6), (v6, v4), (v6, mapped), (mapped, v6)] {
            assert!(ConeKey::new(client, remote).is_none());
        }
    }

    struct CountingTransport {
        inner: MockTransport,
        binds: AtomicUsize,
        fail_first_bind: AtomicUsize,
        bind_gate: Option<Semaphore>,
    }

    impl CountingTransport {
        fn new() -> Self {
            Self {
                inner: MockTransport::new(),
                binds: AtomicUsize::new(0),
                fail_first_bind: AtomicUsize::new(0),
                bind_gate: None,
            }
        }
    }

    impl Transport for CountingTransport {
        fn name(&self) -> &str {
            "counting"
        }
        fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
            self.inner.dial(dst)
        }
        fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
            self.inner.listen(local)
        }
        fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
            Box::pin(async move {
                self.binds.fetch_add(1, Ordering::SeqCst);
                if let Some(gate) = &self.bind_gate {
                    gate.acquire().await.unwrap().forget();
                }
                if self.fail_first_bind.swap(0, Ordering::SeqCst) > 0 {
                    return Err(NetError::Io(std::io::Error::other("bind failed")));
                }
                self.inner.bind_udp(local).await
            })
        }
    }

    #[test]
    fn ignored_udp_destinations_cover_local_multicast_and_broadcast() {
        for addr in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.10.20",
            "fe80::1",
            "ff02::fb",
        ] {
            assert!(is_ignored_udp_dst(addr.parse().unwrap()), "{addr}");
        }
        for addr in ["1.1.1.1", "192.168.1.1", "10.144.0.2", "2001:db8::1"] {
            assert!(!is_ignored_udp_dst(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn remote_overlay_subnets_skips_exit_routes_and_local_overlap() {
        let mut routes = OverlayRoutes::new(Some("10.144.0.0/24".parse().unwrap()));
        routes.insert(SubnetRoute::new("192.168.1.0/24".parse().unwrap(), 1, None));
        routes.insert(SubnetRoute::new(
            "192.168.50.0/24".parse().unwrap(),
            2,
            None,
        ));
        routes.insert(SubnetRoute::new("0.0.0.0/0".parse().unwrap(), 3, None));
        routes.insert(SubnetRoute::new("0.0.0.0/1".parse().unwrap(), 3, None));
        let local = vec!["192.168.1.0/24".parse().unwrap()];
        let selected = remote_overlay_subnets(&routes, &local);
        assert_eq!(selected, vec!["192.168.50.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn supports_udp_resolves_select_groups() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let mut router = LineRouter::new();
        router.insert("home-direct", Line::direct(Arc::clone(&transport)));
        router.insert("proxy-a", Line::http(transport, Endpoint::loopback(1080)));
        router.insert_select(
            "auto-group",
            vec!["home-direct".into(), "proxy-a".into()],
            "home-direct",
        );
        assert!(router.supports_udp(Some("auto-group")));
        router.select_member("auto-group", "proxy-a").unwrap();
        assert!(!router.supports_udp(Some("auto-group")));
    }

    #[tokio::test]
    async fn udp_session_table_reuses_socket_delivers_multiple_replies_and_evicts() {
        let counting = Arc::new(CountingTransport::new());
        let remote: SocketAddr = "203.0.113.10:9000".parse().unwrap();
        let mut server = counting
            .inner
            .bind_udp(Endpoint::direct(remote))
            .await
            .unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let mut sources = Vec::new();
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                sources.push(from);
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                server.send_to(&reply, from).await.unwrap();
            }
            sources
        });

        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let transport: Arc<dyn Transport> = counting.clone();
        let mut table =
            UdpSessionTable::with_limits(transport, false, reply_tx, 2, Duration::from_secs(5));
        let client: SocketAddr = "10.144.0.3:50000".parse().unwrap();
        table.forward(UdpDatagram {
            src: client,
            dst: remote,
            payload: b"one".to_vec(),
        });
        table.forward(UdpDatagram {
            src: client,
            dst: remote,
            payload: b"two".to_vec(),
        });

        let r1 = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp(&r1).unwrap().payload, b"echo:one");
        assert_eq!(parse_udp(&r2).unwrap().payload, b"echo:two");
        let sources = server_task.await.unwrap();
        assert_eq!(
            sources[0], sources[1],
            "same flow must keep stable source port"
        );
        assert_eq!(counting.binds.load(Ordering::SeqCst), 1);

        // Capacity cap = 2: inserting 2 more distinct flows evicts the oldest.
        table.forward(UdpDatagram {
            src: "10.144.0.3:50001".parse().unwrap(),
            dst: remote,
            payload: b"a".to_vec(),
        });
        table.forward(UdpDatagram {
            src: "10.144.0.3:50002".parse().unwrap(),
            dst: remote,
            payload: b"b".to_vec(),
        });
        assert_eq!(table.len(), 2);
        table.clear();
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn takeover_routes_cover_the_active_pool_with_an_extra_configured_subnet() {
        let dns = znet_daemon::config::DnsConfig {
            fake_ip_range: "203.0.0.0/15".parse().unwrap(),
            ..Default::default()
        };
        let routes = proxy_virtual_routes(&dns);
        assert!(routes
            .iter()
            .any(|route| route.contains(&IpAddr::V4(FAKE_DNS_IP))));
        assert!(routes.contains(&dns.fake_ip_range.trunc()));
    }

    #[tokio::test]
    async fn bypass_dns_falls_back_when_first_upstream_bind_fails() {
        let counting = Arc::new(CountingTransport::new());
        counting.fail_first_bind.store(1, Ordering::SeqCst);
        let bad: SocketAddr = "203.0.113.1:53".parse().unwrap();
        let good: SocketAddr = "203.0.113.2:53".parse().unwrap();
        let mut server = counting
            .inner
            .bind_udp(Endpoint::direct(good))
            .await
            .unwrap();
        let mut wrong_source = counting
            .inner
            .bind_udp(Endpoint::direct(bad))
            .await
            .unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(&buf[..n], from).await;
                buf[2] |= 0x80;
                buf[3] = 3;
                let _ = wrong_source.send_to(&buf[..n], from).await;
                buf[3] = 0;
                buf[1] ^= 1;
                let _ = server.send_to(&buf[..n], from).await;
                buf[1] ^= 1;
                buf[13] = b'y';
                let _ = server.send_to(&buf[..n], from).await;
                buf[13] = b'x';
                let _ = server.send_to(&buf[..n], from).await;
            }
        });
        let transport: Arc<dyn Transport> = counting.clone();
        let query = UdpDatagram {
            src: "10.144.0.3:53000".parse().unwrap(),
            dst: "198.18.0.1:53".parse().unwrap(),
            payload: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01"
                .to_vec(),
        };
        let reply = bypass_dns(&transport, &query, &[bad, good]).await.unwrap();
        let parsed = parse_udp(&reply).unwrap();
        assert_eq!(parsed.src, query.dst);
        assert_eq!(parsed.dst, query.src);
        let mut expected = query.payload;
        expected[2] |= 0x80;
        assert_eq!(parsed.payload, expected);
        assert_eq!(counting.binds.load(Ordering::SeqCst), 2);
    }
}
