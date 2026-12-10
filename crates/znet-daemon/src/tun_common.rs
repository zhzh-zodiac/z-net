//! Windows 与 macOS 共用的单 TUN 数据面工具。
//!
//! 包含：
//! - Fake-IP 判定与虚拟 DNS 地址（`198.18.0.1`）
//! - 组播/广播/链路本地 UDP 忽略过滤
//! - 有界可复用 `UdpSessionTable`（稳定本地端口、多回包、空闲/满容回收）
//! - 并发受限的 Bypass DNS 上游异步转发（经物理网卡绑定 `Transport` 防环路）
//! - ICMP Port Unreachable 构造（让浏览器对 Fake-IP / 代理 QUIC `<1ms` 回退 TCP）

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use znet_core::{Endpoint, NetError, Target};
use znet_daemon::conns::ConnectionRegistry;
use znet_daemon::dispatch::is_fake_ip;
use znet_daemon::forward::{LineRouter, UdpRegistration};
use znet_daemon::pipeline::{SceneRoute, SceneRouter, SharedDns};
use znet_overlay::OverlayRoutes;
use znet_platform::SocketProto;
use znet_stack::{build_udp, UdpDatagram, UdpKey, UDP_MTU};
use znet_transport::Transport;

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

pub(super) type DnsJobs = JoinSet<(u64, Option<Vec<u8>>)>;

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
        (generation, result.ok().and_then(Result::ok))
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
        (generation, reply)
    });
}

fn wildcard(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    }
}

struct UdpSession {
    uplink: mpsc::Sender<Vec<u8>>,
    activity: Arc<Mutex<Instant>>,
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
                    .min_by_key(|(_, s)| *s.activity.lock().unwrap_or_else(|e| e.into_inner()))
                    .map(|(k, _)| *k)
                {
                    self.sessions.remove(&oldest);
                }
            }
        }
        let (uplink, rx) = mpsc::channel(32);
        let _ = uplink.try_send(packet.payload);
        let activity = Arc::new(Mutex::new(Instant::now()));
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
    activity: Arc<Mutex<Instant>>,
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
        *activity.lock().unwrap_or_else(|e| e.into_inner()) = now;
        deadline = now + idle;
    }
}

const ROUTED_UDP_CAPACITY: usize = 512;
const ROUTED_UDP_IDLE: Duration = Duration::from_secs(60);
const UDP_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_PENDING_PACKETS: usize = 16;
const UDP_PENDING_FLOWS: usize = 64;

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
pub(super) struct RoutedUdpTable {
    sessions: HashMap<UdpKey, RoutedUdpSession>,
    router: Arc<LineRouter>,
    scene_router: Arc<SceneRouter>,
    dns: Arc<SharedDns>,
    registry: Arc<ConnectionRegistry>,
    replies: mpsc::Sender<Vec<u8>>,
    setup_slots: Arc<Semaphore>,
    last_fallback_log: Arc<Mutex<Option<Instant>>>,
    capacity: usize,
    idle: Duration,
}

impl RoutedUdpTable {
    pub(super) fn new(
        router: Arc<LineRouter>,
        scene_router: Arc<SceneRouter>,
        dns: Arc<SharedDns>,
        registry: Arc<ConnectionRegistry>,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self {
            sessions: HashMap::new(),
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
        self.sessions.clear();
    }

    pub(super) fn purge_finished(&mut self) {
        self.sessions.retain(|_, session| {
            !session.io.worker.is_finished() && !session.registration.cancellation.is_cancelled()
        });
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
                        *session.io.activity.lock().unwrap() = Instant::now();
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
            let Some(host) = self.dns.lookup_domain(packet.dst.ip()) else {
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
                    .min_by_key(|(_, s)| *s.io.activity.lock().unwrap())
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
        let activity = Arc::new(Mutex::new(Instant::now()));
        let pending = Arc::new(());
        let session_pending = Arc::downgrade(&pending);
        let worker = RoutedUdpWorker {
            key,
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
    key: UdpKey,
    target: Target,
    route: Option<Option<SceneRoute>>,
    raw_packet: Vec<u8>,
    router: Arc<LineRouter>,
    scene_router: Arc<SceneRouter>,
    replies: mpsc::Sender<Vec<u8>>,
    last_fallback_log: Arc<Mutex<Option<Instant>>>,
    activity: Arc<Mutex<Instant>>,
    idle: Duration,
}

impl RoutedUdpWorker {
    async fn run(
        self,
        registration: &UdpRegistration,
        mut uplink: mpsc::Receiver<Vec<u8>>,
        pending: Arc<()>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let remote = Endpoint::direct(self.key.remote);
        let setup = async {
            let route = match self.route {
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
            let outbound = route.as_ref().map(|route| route.outbound.as_str());
            let name = self.router.requested_name(outbound)?;
            if !registration
                .finish_routing(route.as_ref().and_then(|route| route.scene.clone()), name)
            {
                return Ok(None);
            }
            self.router
                .dial_udp_target(outbound, &self.target, self.key.remote)
                .await
                .map(|(_, socket)| Some(socket))
        };
        let result = tokio::time::timeout(UDP_SETUP_TIMEOUT, setup).await;
        let mut socket = match result {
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
        drop(self.raw_packet);
        drop(pending);
        drop(permit);

        let metric_handle = registration.metric_handle();
        // Allocate a full datagram so an oversized UoT reply can be discarded without losing framing.
        let mut buf = vec![0; usize::from(u16::MAX)];
        loop {
            let deadline = *self.activity.lock().unwrap() + self.idle;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    if self.activity.lock().unwrap().elapsed() >= self.idle {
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
                        let _ = self.replies.try_send(packet);
                    }
                }
            }
            *self.activity.lock().unwrap() = Instant::now();
        }
    }
}

fn udp_fallback(
    replies: &mpsc::Sender<Vec<u8>>,
    last_log: &Mutex<Option<Instant>>,
    packet: &[u8],
    dst: SocketAddr,
    reason: &str,
) {
    if let Some(reply) = build_icmp_port_unreachable(packet) {
        let _ = replies.try_send(reply);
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

    async fn socks_line(transport: &Arc<MockTransport>) -> (Line, tokio::task::JoinHandle<()>) {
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
            assert_eq!(buf[3], 3);
            let (target, payload) = decode_datagram(&buf[..len]).unwrap();
            assert_eq!(target, Target::domain(TEST_HOST, 443).unwrap());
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
                socks_line(&transport).await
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

    fn test_routed_table(line: Line, rule: &str) -> (RoutedUdpTable, mpsc::Receiver<Vec<u8>>) {
        test_routed_table_with_process(line, rule, MockProcessResolver::new())
    }

    fn test_routed_table_with_process(
        line: Line,
        rule: &str,
        process: impl znet_platform::ProcessResolver + 'static,
    ) -> (RoutedUdpTable, mpsc::Receiver<Vec<u8>>) {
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
                socks_line(&transport).await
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

    struct CountingTransport {
        inner: MockTransport,
        binds: AtomicUsize,
        fail_first_bind: AtomicUsize,
    }

    impl CountingTransport {
        fn new() -> Self {
            Self {
                inner: MockTransport::new(),
                binds: AtomicUsize::new(0),
                fail_first_bind: AtomicUsize::new(0),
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
            self.binds.fetch_add(1, Ordering::SeqCst);
            if self.fail_first_bind.load(Ordering::SeqCst) > 0 {
                self.fail_first_bind.fetch_sub(1, Ordering::SeqCst);
                return Box::pin(async { Err(NetError::Io(std::io::Error::other("bind failed"))) });
            }
            self.inner.bind_udp(local)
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
