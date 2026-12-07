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
use tokio::time::Instant;
use znet_core::Endpoint;
use znet_daemon::forward::LineRouter;
use znet_overlay::OverlayRoutes;
use znet_stack::{build_udp, UdpDatagram, UdpKey, UDP_MTU};
use znet_transport::Transport;

/// z-net 代理 TUN 专用内部链路地址（`100.127.255.1/30`）。
///
/// 独立于 `FakeIpPool`（`198.18.0.0/15`）以及 EasyTier 虚拟网段（如 `10.144.0.0/24`），
/// 避免把假 IP 或组网 VIP 当成本机回环地址。
pub(super) const PROXY_TUN_IPV4: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 1);
pub(super) const PROXY_TUN_PREFIX: u8 = 30;
pub(super) const PROXY_TUN_NET: &str = "100.127.255.0/30";

/// 系统 DNS 接管后指向的虚拟 DNS 地址（位于 Fake-IP 网段 `198.18.0.0/15` 内）。
///
/// 发往该地址的 UDP:53 请求进入 TUN 后由内置 `DnsInterceptor` 拦截；
/// 不占用宿主机 53 端口，也不会走回环 `lo0` 绕过 TUN。
pub(super) const FAKE_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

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

/// 通过 `LineRouter` 真实线路类型判定目标线路是否解析到直连（而非硬编码名字 `"direct"`）。
pub(super) fn is_direct_outbound(router: &LineRouter, outbound: &str) -> bool {
    let resolved = router
        .resolve_node(outbound)
        .unwrap_or_else(|| outbound.to_owned());
    router.kind_of(&resolved) == Some("direct")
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
    let mut errors = Vec::new();
    for &upstream in upstreams {
        let query = async {
            let mut socket = transport
                .bind_udp(Endpoint::direct(wildcard(upstream)))
                .await
                .map_err(|e| e.to_string())?;
            socket
                .send_to(&packet.payload, Endpoint::direct(upstream))
                .await
                .map_err(|e| e.to_string())?;
            let mut answer = [0u8; 4096];
            loop {
                let (size, source) = socket
                    .recv_from(&mut answer)
                    .await
                    .map_err(|e| e.to_string())?;
                if source == Endpoint::direct(upstream) {
                    return build_udp(packet.dst, packet.src, &answer[..size])
                        .map_err(|e| e.to_string());
                }
            }
        };
        match tokio::time::timeout(Duration::from_secs(3), query).await {
            Ok(Ok(reply)) => return Ok(reply),
            Ok(Err(err)) => errors.push(format!("{upstream}: {err}")),
            Err(_) => errors.push(format!("{upstream}: timed out")),
        }
    }
    Err(format!("no DNS upstream answered: {}", errors.join(", ")))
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

/// 将 MagicDNS 查询经 `OverlayOsTransport` 转发至 EasyTier 内部 DNS，避免与 z-net 系统 DNS 接管冲突。
pub(super) fn spawn_magic_dns(
    limit: &Arc<Semaphore>,
    transport: Arc<dyn Transport>,
    datagram: UdpDatagram,
    replies: mpsc::Sender<Vec<u8>>,
) {
    let Ok(permit) = Arc::clone(limit).try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let query = async {
            let upstream = Endpoint::overlay(
                EASYTIER_MAGIC_DNS_ADDR.ip(),
                EASYTIER_MAGIC_DNS_ADDR.port(),
            );
            let mut socket = transport
                .bind_udp(upstream)
                .await
                .map_err(|e| e.to_string())?;
            socket
                .send_to(&datagram.payload, upstream)
                .await
                .map_err(|e| e.to_string())?;
            let mut answer = [0u8; 4096];
            loop {
                let (size, _source) = socket
                    .recv_from(&mut answer)
                    .await
                    .map_err(|e| e.to_string())?;
                return build_udp(datagram.dst, datagram.src, &answer[..size])
                    .map_err(|e| e.to_string());
            }
        };
        if let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_secs(3), query).await {
            let _ = replies.try_send(reply);
        }
    });
}

/// 在并发上限内异步转发 Bypass DNS，并用非阻塞 `try_send` 写回 TUN 队列。
pub(super) fn spawn_bypass_dns(
    limit: &Arc<Semaphore>,
    transport: Arc<dyn Transport>,
    datagram: UdpDatagram,
    upstreams: Vec<SocketAddr>,
    replies: mpsc::Sender<Vec<u8>>,
) {
    let Ok(permit) = Arc::clone(limit).try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        if let Ok(reply) = bypass_dns(&transport, &datagram, &upstreams).await {
            let _ = replies.try_send(reply);
        }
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

/// 构造 IPv4 ICMP Destination Unreachable (Type 3, Code 3: Port Unreachable)。
///
/// 浏览器收到后会在 `<1ms` 内中止 QUIC (UDP:443) 并回退到 TCP/HTTP2。
pub(super) fn build_icmp_port_unreachable(original: &[u8]) -> Option<Vec<u8>> {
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
        routes.insert(SubnetRoute::new("192.168.50.0/24".parse().unwrap(), 2, None));
        routes.insert(SubnetRoute::new("0.0.0.0/0".parse().unwrap(), 3, None));
        routes.insert(SubnetRoute::new("0.0.0.0/1".parse().unwrap(), 3, None));
        let local = vec!["192.168.1.0/24".parse().unwrap()];
        let selected = remote_overlay_subnets(&routes, &local);
        assert_eq!(selected, vec!["192.168.50.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn is_direct_outbound_resolves_custom_names_and_select_groups() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let mut router = LineRouter::new();
        router.insert("home-direct", Line::direct(Arc::clone(&transport)));
        router.insert(
            "proxy-a",
            Line::socks5(
                Arc::clone(&transport),
                Endpoint::direct("127.0.0.1:1080".parse::<SocketAddr>().unwrap()),
            ),
        );
        router.insert_select(
            "auto-group",
            vec!["home-direct".into(), "proxy-a".into()],
            "home-direct",
        );
        assert!(is_direct_outbound(&router, "home-direct"));
        assert!(is_direct_outbound(&router, "auto-group"));
        assert!(!is_direct_outbound(&router, "proxy-a"));
        router.select_member("auto-group", "proxy-a").unwrap();
        assert!(!is_direct_outbound(&router, "auto-group"));
    }

    #[tokio::test]
    async fn udp_session_table_reuses_socket_delivers_multiple_replies_and_evicts() {
        let counting = Arc::new(CountingTransport::new());
        let remote: SocketAddr = "203.0.113.10:9000".parse().unwrap();
        let mut server = counting.inner.bind_udp(Endpoint::direct(remote)).await.unwrap();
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
        let mut table = UdpSessionTable::with_limits(
            transport,
            false,
            reply_tx,
            2,
            Duration::from_secs(5),
        );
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
        assert_eq!(sources[0], sources[1], "same flow must keep stable source port");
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

    #[tokio::test]
    async fn bypass_dns_falls_back_when_first_upstream_bind_fails() {
        let counting = Arc::new(CountingTransport::new());
        counting.fail_first_bind.store(1, Ordering::SeqCst);
        let bad: SocketAddr = "203.0.113.1:53".parse().unwrap();
        let good: SocketAddr = "203.0.113.2:53".parse().unwrap();
        let mut server = counting.inner.bind_udp(Endpoint::direct(good)).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(&buf[..n], from).await;
            }
        });
        let transport: Arc<dyn Transport> = counting.clone();
        let query = UdpDatagram {
            src: "10.144.0.3:53000".parse().unwrap(),
            dst: "198.18.0.1:53".parse().unwrap(),
            payload: b"\x12\x34dns-query".to_vec(),
        };
        let reply = bypass_dns(&transport, &query, &[bad, good]).await.unwrap();
        let parsed = parse_udp(&reply).unwrap();
        assert_eq!(parsed.src, query.dst);
        assert_eq!(parsed.dst, query.src);
        assert_eq!(parsed.payload, query.payload);
        assert_eq!(counting.binds.load(Ordering::SeqCst), 2);
    }
}
