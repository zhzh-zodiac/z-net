//! SOCKS5 CONNECT and UDP ASSOCIATE service reachable only through an EasyTier virtual TCP listener.
use std::collections::{hash_map::Entry, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use crate::config::UrlTestGroupConfig;
use crate::conns::{ConnectionId, ConnectionRecord, ConnectionRegistry};
use crate::forward::LineRouter;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use znet_core::DEFAULT_EXIT_DISCOVERY_PORT;
use znet_core::{Endpoint, Outbound, Target};
use znet_proxy::exit::ExitAcl;
use znet_proxy::socks5::udp::{decode_datagram, encode_datagram};
use znet_proxy::socks5::{encode_address, negotiate_auth, CMD_CONNECT, CMD_UDP_ASSOCIATE};
use znet_transport::{BoxDatagram, BoxStreamAcceptor, BoxStreamConn, Transport};

pub type SharedRouter = Arc<RwLock<Arc<ExitRouter>>>;

#[derive(Default)]
pub struct ExitRouter {
    router: Arc<LineRouter>,
    outbounds: HashMap<String, Outbound>,
    urltest: HashMap<String, UrlTestGroupConfig>,
}

impl ExitRouter {
    pub fn new(
        router: Arc<LineRouter>,
        outbounds: Vec<Outbound>,
        urltest: &[UrlTestGroupConfig],
    ) -> Self {
        Self {
            router,
            outbounds: outbounds
                .into_iter()
                .map(|line| (line.name().to_owned(), line))
                .collect(),
            urltest: urltest
                .iter()
                .map(|group| (group.name.clone(), group.clone()))
                .collect(),
        }
    }

    fn same_udp_route(&self, latest: &Self, outbound: &str, node: &str) -> bool {
        self.outbounds.get(outbound) == latest.outbounds.get(outbound)
            && self.outbounds.get(node) == latest.outbounds.get(node)
            && self.urltest.get(outbound) == latest.urltest.get(outbound)
    }

    /// 按出站名查询**当前** UDP 能力：订阅组切换节点后结果会变化，
    /// 因此 Discovery 每次响应都要重新计算，不能沿用配置期的静态标记。
    pub fn supports_udp(&self, outbound: &str) -> bool {
        self.router.supports_udp(Some(outbound))
    }
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_TARGET_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONNECTIONS: usize = 512;
const MAX_DISCOVERY_CONNECTIONS: usize = 64;
const DISCOVERY_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CATALOG_SIZE: usize = 16 * 1024;
const MAX_UDP_TARGETS: usize = 32;
const MAX_LISTENER_UDP_TARGETS: usize = 256;
const MAX_UDP_ASSOCIATIONS: usize = 128;
const MAX_UDP_PACKET: usize = 4096;

struct UdpLimits {
    associations: Semaphore,
    targets: Arc<Semaphore>,
}

impl Default for UdpLimits {
    fn default() -> Self {
        Self {
            associations: Semaphore::new(MAX_UDP_ASSOCIATIONS),
            targets: Arc::new(Semaphore::new(MAX_LISTENER_UDP_TARGETS)),
        }
    }
}

#[derive(Clone)]
pub struct UdpRelay {
    pub transport: Arc<dyn Transport>,
    pub bind: Endpoint,
}

async fn read_exact(conn: &mut BoxStreamConn, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = conn.read(buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

async fn reply(conn: &mut BoxStreamConn, code: u8) -> io::Result<()> {
    conn.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

fn check_shared_direct(ip: IpAddr) -> znet_core::NetResult<()> {
    let ip = ip.to_canonical();
    let link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    if ip.is_loopback() || ip.is_unspecified() || link_local {
        return Err(znet_core::NetError::InvalidTarget(
            "shared direct exit rejects local addresses".into(),
        ));
    }
    Ok(())
}

async fn request(conn: &mut BoxStreamConn) -> io::Result<(u8, Target)> {
    let mut header = [0; 4];
    read_exact(conn, &mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    if !matches!(header[1], CMD_CONNECT | CMD_UDP_ASSOCIATE) {
        reply(conn, 7).await?;
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let result = match header[3] {
        1 => {
            let mut ip = [0; 4];
            read_exact(conn, &mut ip).await?;
            Some((Some(IpAddr::V4(Ipv4Addr::from(ip))), None))
        }
        4 => {
            let mut ip = [0; 16];
            read_exact(conn, &mut ip).await?;
            Some((Some(IpAddr::V6(Ipv6Addr::from(ip))), None))
        }
        3 => {
            let mut len = [0];
            read_exact(conn, &mut len).await?;
            if len[0] == 0 {
                None
            } else {
                let mut name = vec![0; len[0] as usize];
                read_exact(conn, &mut name).await?;
                Some((
                    None,
                    Some(String::from_utf8(name).map_err(|_| io::ErrorKind::InvalidData)?),
                ))
            }
        }
        _ => None,
    };
    let Some((ip, name)) = result else {
        reply(conn, 8).await?;
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    };
    let mut port = [0; 2];
    read_exact(conn, &mut port).await?;
    let port = u16::from_be_bytes(port);
    let target = match ip {
        Some(ip) => Target::Ip(SocketAddr::new(ip, port)),
        None => Target::domain(name.unwrap(), port).map_err(|_| io::ErrorKind::InvalidData)?,
    };
    Ok((header[1], target))
}

struct RoutedExit {
    id: String,
    outbound: String,
    registry: Arc<ConnectionRegistry>,
    udp_limits: UdpLimits,
}

impl RoutedExit {
    fn connection_record(&self, target: String, peer: IpAddr) -> ConnectionRecord {
        ConnectionRecord::new(target)
            .with_scene(format!("shared-exit:{}", self.id))
            .with_outbound(self.outbound.clone())
            .with_peer(peer.to_string())
    }
}

struct RegisteredConnection<'a> {
    registry: &'a ConnectionRegistry,
    id: ConnectionId,
}

impl Drop for RegisteredConnection<'_> {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

/// Serve one SOCKS5 connection through the selected named outbound.
async fn serve_routed_connection(
    mut client: BoxStreamConn,
    router: SharedRouter,
    exit: &RoutedExit,
    acl: &ExitAcl,
    peer: IpAddr,
    udp: UdpRelay,
    handshake_timeout: Duration,
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + handshake_timeout;
    let (command, target) = tokio::time::timeout_at(deadline, async {
        negotiate_auth(&mut client, &acl.socks5_auth())
            .await
            .map_err(io::Error::other)?;
        request(&mut client).await
    })
    .await??;
    if command == CMD_UDP_ASSOCIATE {
        return serve_udp(client, peer, target, router, exit, udp, deadline).await;
    }
    let dial_started = std::time::Instant::now();
    let router = router.read().unwrap().clone();
    let (id, cancel) = exit
        .registry
        .register(exit.connection_record(target.to_string(), peer));
    let _registration = RegisteredConnection {
        registry: &exit.registry,
        id,
    };
    let dial = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(()),
        result = tokio::time::timeout_at(
            deadline,
            router.router.dial_shared(&exit.outbound, &target, check_shared_direct),
        ) => result.map_err(io::Error::from).and_then(|r| r.map_err(io::Error::other)),
    };
    let upstream = match dial {
        Ok((_, conn)) => conn,
        Err(err) => {
            if let Some(metrics) = exit.registry.metrics() {
                metrics.record_dial_result(
                    &exit.outbound,
                    false,
                    None,
                    crate::metrics::engine::now_unix_secs(),
                );
            }
            if err.kind() != io::ErrorKind::TimedOut {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::timeout_at(deadline, reply(&mut client, 5)) => {}
                }
            }
            return Err(err);
        }
    };
    let dial_ms = dial_started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    exit.registry.set_dial_latency(id, dial_ms);
    if let Some(metrics) = exit.registry.metrics() {
        metrics.record_dial_result(
            &exit.outbound,
            true,
            Some(dial_ms),
            crate::metrics::engine::now_unix_secs(),
        );
    }
    // 先拆分再回成功应答：拆分失败说明该线路无法双向并发转发，此时必须给客户端
    // SOCKS5 失败码，而不是先回 `reply(0)` 再让隧道立刻断掉。
    let Some(upstream_halves) = upstream.split_conn() else {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::timeout_at(deadline, reply(&mut client, 1)) => {}
        }
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    };
    let metric_handle = exit.registry.metric_handle(id);
    tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        result = async {
            tokio::time::timeout_at(deadline, reply(&mut client, 0)).await??;
            let client_halves = client
                .split_conn()
                .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
            let on_up = |bytes: u64| {
                if let Some(metrics) = &metric_handle {
                    metrics.add_up(bytes);
                }
            };
            let on_down = |bytes: u64| {
                if let Some(metrics) = &metric_handle {
                    metrics.add_down(bytes);
                }
            };
            znet_proxy::relay::relay_split_with_hooks(
                client_halves,
                upstream_halves,
                on_up,
                on_down,
            )
            .await
            .map_err(relay_error)?;
            Ok(())
        } => result,
    }
}

/// `NetError` 收口为 `io::Error`：I/O 错误原样透传，其余用 `io::Error::other` 包装，
/// 保留原始描述以便日志定位。
fn relay_error(err: znet_core::NetError) -> io::Error {
    match err {
        znet_core::NetError::Io(err) => err,
        other => io::Error::other(other),
    }
}

async fn serve_udp(
    mut client: BoxStreamConn,
    peer: IpAddr,
    target: Target,
    router: SharedRouter,
    exit: &RoutedExit,
    udp: UdpRelay,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    if !router
        .read()
        .unwrap()
        .router
        .supports_udp(Some(&exit.outbound))
    {
        tokio::time::timeout_at(deadline, reply(&mut client, 7)).await??;
        return Err(io::ErrorKind::Unsupported.into());
    }
    let Target::Ip(expected) = target else {
        return tokio::time::timeout_at(deadline, reply(&mut client, 2)).await?;
    };
    if !expected.ip().is_unspecified() && expected.ip() != peer {
        return tokio::time::timeout_at(deadline, reply(&mut client, 2)).await?;
    }
    let Ok(_permit) = exit.udp_limits.associations.try_acquire() else {
        return tokio::time::timeout_at(deadline, reply(&mut client, 1)).await?;
    };
    let relay = tokio::time::timeout_at(deadline, udp.transport.bind_udp(udp.bind)).await?;
    let Ok(relay) = relay else {
        return tokio::time::timeout_at(deadline, reply(&mut client, 1)).await?;
    };
    let Some(local) = relay.local_endpoint().filter(|local| local.port() != 0) else {
        return tokio::time::timeout_at(deadline, reply(&mut client, 1)).await?;
    };
    let ip = if local.ip().is_unspecified() {
        udp.bind.ip()
    } else {
        local.ip()
    };
    let mut response = vec![5, 0, 0];
    encode_address(
        &mut response,
        &Target::Ip(SocketAddr::new(ip, local.port())),
    )
    .map_err(io::Error::other)?;
    let (id, cancel) = exit.registry.register(
        exit.connection_record(format!("udp:{peer}"), peer)
            .with_protocol("udp"),
    );
    let metric_handle = exit.registry.metric_handle(id);
    let _registration = RegisteredConnection {
        registry: &exit.registry,
        id,
    };
    tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        result = tokio::time::timeout_at(deadline, client.write_all(&response)) => result??,
    }

    let mut control = [0; 1];
    tokio::select! {
        // The control stream has no further messages after UDP ASSOCIATE.
        result = client.read(&mut control) => result.map(|_| ()),
        result = relay_udp(relay, peer, expected.port(), router, exit, metric_handle) => result,
        _ = cancel.cancelled() => Ok(()),
    }
}

async fn relay_udp(
    mut relay: BoxDatagram,
    peer: IpAddr,
    mut client_port: u16,
    router: SharedRouter,
    exit: &RoutedExit,
    metric_handle: Option<crate::metrics::MetricHandle>,
) -> io::Result<()> {
    let outbound = exit.outbound.as_str();
    let mut targets: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut workers = tokio::task::JoinSet::new();
    let (mut responses, mut replies) = mpsc::channel::<(Endpoint, Vec<u8>)>(32);
    let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    let mut packet = vec![0; MAX_UDP_PACKET + 1];
    let mut current_router = router.read().unwrap().clone();
    let mut current_node = None;
    let mut refresh = tokio::time::interval(Duration::from_secs(1));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    enum Event {
        Received(io::Result<(usize, Endpoint)>),
        Reply(Endpoint, Vec<u8>),
        Refresh,
    }
    loop {
        let event = tokio::select! {
            _ = &mut idle => return Ok(()),
            _ = refresh.tick(), if !workers.is_empty() => Event::Refresh,
            _ = workers.join_next(), if !workers.is_empty() => {
                targets.retain(|_, sender| !sender.is_closed());
                Event::Refresh
            }
            Some((source, frame)) = replies.recv() => Event::Reply(source, frame),
            received = relay.recv_from(&mut packet) => Event::Received(received),
        };
        let latest = router.read().unwrap().clone();
        let Some(node) = latest.router.resolve_node(outbound) else {
            return Ok(());
        };
        if !latest.router.supports_udp(Some(&node)) {
            return Ok(());
        }
        let changed = current_node
            .as_ref()
            .is_some_and(|previous| previous != &node)
            || (!Arc::ptr_eq(&current_router, &latest)
                && !current_router.same_udp_route(&latest, outbound, &node));
        if changed {
            workers.shutdown().await;
            targets.clear();
            (responses, replies) = mpsc::channel(32);
        }
        current_node = Some(node.clone());
        current_router = latest;

        let received = match event {
            Event::Refresh => continue,
            Event::Reply(source, frame) => {
                if !changed {
                    let frame_len = frame.len() as u64;
                    if let Ok(Ok(_)) =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, relay.send_to(&frame, source)).await
                    {
                        if let Some(m) = &metric_handle {
                            m.add_down(frame_len);
                        }
                    }
                    idle.as_mut()
                        .reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                }
                continue;
            }
            Event::Received(received) => received,
        };
        let Some((len, source)) = bounded_datagram(received)? else {
            continue;
        };
        if source.ip() != peer
            || source.port() == 0
            || (client_port != 0 && source.port() != client_port)
        {
            continue;
        }
        let Ok((target, payload)) = decode_datagram(&packet[..len]) else {
            continue;
        };
        if let Some(m) = &metric_handle {
            m.add_up(payload.len() as u64);
        }
        client_port = source.port();
        let target_count = targets.len();
        let sender = match targets.entry(target) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if target_count < MAX_UDP_TARGETS => {
                let Ok(permit) = exit.udp_limits.targets.clone().try_acquire_owned() else {
                    continue;
                };
                let (sender, receiver) = mpsc::channel(8);
                let line = current_router.router.clone();
                let worker_target = entry.key().clone();
                let responses = responses.clone();
                workers.spawn(async move {
                    let _permit = permit;
                    relay_udp_target(line, node, worker_target, source, receiver, responses).await
                });
                entry.insert(sender)
            }
            Entry::Vacant(_) => continue,
        };
        if sender.try_send(payload.to_vec()).is_ok() {
            idle.as_mut()
                .reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
        }
    }
}

// A spare byte distinguishes a truncated datagram from one that fits exactly.
fn bounded_datagram(
    received: io::Result<(usize, Endpoint)>,
) -> io::Result<Option<(usize, Endpoint)>> {
    match received {
        Ok((len, source)) if len <= MAX_UDP_PACKET => Ok(Some((len, source))),
        Ok(_) => Ok(None),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ) || (cfg!(windows) && err.raw_os_error() == Some(10040))
                || matches!(
                    err.get_ref()
                        .and_then(|source| source.downcast_ref::<znet_core::NetError>()),
                    Some(znet_core::NetError::Protocol(_))
                ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

async fn relay_udp_target(
    router: Arc<LineRouter>,
    outbound: String,
    target: Target,
    client: Endpoint,
    mut packets: mpsc::Receiver<Vec<u8>>,
    responses: mpsc::Sender<(Endpoint, Vec<u8>)>,
) -> io::Result<()> {
    let logical_dest = match &target {
        Target::Ip(addr) => *addr,
        Target::Domain { port, .. } => SocketAddr::from(([0, 0, 0, 0], *port)),
    };
    let endpoint = Endpoint::direct(logical_dest);
    let (_, line) = router.udp_line(Some(&outbound)).map_err(io::Error::other)?;
    let mut upstream = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        line.connect_udp_filtered(&target, logical_dest, Some(check_shared_direct)),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut packet = vec![0; MAX_UDP_PACKET + 1];
    let idle = tokio::time::sleep(UDP_TARGET_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            payload = packets.recv() => {
                let Some(payload) = payload else { return Ok(()) };
                tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    upstream.send_to(&payload, endpoint),
                ).await??;
                idle.as_mut().reset(tokio::time::Instant::now() + UDP_TARGET_TIMEOUT);
            }
            received = upstream.recv_from(&mut packet) => {
                let Some((len, source)) = bounded_datagram(received)? else {
                    continue;
                };
                if source == endpoint {
                    let frame = encode_datagram(&target, &packet[..len])
                        .map_err(io::Error::other)?;
                    if frame.len() <= MAX_UDP_PACKET {
                        let _ = responses.try_send((client, frame));
                        idle.as_mut().reset(tokio::time::Instant::now() + UDP_TARGET_TIMEOUT);
                    }
                }
            }
        }
    }
}

/// Resolve a shared exit’s peer policy against the global sharing ACL.
pub fn shared_exit_acl(global: Option<&ExitAcl>, allowed_peers: &[IpAddr]) -> ExitAcl {
    let Some(global) = global else {
        // Invalid global policy must also close exits with a peer override.
        return ExitAcl::deny_all();
    };
    if allowed_peers.is_empty() {
        return global.clone();
    }
    let mut acl =
        match ExitAcl::deny_all().with_peers(allowed_peers.iter().map(ToString::to_string)) {
            Ok(acl) => acl,
            Err(err) => {
                crate::logging::warn(
                    "exit",
                    format!("invalid shared exit peer list, denying all peers: {err}"),
                );
                return ExitAcl::deny_all();
            }
        };
    if let Some(credential) = global.credential() {
        acl = acl.with_credential(&credential.username, &credential.password);
    }
    acl
}

pub async fn serve_routed(
    mut listener: BoxStreamAcceptor,
    router: SharedRouter,
    outbound: String,
    acl: Arc<ExitAcl>,
    udp: UdpRelay,
    exit_id: String,
    registry: Arc<ConnectionRegistry>,
) -> io::Result<()> {
    let exit = Arc::new(RoutedExit {
        id: exit_id,
        outbound,
        registry,
        udp_limits: UdpLimits::default(),
    });
    let mut connections = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (client, peer_addr) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Target::Ip(peer) = peer_addr else {
            continue;
        };
        if acl.check_peer(&Target::Ip(peer)).is_err() {
            continue;
        }
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            continue;
        };
        let router = router.clone();
        let exit = exit.clone();
        let acl = acl.clone();
        let udp = udp.clone();
        connections.spawn(async move {
            let _permit = permit;
            if let Err(err) = serve_routed_connection(
                client,
                router,
                &exit,
                &acl,
                peer.ip(),
                udp,
                HANDSHAKE_TIMEOUT,
            )
            .await
            {
                crate::logging::warn(
                    "exit",
                    format!(
                        "shared exit connection failed: exit={} outbound={} peer={peer} err={err}",
                        exit.id, exit.outbound
                    ),
                );
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeerExit {
    pub id: String,
    pub name: String,
    pub outbound: String,
    pub port: u16,
    #[serde(default)]
    pub auth_required: bool,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AdvertisedExit {
    pub exit: DiscoveredPeerExit,
    /// 路由器中的出站名。`exit.outbound` 是对外展示名，两者可能不同：
    /// default 直连出口展示 `direct`，路由器里可能是 `__builtin-direct`。
    pub router_outbound: String,
    pub acl: ExitAcl,
}

#[derive(Serialize, Deserialize)]
pub struct ExitCatalog {
    pub hostname: String,
    pub exits: Vec<DiscoveredPeerExit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_control_port: Option<u16>,
}
pub struct RemoteControlDiscoveryInfo {
    pub port: u16,
    pub allowed_peers: Vec<ipnet::IpNet>,
}

/// 对外广告发现目录。
///
/// `exits` 由守护进程每轮按**真实绑定结果**刷新，`router` 是最新路由表：
/// 每个请求都基于当前两者重新过滤 ACL、重算 UDP 能力，因此失败的端口不会出现，
/// 订阅组切换节点后 `udp` 标记也会立刻跟上。
pub async fn serve_discovery(
    remote: Arc<RwLock<Option<RemoteControlDiscoveryInfo>>>,
    mut listener: BoxStreamAcceptor,
    hostname: String,
    exits: Arc<RwLock<Vec<AdvertisedExit>>>,
    router: SharedRouter,
) -> io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_DISCOVERY_CONNECTIONS));
    loop {
        let (mut conn, peer_addr) = tokio::select! {
            result = listener.accept() => result?,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            continue;
        };
        let catalog = {
            let router = router.read().unwrap().clone();
            let exits = exits
                .read()
                .unwrap()
                .iter()
                .filter(|entry| entry.acl.check_peer(&peer_addr).is_ok())
                .map(|entry| {
                    let mut exit = entry.exit.clone();
                    exit.udp = router.supports_udp(&entry.router_outbound);
                    exit
                })
                .collect();
            ExitCatalog {
 remote_control_port:remote.read().unwrap().as_ref().filter(|info|matches!(&peer_addr,Target::Ip(a) if info.allowed_peers.iter().any(|n|n.contains(&a.ip())))).map(|info|info.port),
                hostname: hostname.clone(),
                exits,
            }
        };
        connections.spawn(async move {
            let _permit = permit;
            let Ok(mut line) = serde_json::to_vec(&catalog) else {
                return;
            };
            if line.len() <= MAX_CATALOG_SIZE {
                line.push(b'\n');
                let _ = tokio::time::timeout(DISCOVERY_WRITE_TIMEOUT, conn.write_all(&line)).await;
            }
        });
    }
}

pub async fn discover_peer_exits(
    transport: &dyn Transport,
    peer_vip: IpAddr,
    timeout: Duration,
) -> io::Result<ExitCatalog> {
    tokio::time::timeout(timeout, async {
        let mut conn = transport
            .dial(Endpoint::overlay(peer_vip, DEFAULT_EXIT_DISCOVERY_PORT))
            .await
            .map_err(|err| io::Error::other(err.to_string()))?;
        let mut bytes = Vec::new();
        loop {
            let mut byte = [0];
            read_exact(&mut conn, &mut byte).await?;
            if byte[0] == b'\n' {
                break;
            }
            if bytes.len() >= MAX_CATALOG_SIZE {
                return Err(io::Error::other("exit catalog too large"));
            }
            bytes.push(byte[0]);
        }
        let catalog: ExitCatalog = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        Ok(catalog)
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use znet_proxy::Socks5Client;
    async fn serve_test_routed(
        listener: BoxStreamAcceptor,
        router: Arc<LineRouter>,
        outbound: String,
        acl: Arc<ExitAcl>,
    ) -> io::Result<()> {
        serve_routed(
            listener,
            Arc::new(RwLock::new(Arc::new(ExitRouter::new(router, vec![], &[])))),
            outbound,
            acl,
            UdpRelay {
                transport: Arc::new(znet_transport::OsTransport::new()),
                bind: Endpoint::direct(([127, 0, 0, 1], 0)),
            },
            "test".into(),
            Arc::new(ConnectionRegistry::new()),
        )
        .await
    }

    use super::*;
    use crate::forward::Line;
    use znet_proxy::socks5::Socks5Server;
    use znet_transport::{BoxFuture, Datagram, MockTransport};

    fn test_router(router: LineRouter) -> SharedRouter {
        Arc::new(RwLock::new(Arc::new(ExitRouter::new(
            Arc::new(router),
            vec![],
            &[],
        ))))
    }

    /// 目录里的 `udp` 由当前路由重算，构造期望值时要按心跳后的能力覆盖。
    fn with_udp(entry: &AdvertisedExit, udp: bool) -> DiscoveredPeerExit {
        let mut exit = entry.exit.clone();
        exit.udp = udp;
        exit
    }

    #[derive(Clone)]
    struct MeshMock(MockTransport);
    impl Transport for MeshMock {
        fn name(&self) -> &str {
            "mesh-mock"
        }
        fn dial(&self, dst: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamConn>> {
            let addr = dst.as_socket_addr().unwrap_or_else(|| match dst {
                Endpoint::Overlay { ip, port } => SocketAddr::new(ip, port),
                _ => unreachable!(),
            });
            self.0.dial_addr(addr)
        }
        fn listen(
            &self,
            local: Endpoint,
        ) -> BoxFuture<'_, znet_core::NetResult<BoxStreamAcceptor>> {
            self.0.listen_addr(local.as_socket_addr().unwrap())
        }
        fn bind_udp(
            &self,
            local: Endpoint,
        ) -> BoxFuture<'_, znet_core::NetResult<Box<dyn Datagram>>> {
            Box::pin(async move {
                let socket = self
                    .0
                    .bind_udp_addr((local.ip(), local.port()).into())
                    .await?;
                Ok(match local {
                    Endpoint::Direct { .. } => socket,
                    Endpoint::Overlay { .. } => Box::new(MeshDatagram(socket)),
                })
            })
        }
    }

    struct MeshDatagram(BoxDatagram);

    impl Datagram for MeshDatagram {
        fn send_to<'a>(
            &'a mut self,
            buf: &'a [u8],
            dst: Endpoint,
        ) -> BoxFuture<'a, io::Result<usize>> {
            self.0
                .send_to(buf, Endpoint::direct((dst.ip(), dst.port())))
        }

        fn recv_from<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
            Box::pin(async move {
                let (len, source) = self.0.recv_from(buf).await?;
                Ok((len, Endpoint::overlay(source.ip(), source.port())))
            })
        }

        fn local_endpoint(&self) -> Option<Endpoint> {
            self.0
                .local_endpoint()
                .map(|endpoint| Endpoint::overlay(endpoint.ip(), endpoint.port()))
        }
    }

    #[tokio::test]
    async fn udp_associate_authenticates_pins_endpoint_and_survives_equivalent_reload() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mesh = Arc::new(MeshMock(MockTransport::new()));
            let peer: IpAddr = "10.144.0.3".parse().unwrap();
            let proxy: SocketAddr = "10.144.0.2:10801".parse().unwrap();
            let destination: SocketAddr = "192.0.2.4:53".parse().unwrap();
            let listener = MeshPeerAcceptor::listen(&mesh, proxy, peer).await;
            let mut echo = mesh.0.bind_udp_addr(destination).await.unwrap();
            let mut router = LineRouter::new();
            router.insert(
                "direct",
                Line::direct_with_dns_list(Arc::new(mesh.0.clone()), vec![]),
            );
            let udp = UdpRelay {
                transport: mesh.clone(),
                bind: Endpoint::direct(SocketAddr::new(proxy.ip(), 0)),
            };
            let acl = ExitAcl::deny_all()
                .with_peers([peer.to_string()])
                .unwrap()
                .with_credential("mesh", "secret");
            let registry = Arc::new(ConnectionRegistry::new());
            let shared = test_router(router.clone());
            let server = tokio::spawn(serve_routed(
                listener,
                shared.clone(),
                "direct".into(),
                Arc::new(acl),
                udp,
                "test".into(),
                registry.clone(),
            ));

            assert!(Socks5Client::no_auth(mesh.clone(), Endpoint::direct(proxy))
                .associate_udp()
                .await
                .is_err());
            let auth = znet_proxy::Auth::UsernamePassword {
                username: "mesh".into(),
                password: "secret".into(),
            };
            let assoc = Socks5Client::new(mesh.clone(), Endpoint::direct(proxy), auth)
                .associate_udp()
                .await
                .unwrap();
            let relay = assoc.relay_endpoint();
            assert_eq!(relay.ip(), proxy.ip());
            assert_ne!(relay.port(), 0);
            let active = registry.snapshot();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].target, format!("udp:{peer}"));
            assert_eq!(active[0].scene.as_deref(), Some("shared-exit:test"));
            assert_eq!(active[0].peer.as_deref(), Some("10.144.0.3"));

            let mut outsider = mesh
                .0
                .bind_udp_addr("10.144.0.4:0".parse().unwrap())
                .await
                .unwrap();
            let target = Target::Ip(destination);
            let packet = encode_datagram(&target, b"spoofed").unwrap();
            outsider.send_to(&packet, relay).await.unwrap();
            let mut buf = [0; 256];
            assert!(
                tokio::time::timeout(Duration::from_millis(30), echo.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            let mut client = mesh
                .0
                .bind_udp_addr(SocketAddr::new(peer, 0))
                .await
                .unwrap();
            let mut other_port = mesh
                .0
                .bind_udp_addr(SocketAddr::new(peer, 0))
                .await
                .unwrap();
            other_port.send_to(b"invalid", relay).await.unwrap();
            other_port
                .send_to(&vec![0; MAX_UDP_PACKET + 2], relay)
                .await
                .unwrap();
            let mut upstream_source = None;
            for payload in [b"first".as_slice(), b"second".as_slice()] {
                client
                    .send_to(&encode_datagram(&target, payload).unwrap(), relay)
                    .await
                    .unwrap();
                let (len, source) = echo.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], payload);
                if let Some(previous) = upstream_source {
                    assert_eq!(
                        source, previous,
                        "equivalent reload replaced the UDP worker"
                    );
                }
                upstream_source = Some(source);
                echo.send_to(payload, source).await.unwrap();
                let (len, source) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, relay);
                assert_eq!(
                    decode_datagram(&buf[..len]).unwrap(),
                    (target.clone(), payload)
                );
                if payload == b"first" {
                    other_port.send_to(&packet, relay).await.unwrap();
                    *shared.write().unwrap() =
                        Arc::new(ExitRouter::new(Arc::new(router.clone()), vec![], &[]));
                }
            }
            let configured = Outbound::Direct(znet_core::DirectOutbound::new("direct"));
            *shared.write().unwrap() =
                Arc::new(ExitRouter::new(Arc::new(router), vec![configured], &[]));
            client
                .send_to(&encode_datagram(&target, b"changed").unwrap(), relay)
                .await
                .unwrap();
            let (len, source) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"changed");
            assert_ne!(Some(source), upstream_source);
            assert_eq!(registry.converge_outbound("direct"), 1);
            assert!(registry.snapshot().is_empty());
            let mut control = assoc.take_control();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn peer_exit_udp_domain_round_trips_through_direct_and_socks5() {
        use znet_stack::dns::{encode_a_response, parse_query};

        tokio::time::timeout(Duration::from_secs(3), async {
            let mock = Arc::new(MockTransport::new());
            // Mock sockets bound to the wildcard report that address as their source.
            let peer = Ipv4Addr::UNSPECIFIED.into();
            let mesh = Arc::new(MeshMock(mock.as_ref().clone()));
            let dns_addr = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
            let echo_ip = Ipv4Addr::new(192, 0, 2, 9);
            let mut dns = mock.bind_udp_addr(dns_addr).await.unwrap();
            let mut echo = mock.bind_udp_addr((echo_ip, 443).into()).await.unwrap();
            let target = Target::domain("udp.example.com", 443).unwrap();
            let echo_task = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (len, from) = dns.recv_from(&mut buf).await.unwrap();
                let query = parse_query(&buf[..len]).unwrap();
                assert_eq!(query.name.trim_end_matches('.'), "udp.example.com");
                dns.send_to(&encode_a_response(&query, echo_ip, 60), from)
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let (len, from) = echo.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..len], b"quic");
                    echo.send_to(b"reply", from).await.unwrap();
                }
            });
            let mut router = LineRouter::new();
            router.insert("direct", Line::direct_with_dns(mock.clone(), dns_addr));
            let direct_addr = SocketAddr::from(([10, 144, 0, 2], 10810));
            router.insert(
                "socks5",
                Line::socks5(mock.clone(), Endpoint::direct(direct_addr)),
            );
            let router = test_router(router);
            let mut servers = tokio::task::JoinSet::new();
            for (addr, outbound) in [
                (direct_addr, "direct"),
                (SocketAddr::from(([10, 144, 0, 2], 10811)), "socks5"),
            ] {
                servers.spawn(serve_routed(
                    MeshPeerAcceptor::listen(&mesh, addr, peer).await,
                    router.clone(),
                    outbound.into(),
                    Arc::new(ExitAcl::allow_any()),
                    UdpRelay {
                        transport: mock.clone(),
                        bind: Endpoint::direct(SocketAddr::new(addr.ip(), 0)),
                    },
                    outbound.into(),
                    Arc::new(ConnectionRegistry::new()),
                ));
                let mut client =
                    Socks5Client::no_auth(mesh.clone(), Endpoint::overlay(addr.ip(), addr.port()))
                        .associate_udp()
                        .await
                        .unwrap();
                client.send_to(&target, b"quic").await.unwrap();
                let mut reply = [0; 64];
                let (source, len) = client.recv_from(&mut reply).await.unwrap();
                assert_eq!(source, target);
                assert_eq!(&reply[..len], b"reply");
            }
            echo_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_associate_honors_the_requested_source_port() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mock = Arc::new(MockTransport::new());
            let proxy = SocketAddr::from(([127, 0, 0, 1], 10810));
            let destination = SocketAddr::from(([192, 0, 2, 4], 443));
            let mut router = LineRouter::new();
            router.insert("direct", Line::direct_with_dns_list(mock.clone(), vec![]));
            let server = tokio::spawn(serve_routed(
                mock.listen_addr(proxy).await.unwrap(),
                test_router(router),
                "direct".into(),
                Arc::new(ExitAcl::loopback_only()),
                UdpRelay {
                    transport: mock.clone(),
                    bind: Endpoint::loopback(0),
                },
                "test".into(),
                Arc::new(ConnectionRegistry::new()),
            ));
            let mut control = mock.dial_addr(proxy).await.unwrap();
            let mut client = mock
                .bind_udp_addr(([127, 0, 0, 1], 0).into())
                .await
                .unwrap();
            let mut alternate = mock
                .bind_udp_addr(([127, 0, 0, 1], 0).into())
                .await
                .unwrap();
            let port = client.local_endpoint().unwrap().port();
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            read_exact(&mut control, &mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            let mut request = vec![5, CMD_UDP_ASSOCIATE, 0];
            encode_address(&mut request, &Target::Ip(([0, 0, 0, 0], port).into())).unwrap();
            control.write_all(&request).await.unwrap();
            let mut response = [0; 10];
            read_exact(&mut control, &mut response).await.unwrap();
            assert_eq!(&response[..4], &[5, 0, 0, 1]);
            let relay =
                Endpoint::direct((proxy.ip(), u16::from_be_bytes([response[8], response[9]])));
            let mut echo = mock.bind_udp_addr(destination).await.unwrap();
            let target = Target::Ip(destination);
            alternate
                .send_to(&encode_datagram(&target, b"wrong port").unwrap(), relay)
                .await
                .unwrap();
            client
                .send_to(&encode_datagram(&target, b"expected port").unwrap(), relay)
                .await
                .unwrap();
            let mut buf = [0; 64];
            let (len, _) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"expected port");
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_limits_admit_existing_targets_and_recover_capacity() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mock = Arc::new(MockTransport::new());
            let proxy = SocketAddr::from(([127, 0, 0, 1], 10810));
            let peer = Ipv4Addr::UNSPECIFIED.into();
            let mut listener = mock.listen_addr(proxy).await.unwrap();
            let mut router = LineRouter::new();
            router.insert("direct", Line::direct_with_dns_list(mock.clone(), vec![]));
            let router = test_router(router);
            let exit = Arc::new(RoutedExit {
                id: "test".into(),
                outbound: "direct".into(),
                registry: Arc::new(ConnectionRegistry::new()),
                udp_limits: UdpLimits::default(),
            });
            // Reserve capacity to exercise both limits without hundreds of live sockets.
            let _associations = exit
                .udp_limits
                .associations
                .try_acquire_many((MAX_UDP_ASSOCIATIONS - 2) as u32)
                .unwrap();
            let _targets = exit
                .udp_limits
                .targets
                .try_acquire_many((MAX_LISTENER_UDP_TARGETS - MAX_UDP_TARGETS - 1) as u32)
                .unwrap();
            let server_exit = exit.clone();
            let udp = UdpRelay {
                transport: mock.clone(),
                bind: Endpoint::direct((proxy.ip(), 0)),
            };
            let server = tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _ = connections.join_next(), if !connections.is_empty() => {}
                        accepted = listener.accept() => {
                            let (client, _) = accepted.unwrap();
                            let exit = server_exit.clone();
                            let router = router.clone();
                            let udp = udp.clone();
                            connections.spawn(async move {
                                serve_routed_connection(
                                    client, router, &exit, &ExitAcl::allow_any(), peer,
                                    udp, HANDSHAKE_TIMEOUT,
                                ).await.unwrap();
                            });
                        }
                    }
                }
            });
            let client = Socks5Client::no_auth(mock.clone(), Endpoint::direct(proxy));
            let mut first = client.associate_udp().await.unwrap();
            let mut second = client.associate_udp().await.unwrap();
            assert!(matches!(client.associate_udp().await,
                Err(znet_core::NetError::Protocol(message)) if message.ends_with("code 1")));

            let mut echoes = Vec::new();
            for port in 10000..10000 + MAX_UDP_TARGETS as u16 + 2 {
                let addr = SocketAddr::from(([192, 0, 2, 4], port));
                echoes.push((Target::Ip(addr), mock.bind_udp_addr(addr).await.unwrap()));
            }
            let mut buf = [0; 64];
            for (target, echo) in &mut echoes[..MAX_UDP_TARGETS] {
                first.send_to(target, b"test").await.unwrap();
                let (_, source) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(b"reply", source).await.unwrap();
                assert_eq!(first.recv_from(&mut buf).await.unwrap().0, *target);
            }
            let (target, echo) = &mut echoes[MAX_UDP_TARGETS];
            first
                .send_to(target, b"over association limit")
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(30), echo.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            second
                .send_to(target, b"allowed on second association")
                .await
                .unwrap();
            let (_, source) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(b"reply", source).await.unwrap();
            assert_eq!(second.recv_from(&mut buf).await.unwrap().0, *target);
            assert_eq!(exit.udp_limits.targets.available_permits(), 0);

            let (target, echo) = &mut echoes[MAX_UDP_TARGETS + 1];
            second
                .send_to(target, b"over listener limit")
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(30), echo.recv_from(&mut buf))
                    .await
                    .is_err()
            );

            let (existing, existing_echo) = &mut echoes[MAX_UDP_TARGETS];
            second.send_to(existing, b"existing").await.unwrap();
            let (_, source) = existing_echo.recv_from(&mut buf).await.unwrap();
            existing_echo.send_to(b"still works", source).await.unwrap();
            assert_eq!(second.recv_from(&mut buf).await.unwrap().0, *existing);

            drop(first);
            while exit.udp_limits.targets.available_permits() < MAX_UDP_TARGETS {
                tokio::task::yield_now().await;
            }
            let _third = client.associate_udp().await.unwrap();
            let (target, echo) = &mut echoes[MAX_UDP_TARGETS + 1];
            second.send_to(target, b"capacity recovered").await.unwrap();
            let (_, source) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(b"reply", source).await.unwrap();
            assert_eq!(second.recv_from(&mut buf).await.unwrap().0, *target);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_associate_rejects_unsupported_outbound() {
        let mock = Arc::new(MockTransport::new());
        let proxy = "127.0.0.1:10810".parse().unwrap();
        let mut router = LineRouter::new();
        router.insert("http", Line::http(mock.clone(), Endpoint::loopback(8080)));
        let server = tokio::spawn(serve_routed(
            mock.listen_addr(proxy).await.unwrap(),
            test_router(router),
            "http".into(),
            Arc::new(ExitAcl::loopback_only()),
            UdpRelay {
                transport: mock.clone(),
                bind: Endpoint::loopback(0),
            },
            "test".into(),
            Arc::new(ConnectionRegistry::new()),
        ));
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            Socks5Client::no_auth(mock, Endpoint::direct(proxy)).associate_udp(),
        )
        .await
        .unwrap()
        .err()
        .unwrap();
        assert!(
            matches!(error, znet_core::NetError::Protocol(message) if message.ends_with("code 7"))
        );
        server.abort();
    }

    #[tokio::test]
    async fn shared_direct_filters_literals_and_dns_for_tcp_and_udp_only() {
        for raw in [
            "127.0.0.1",
            "127.42.1.2",
            "::1",
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "fe80::1",
            "febf::2",
            "::ffff:127.0.0.1",
            "::ffff:169.254.1.1",
            "::ffff:0.0.0.0",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            let mock = Arc::new(MockTransport::new());
            let addr = SocketAddr::new(ip, 8080);
            let _listener = mock.listen_addr(addr).await.unwrap();
            let mut router = LineRouter::new();
            router.insert(
                "alias",
                Line::Direct {
                    transport: mock,
                    resolver: Some(Arc::new(znet_transport::StaticHostResolver::new([(
                        "host.test".into(),
                        ip,
                    )]))),
                },
            );
            for target in [Target::Ip(addr), Target::domain("host.test", 8080).unwrap()] {
                assert!(
                    matches!(
                        router
                            .dial_shared("alias", &target, check_shared_direct)
                            .await,
                        Err(znet_core::NetError::InvalidTarget(_))
                    ),
                    "{target} -> {ip}"
                );
                let (tx, rx) = mpsc::channel(1);
                drop(tx);
                let (responses, _) = mpsc::channel(1);
                let result = relay_udp_target(
                    Arc::new(router.clone()),
                    "alias".into(),
                    target,
                    Endpoint::loopback(1),
                    rx,
                    responses,
                )
                .await;
                assert!(result.unwrap_err().to_string().contains("shared direct"));
            }
            // 普通本机线路仍然能够连接同一目标。
            router.dial(Some("alias"), &Target::Ip(addr)).await.unwrap();
            router.dial_udp(Some("alias"), addr).await.unwrap();
        }
        for allowed in ["192.0.2.1", "192.168.1.1", "fec0::1", "fd00::1"] {
            check_shared_direct(allowed.parse().unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn socks_request_rejects_domain_controls() {
        let net = MockTransport::new();
        let addr = "127.0.0.1:8080".parse().unwrap();
        let mut listener = net.listen_addr(addr).await.unwrap();
        for byte in [b'\r', b'\n', 0, 1, b' ', b'\t', 127] {
            let mut client = net.dial_addr(addr).await.unwrap();
            let (mut conn, _) = listener.accept().await.unwrap();
            client
                .write_all(&[5, 1, 0, 3, 2, b'a', byte, 0, 80])
                .await
                .unwrap();
            assert_eq!(
                request(&mut conn).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    struct Stalled;
    impl Transport for Stalled {
        fn name(&self) -> &str {
            "stalled"
        }
        fn dial(&self, _: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamConn>> {
            unreachable!()
        }
        fn listen(&self, _: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamAcceptor>> {
            unreachable!()
        }
        fn bind_udp(&self, _: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxDatagram>> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn udp_handshake_deadline_covers_bind_and_both_reply_paths() {
        let net = Arc::new(MockTransport::new());
        let mut router = LineRouter::new();
        router.insert("direct", Line::direct_with_dns_list(net.clone(), vec![]));
        let exit = RoutedExit {
            id: "test".into(),
            outbound: "direct".into(),
            registry: Arc::new(ConnectionRegistry::new()),
            udp_limits: UdpLimits::default(),
        };
        let addr = "127.0.0.1:8080".parse().unwrap();
        let mut listener = net.listen_addr(addr).await.unwrap();
        for phase in ["bind", "success", "reject"] {
            let _client = net.dial_addr(addr).await.unwrap();
            let (mut conn, _) = listener.accept().await.unwrap();
            // 填满 mock 双工流，让握手回包无法完成。
            let _ = tokio::time::timeout(
                Duration::from_millis(1),
                conn.write_all(&vec![0; 1024 * 1024]),
            )
            .await
            .unwrap_err();
            let target = if phase == "reject" {
                "192.0.2.1:1"
            } else {
                "0.0.0.0:0"
            };
            let udp = UdpRelay {
                transport: if phase == "bind" {
                    Arc::new(Stalled)
                } else {
                    net.clone()
                },
                bind: Endpoint::loopback(0),
            };
            let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                serve_udp(
                    conn,
                    addr.ip(),
                    Target::Ip(target.parse().unwrap()),
                    test_router(router.clone()),
                    &exit,
                    udp,
                    deadline,
                ),
            )
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(exit.registry.snapshot().is_empty());
        }
    }

    #[tokio::test]
    async fn pending_tcp_setup_is_registered_and_can_be_cancelled_or_timed_out() {
        for cancel in [false, true] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let mock = Arc::new(MockTransport::new());
                let local = Endpoint::loopback(10804);
                let proxy = Endpoint::loopback(8080);
                let mut proxy_listener = mock.listen(proxy).await.unwrap();
                let mut listener = mock.listen(local).await.unwrap();
                let mut client = mock.dial(local).await.unwrap();
                let (server, _) = listener.accept().await.unwrap();
                let registry = Arc::new(ConnectionRegistry::new());
                let mut router = LineRouter::new();
                router.insert("http", Line::http(mock.clone(), proxy));
                let task_registry = registry.clone();
                let task = tokio::spawn(async move {
                    serve_routed_connection(
                        server,
                        test_router(router),
                        &RoutedExit {
                            id: "test".into(),
                            outbound: "http".into(),
                            registry: task_registry,
                            udp_limits: UdpLimits::default(),
                        },
                        &ExitAcl::loopback_only(),
                        local.ip(),
                        UdpRelay {
                            transport: mock,
                            bind: Endpoint::loopback(0),
                        },
                        if cancel {
                            Duration::from_secs(10)
                        } else {
                            Duration::from_millis(500)
                        },
                    )
                    .await
                });
                client
                    .write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80])
                    .await
                    .unwrap();
                let mut upstream = proxy_listener.accept().await.unwrap().0;
                assert_eq!(registry.snapshot().len(), 1);
                if cancel {
                    assert_eq!(registry.converge_all(), 1);
                    task.await.unwrap().unwrap();
                } else {
                    assert_eq!(
                        task.await.unwrap().unwrap_err().kind(),
                        io::ErrorKind::TimedOut
                    );
                }
                assert!(registry.snapshot().is_empty());
                let mut bytes = [0; 256];
                while upstream.read(&mut bytes).await.unwrap() != 0 {}
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn handshake_times_out_during_negotiation_and_request() {
        for negotiate in [false, true] {
            let mock = Arc::new(MockTransport::new());
            let local: SocketAddr = "127.0.0.1:10801".parse().unwrap();
            let mut listener = mock.listen_addr(local).await.unwrap();
            let mut client = mock.dial_addr(local).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            if negotiate {
                client.write_all(&[5, 1, 0, 5, 1]).await.unwrap();
            }
            let error = serve_routed_connection(
                server,
                SharedRouter::default(),
                &RoutedExit {
                    id: "test".into(),
                    outbound: "direct".into(),
                    registry: Arc::new(ConnectionRegistry::new()),
                    udp_limits: UdpLimits::default(),
                },
                &ExitAcl::loopback_only(),
                local.ip(),
                UdpRelay {
                    transport: mock,
                    bind: Endpoint::direct(SocketAddr::new(local.ip(), 0)),
                },
                Duration::from_millis(20),
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            if negotiate {
                let mut method = [0; 2];
                read_exact(&mut client, &mut method).await.unwrap();
                assert_eq!(method, [5, 0]);
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn tcp_connections_use_updated_router_and_close_on_convergence() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mock = Arc::new(MockTransport::new());
            let proxy: SocketAddr = "127.0.0.1:10801".parse().unwrap();
            let remote: SocketAddr = "192.0.2.4:80".parse().unwrap();
            let mut target_listener = mock.listen_addr(remote).await.unwrap();
            let listener = mock.listen_addr(proxy).await.unwrap();
            let router = SharedRouter::default();
            let registry = Arc::new(ConnectionRegistry::new());
            let server = tokio::spawn(serve_routed(
                listener,
                router.clone(),
                "direct".into(),
                Arc::new(ExitAcl::loopback_only()),
                UdpRelay {
                    transport: mock.clone(),
                    bind: Endpoint::direct(SocketAddr::new(proxy.ip(), 0)),
                },
                "test".into(),
                registry.clone(),
            ));
            let client = Socks5Client::no_auth(mock.clone(), Endpoint::direct(proxy));
            let target = Target::Ip(remote);
            assert!(client.connect(&target).await.is_err());
            let mut updated = LineRouter::new();
            updated.insert("direct", Line::direct_with_dns_list(mock, vec![]));
            *router.write().unwrap() = Arc::new(ExitRouter::new(Arc::new(updated), vec![], &[]));
            let mut connection = client.connect(&target).await.unwrap();
            let (mut accepted, _) = target_listener.accept().await.unwrap();
            connection.write_all(b"hot").await.unwrap();
            let mut data = [0; 3];
            read_exact(&mut accepted, &mut data).await.unwrap();
            assert_eq!(&data, b"hot");
            let active = registry.snapshot();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].target, target.to_string());
            assert_eq!(active[0].peer.as_deref(), Some("127.0.0.1"));
            assert_eq!(active[0].scene.as_deref(), Some("shared-exit:test"));
            assert_eq!(active[0].outbound.as_deref(), Some("direct"));
            assert_eq!(registry.converge_scene("shared-exit:test"), 1);
            assert!(registry.snapshot().is_empty());
            assert_eq!(connection.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(accepted.read(&mut [0]).await.unwrap(), 0);
            server.abort();
        })
        .await
        .unwrap();
    }

    #[test]
    fn discovery_capabilities_are_backward_compatible() {
        let legacy = r#"{"id":"atrust","name":"Office","outbound":"atrust","port":10802}"#;
        let mut exit: DiscoveredPeerExit = serde_json::from_str(legacy).unwrap();
        assert!(!exit.auth_required);
        assert!(!exit.udp);

        exit.auth_required = true;
        exit.udp = true;
        let encoded = serde_json::to_value(&exit).unwrap();
        assert_eq!(encoded["auth_required"], true);
        assert_eq!(encoded["udp"], true);
        assert_eq!(
            serde_json::from_value::<DiscoveredPeerExit>(encoded).unwrap(),
            exit
        );
    }

    #[tokio::test]
    async fn discovery_only_returns_exits_allowed_for_the_peer() {
        let vip = IpAddr::from([10, 144, 0, 2]);
        let peers = [IpAddr::from([10, 144, 0, 3]), IpAddr::from([10, 144, 0, 4])];
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let mut lines = LineRouter::new();
        lines.insert("direct", Line::direct(transport));
        let router = test_router(lines);
        // 第二个出口指向路由器里不存在的出站：UDP 能力必须按当前路由算成 false。
        let exits: Vec<_> = peers
            .iter()
            .enumerate()
            .map(|(index, peer)| AdvertisedExit {
                exit: DiscoveredPeerExit {
                    id: format!("exit-{index}"),
                    name: format!("Exit {index}"),
                    outbound: "direct".into(),
                    port: 10802 + index as u16,
                    auth_required: index == 0,
                    udp: true,
                },
                router_outbound: if index == 0 { "direct" } else { "missing" }.into(),
                acl: ExitAcl::deny_all().with_peers([peer.to_string()]).unwrap(),
            })
            .collect();
        let active = Arc::new(RwLock::new(exits.clone()));
        for (peer, expected) in [
            (peers[0], vec![with_udp(&exits[0], true)]),
            (peers[1], vec![with_udp(&exits[1], false)]),
            (IpAddr::from([10, 144, 0, 5]), vec![]),
        ] {
            let mesh = MeshMock(MockTransport::new());
            let listener = MeshPeerAcceptor::listen(
                &mesh,
                SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT),
                peer,
            )
            .await;
            let task = tokio::spawn(serve_discovery(
                Default::default(),
                listener,
                "node".into(),
                active.clone(),
                router.clone(),
            ));
            assert_eq!(
                discover_peer_exits(&mesh, vip, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .exits,
                expected,
            );
            task.abort();
        }
    }

    #[tokio::test]
    async fn discovery_tracks_active_exits_and_live_udp_capability() {
        let vip = IpAddr::from([10, 144, 0, 2]);
        let peer = IpAddr::from([10, 144, 0, 3]);
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let mut direct = LineRouter::new();
        direct.insert("direct", Line::direct(Arc::clone(&transport)));
        let router = test_router(direct);
        let mut http = LineRouter::new();
        http.insert("direct", Line::http(transport, Endpoint::loopback(8080)));
        let http_router: Arc<ExitRouter> = Arc::new(ExitRouter::new(Arc::new(http), vec![], &[]));
        let exit = |id: &str, port: u16| AdvertisedExit {
            exit: DiscoveredPeerExit {
                id: id.into(),
                name: id.into(),
                outbound: "direct".into(),
                port,
                auth_required: false,
                udp: false,
            },
            router_outbound: "direct".into(),
            acl: ExitAcl::deny_all().with_peers([peer.to_string()]).unwrap(),
        };
        let first = exit("first", 10802);
        let second = exit("second", 10803);
        let active = Arc::new(RwLock::new(vec![first.clone()]));
        let mesh = MeshMock(MockTransport::new());
        let listener = MeshPeerAcceptor::listen(
            &mesh,
            SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT),
            peer,
        )
        .await;
        let remote = Arc::new(RwLock::new(Some(RemoteControlDiscoveryInfo {
            port: 10798,
            allowed_peers: vec![peer.into()],
        })));
        let task = tokio::spawn(serve_discovery(
            remote.clone(),
            listener,
            "node".into(),
            active.clone(),
            router.clone(),
        ));
        let catalog = discover_peer_exits(&mesh, vip, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(catalog.remote_control_port, Some(10798));
        remote
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .allowed_peers
            .clear();
        let denied = discover_peer_exits(&mesh, vip, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(serde_json::to_value(&denied)
            .unwrap()
            .get("remote_control_port")
            .is_none());
        *remote.write().unwrap() = None;
        let legacy: ExitCatalog =
            serde_json::from_slice(br#"{"hostname":"node","exits":[]}"#).unwrap();
        assert_eq!(legacy.remote_control_port, None);

        // 活跃列表新增出口后无需重启任务即可在下一个请求里出现；udp 按最新路由重算。
        let expected_second = with_udp(&second, true);
        assert_eq!(
            discover_peer_exits(&mesh, vip, Duration::from_secs(2))
                .await
                .unwrap()
                .exits,
            vec![with_udp(&first, true)]
        );
        active.write().unwrap().push(second.clone());
        assert_eq!(
            discover_peer_exits(&mesh, vip, Duration::from_secs(2))
                .await
                .unwrap()
                .exits,
            vec![with_udp(&first, true), expected_second]
        );

        // 路由切换（direct 出站换成不支持 UDP 的 HTTP 线路）后必须立刻反映到目录里。
        *router.write().unwrap() = http_router;
        assert_eq!(
            discover_peer_exits(&mesh, vip, Duration::from_secs(2))
                .await
                .unwrap()
                .exits,
            vec![with_udp(&first, false), with_udp(&second, false)]
        );
        task.abort();
    }

    struct MeshPeerAcceptor {
        inner: BoxStreamAcceptor,
        peer: IpAddr,
    }

    impl MeshPeerAcceptor {
        async fn listen(mesh: &MeshMock, addr: SocketAddr, peer: IpAddr) -> BoxStreamAcceptor {
            Box::new(Self {
                inner: mesh.0.listen_addr(addr).await.unwrap(),
                peer,
            })
        }
    }

    impl znet_transport::StreamAcceptor for MeshPeerAcceptor {
        fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
            Box::pin(async move {
                let (conn, target) = self.inner.accept().await?;
                let Target::Ip(addr) = target else {
                    unreachable!("mock transport should supply a socket address");
                };
                Ok((conn, Target::Ip(SocketAddr::new(self.peer, addr.port()))))
            })
        }
    }

    #[tokio::test]
    async fn legacy_shared_exit_requires_peer_permission_for_discovery_and_dial() {
        use crate::config::{ExitAclConfig, SharedExitConfig};
        use znet_proxy::socks5::Socks5Client;

        tokio::time::timeout(Duration::from_secs(3), async {
            let mut exit: SharedExitConfig = serde_json::from_value(serde_json::json!({
                "id": "legacy",
                "name": "Legacy exit",
                "outbound": "direct",
                "port": 10802
            }))
            .unwrap();
            assert!(exit.allowed_peers.is_empty());
            let global_acl = ExitAclConfig::default().to_exit_acl().unwrap();
            let vip = IpAddr::from([10, 144, 0, 2]);
            let peer = IpAddr::from([10, 144, 0, 9]);
            let mesh = Arc::new(MeshMock(MockTransport::new()));
            let outbound = MockTransport::new();
            let mut lines = LineRouter::new();
            lines.insert(
                &exit.outbound,
                Line::direct_with_dns_list(Arc::new(outbound.clone()), vec![]),
            );
            let router = Arc::new(lines);
            let shared: SharedRouter = Arc::new(RwLock::new(Arc::new(ExitRouter::new(
                Arc::clone(&router),
                vec![],
                &[],
            ))));
            let advertised = AdvertisedExit {
                exit: DiscoveredPeerExit {
                    id: exit.id.clone(),
                    name: exit.name.clone(),
                    outbound: exit.outbound.clone(),
                    port: exit.port,
                    auth_required: false,
                    udp: true,
                },
                router_outbound: exit.outbound.clone(),
                acl: shared_exit_acl(Some(&global_acl), &exit.allowed_peers),
            };
            let discovery = tokio::spawn(serve_discovery(
                Default::default(),
                MeshPeerAcceptor::listen(
                    &mesh,
                    SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT),
                    peer,
                )
                .await,
                "node".into(),
                Arc::new(RwLock::new(vec![advertised])),
                Arc::clone(&shared),
            ));
            let denied = tokio::spawn(serve_test_routed(
                MeshPeerAcceptor::listen(&mesh, SocketAddr::new(vip, exit.port), peer).await,
                Arc::clone(&router),
                exit.outbound.clone(),
                Arc::new(shared_exit_acl(Some(&global_acl), &exit.allowed_peers)),
            ));
            let catalog = discover_peer_exits(mesh.as_ref(), vip, Duration::from_secs(1))
                .await
                .unwrap();
            assert!(catalog.exits.is_empty());
            let proxy_addr = SocketAddr::new(vip, exit.port);
            let mut client = mesh.0.dial_addr(proxy_addr).await.unwrap();
            // The ACL closes the TCP stream before SOCKS5 negotiation.
            let _ = client.write_all(&[5, 1, 0]).await;
            assert_eq!(client.read(&mut [0; 2]).await.unwrap(), 0);
            denied.abort();
            assert!(denied.await.unwrap_err().is_cancelled());

            // MockTransport keeps port registrations after listener drop.
            let mesh = Arc::new(MeshMock(MockTransport::new()));
            let target_addr: SocketAddr = "192.0.2.9:34567".parse().unwrap();
            let mut echo = outbound.listen_addr(target_addr).await.unwrap();
            let echo_task = tokio::spawn(async move {
                let (mut conn, _) = echo.accept().await.unwrap();
                let mut data = [0; 5];
                read_exact(&mut conn, &mut data).await.unwrap();
                conn.write_all(&data).await.unwrap();
            });
            exit.allowed_peers.push(peer);
            let allowed = tokio::spawn(serve_test_routed(
                MeshPeerAcceptor::listen(&mesh, proxy_addr, peer).await,
                router,
                exit.outbound,
                Arc::new(shared_exit_acl(Some(&global_acl), &exit.allowed_peers)),
            ));
            let mut conn = Socks5Client::no_auth(mesh.clone(), Endpoint::direct(proxy_addr))
                .connect(&Target::Ip(target_addr))
                .await
                .unwrap();
            conn.write_all(b"hello").await.unwrap();
            let mut echoed = [0; 5];
            read_exact(&mut conn, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
            echo_task.await.unwrap();
            allowed.abort();
            discovery.abort();
        })
        .await
        .expect("shared exit regression test timed out");
    }

    #[tokio::test]
    async fn routed_socks5_and_peer_acl() {
        let mock = MockTransport::new();
        let echo_addr: SocketAddr = "192.0.2.9:34569".parse().unwrap();
        let proxy_addr: SocketAddr = "127.0.0.1:34568".parse().unwrap();
        let mut echo = mock.listen_addr(echo_addr).await.unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut conn, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0; 128];
                    while let Ok(n) = conn.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        conn.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let proxy_listener = mock.listen_addr(proxy_addr).await.unwrap();
        let transport: Arc<dyn Transport> = Arc::new(mock.clone());
        let proxy = Arc::new(Socks5Server::no_auth(Arc::clone(&transport)));
        let proxy_task = tokio::spawn(async move { proxy.serve(proxy_listener).await });
        let mut router = LineRouter::new();
        router.insert(
            "atrust",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(proxy_addr)),
        );
        for (port, acl) in [
            (10802, ExitAcl::deny_all()),
            (
                10804,
                ExitAcl::deny_all().with_peers(["10.144.0.99"]).unwrap(),
            ),
        ] {
            let exit_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
            let denied = tokio::spawn(serve_test_routed(
                exit_listener,
                Arc::new(router.clone()),
                "atrust".into(),
                Arc::new(acl),
            ));
            let mut client = mock.dial_addr(exit_addr).await.unwrap();
            let mut response = [0; 2];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), client.read(&mut response))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            denied.abort();
            let _ = denied.await;
        }
        let exit_addr: SocketAddr = "127.0.0.1:10803".parse().unwrap();
        let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
        let allowed = tokio::spawn(serve_test_routed(
            exit_listener,
            Arc::new(router),
            "atrust".into(),
            Arc::new(
                ExitAcl::deny_all()
                    .with_peers(["127.0.0.1"])
                    .unwrap()
                    .with_credential("peer", "good"),
            ),
        ));
        let mut response = [0; 2];
        let mut no_auth = mock.dial_addr(exit_addr).await.unwrap();
        no_auth.write_all(&[5, 1, 0]).await.unwrap();
        read_exact(&mut no_auth, &mut response).await.unwrap();
        assert_eq!(response, [5, 0xff]);
        assert_eq!(no_auth.read(&mut response).await.unwrap(), 0);

        for (password, status) in [(b"fail", 1), (b"good", 0)] {
            let mut client = mock.dial_addr(exit_addr).await.unwrap();
            client.write_all(&[5, 2, 0, 2]).await.unwrap();
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [5, 2]);
            let mut auth = b"\x01\x04peer\x04".to_vec();
            auth.extend_from_slice(password);
            client.write_all(&auth).await.unwrap();
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [1, status]);
            if status != 0 {
                assert_eq!(client.read(&mut response).await.unwrap(), 0);
                continue;
            }
            client
                .write_all(&[5, 1, 0, 1, 192, 0, 2, 9, 135, 9])
                .await
                .unwrap();
            let mut reply_bytes = [0; 10];
            read_exact(&mut client, &mut reply_bytes).await.unwrap();
            assert_eq!(reply_bytes[1], 0);
            client.write_all(b"hello").await.unwrap();
            let mut echoed = [0; 5];
            read_exact(&mut client, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
        }
        allowed.abort();
        proxy_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks5_ipv4_and_domain_connect_echo() {
        let mock = MockTransport::new();
        let echo_addr: SocketAddr = "192.0.2.9:34567".parse().unwrap();
        let mut echo = mock.listen_addr(echo_addr).await.unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut conn, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0; 128];
                    loop {
                        let n = conn.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        conn.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let local: SocketAddr = "127.0.0.1:10801".parse().unwrap();
        let listener = mock.listen_addr(local).await.unwrap();
        let transport: Arc<dyn Transport> = Arc::new(mock.clone());
        let mut router = LineRouter::new();
        router.insert(
            "direct",
            Line::Direct {
                transport,
                resolver: Some(Arc::new(znet_transport::StaticHostResolver::new([(
                    "echo.test".into(),
                    echo_addr.ip(),
                )]))),
            },
        );
        let server = tokio::spawn(serve_test_routed(
            listener,
            Arc::new(router),
            "direct".into(),
            Arc::new(ExitAcl::loopback_only()),
        ));
        for domain in [false, true] {
            let mut client = mock.dial_addr(local).await.unwrap();
            client.write_all(&[5, 2, 2, 0]).await.unwrap();
            let mut response = [0; 2];
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            let mut request = vec![5, 1, 0];
            if domain {
                request.extend_from_slice(&[3, 9]);
                request.extend_from_slice(b"echo.test");
            } else {
                request.push(1);
                request.extend_from_slice(&[192, 0, 2, 9]);
            }
            request.extend_from_slice(&echo_addr.port().to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            read_exact(&mut client, &mut reply).await.unwrap();
            assert_eq!(reply[0..2], [5, 0]);
            client.write_all(b"peer-exit-echo").await.unwrap();
            let mut echoed = [0; 14];
            read_exact(&mut client, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"peer-exit-echo");
        }
        server.abort();
        echo_task.abort();
    }
}
