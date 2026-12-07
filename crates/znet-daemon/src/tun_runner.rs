//! 跨平台单 TUN 接管运行器与 `PlatformBackend` 抽象。
//!
//! 职责边界：
//! - 本模块持有唯一的 `real_mode` / `takeover_cycle` / `data_loop`（数据包分发、
//!   Fake-IP DNS、Bypass DNS、QUIC ICMP 回退、Overlay/SceneRouter 分流、配置热重载、
//!   周期健康巡检与物理出口热更新）；
//! - macOS / Windows（及未来 Linux）只需实现轻量的 [`PlatformBackend`]，负责各自
//!   OS 的 TUN 生命周期、路由/DNS 下发与还原、路由自检与物理出口探测。

use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::JoinSet;

use znet_daemon::logging;
use znet_daemon::pipeline::{RecoveryBridge, RecoveryHook};
use znet_platform::{NetworkMonitor, PhysicalInterface, RecoverySupervisor};
use znet_stack::parse_udp;
use znet_transport::InterfaceBinding;

use super::tun_common::{
    is_ignored_udp_dst, is_tcp, matches_magic_dns_zone, remote_overlay_subnets, spawn_bypass_dns,
    spawn_magic_dns, RoutedUdpTable, UdpSessionTable, MAX_BYPASS_DNS_CONCURRENCY,
};
use super::*;

const NETWORK_MONITOR_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct NotifyRecovery {
    wake_pending: AtomicBool,
    interface_changed: AtomicBool,
    recovery_notify: Notify,
    overlay_reprobe_notify: Arc<Notify>,
}

impl RecoveryHook for NotifyRecovery {
    fn refresh_interface(&self, interface: Option<&PhysicalInterface>) {
        logging::debug(
            "network-recovery",
            format!(
                "monitor interface: {:?}",
                interface.map(|interface| &interface.name)
            ),
        );
        self.interface_changed.store(true, Ordering::Release);
        self.recovery_notify.notify_one();
        self.overlay_reprobe_notify.notify_one();
    }

    fn reprobe(&self, reason: &str) {
        if reason == "wake" {
            self.wake_pending.store(true, Ordering::Release);
            self.recovery_notify.notify_one();
            self.overlay_reprobe_notify.notify_one();
        }
    }
}

/// 活跃物理出口快照（统一描述物理网卡、默认网关与上游物理 DNS）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PhysicalEndpoint {
    pub name: String,
    pub index: Option<NonZeroU32>,
    pub gateway: Option<Ipv4Addr>,
    pub dns_upstreams: Vec<SocketAddr>,
}

impl PhysicalEndpoint {
    pub fn interface_binding(&self) -> InterfaceBinding {
        match self.index {
            Some(index) => InterfaceBinding::Index(index),
            None => InterfaceBinding::Name(self.name.clone()),
        }
    }
}

/// 平台健康巡检结果。
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HealthCheck {
    /// 路由与物理出口均正常。
    Healthy,
    /// 检测到丢失/漂移的路由并已原地补回。
    Healed(String),
    /// 物理出口发生变化，无需重建 TUN，只需热更新 `OsTransport` 与上游 DNS（如 Windows）。
    PhysicalRefreshed(PhysicalEndpoint),
    /// 物理网卡或网关变化，需要退出本轮接管并重新下发（如 macOS 切换网卡/网关同步切 DNS）。
    NeedReapply {
        reason: String,
        next_physical: Option<PhysicalEndpoint>,
    },
}

/// 统一的 TUN 写包接口（macOS 写 4 字节地址族头，Windows 写裸 IP 帧）。
pub(super) trait PacketWriter: Send + Sync {
    fn write_packet(&self, packet: &[u8]) -> Result<(), String>;
}

/// 一轮已生效的系统接管会话；退出 `data_loop` 时由 [`TakeoverSession::restore`] 完整还原。
pub(super) struct TakeoverSession {
    pub tun_name: String,
    pub writer: Arc<dyn PacketWriter>,
    pub active_physical: Option<PhysicalEndpoint>,
    /// 若本轮新建了读通道（如 Windows 每轮开关 Wintun），放到这里；
    /// 若复用常驻读通道（如 macOS 常驻 utun），则为 `None`。
    pub cycle_rx: Option<mpsc::Receiver<Result<Vec<u8>, String>>>,
    /// 还原时是否应清空 `state.tun`（Windows 暂停时销毁虚拟网卡为 `true`，macOS 常驻 utun 为 `false`）。
    pub clear_tun_on_restore: bool,
    restore_fn: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
}

impl TakeoverSession {
    pub fn new(
        tun_name: String,
        writer: Arc<dyn PacketWriter>,
        active_physical: Option<PhysicalEndpoint>,
        cycle_rx: Option<mpsc::Receiver<Result<Vec<u8>, String>>>,
        clear_tun_on_restore: bool,
        restore_fn: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> Self {
        Self {
            tun_name,
            writer,
            active_physical,
            cycle_rx,
            clear_tun_on_restore,
            restore_fn: Some(Box::new(restore_fn)),
        }
    }

    pub fn restore(mut self) -> Result<(), String> {
        if let Some(f) = self.restore_fn.take() {
            f()
        } else {
            Ok(())
        }
    }
}

/// 各操作系统只需实现的平台适配契约。
pub(super) trait PlatformBackend: Send + Sync {
    /// 平台标识（用于日志前缀）。
    fn label(&self) -> &'static str;

    /// 守护进程启动初始化：清理上次异常退出残留的 DNS/NRPT，并可选打开常驻 TUN 读通道。
    fn prepare_startup(
        &self,
        state: &DaemonState,
    ) -> Result<Option<mpsc::Receiver<Result<Vec<u8>, String>>>, String>;

    /// 探测当前活跃物理出口。
    fn probe_physical(&self) -> Option<PhysicalEndpoint>;

    /// 构造本轮接管的网络变更监听器。
    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        None
    }

    /// 进入一轮接管：配置 TUN IP/MTU、下发防环路与接管路由、接管系统 DNS。
    fn enter_takeover(
        &self,
        config: &ZnetConfig,
        remote_subnets: &[IpNet],
        physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String>;

    /// 周期性巡检：检查物理网卡/网关变化及关键接管路由是否丢失，必要时原地补回。
    fn check_and_heal(
        &self,
        tun_name: &str,
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
    ) -> HealthCheck;
}

/// 跨平台统一 `real_mode` 入口。
#[allow(clippy::too_many_arguments)]
pub(super) async fn real_mode(
    backend: Arc<dyn PlatformBackend>,
    os_transport: Arc<OsTransport>,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    server: BoundControlServer,
    overlay: Option<OverlaySession>,
    direct_dns: Arc<RwLock<Vec<SocketAddr>>>,
    overlay_reprobe_notify: Arc<Notify>,
) -> Result<(), String> {
    let mut persistent_rx = backend.prepare_startup(&state)?;
    let recovery = Arc::new(NotifyRecovery {
        overlay_reprobe_notify,
        ..NotifyRecovery::default()
    });
    let monitor_handle = backend.network_monitor().and_then(|monitor| {
        let bridge = Arc::new(RecoveryBridge::new().with_hook(recovery.clone()));
        let supervisor = Arc::new(RecoverySupervisor::new(monitor, bridge));
        match supervisor.start(NETWORK_MONITOR_INTERVAL) {
            Ok(handle) => Some(handle),
            Err(err) => {
                logging::warn(
                    "network-recovery",
                    format!("{} monitor unavailable: {err}", backend.label()),
                );
                None
            }
        }
    });

    // 控制面已在启动入口完成 bind：暂停接管期间 daemon 与 UI 必须保持存活。
    let server_state = Arc::clone(&state);
    let server_task = tokio::spawn(async move { server.serve(server_state).await });

    while state.phase() != Phase::Stopping {
        if state.takeover_desired() {
            state.set_takeover_error(None);
            let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
            let current_config = current_runtime.config().clone();
            if let Err(err) = takeover_cycle(
                Arc::clone(&backend),
                &current_config,
                Arc::clone(&os_transport),
                Arc::clone(&transport),
                current_runtime,
                Arc::clone(&state),
                persistent_rx.as_mut(),
                Arc::clone(&direct_dns),
                &recovery,
            )
            .await
            {
                let label = backend.label();
                eprintln!("znetd: {label} takeover failed (staying paused): {err}");
                logging::error("takeover", format!("{label} takeover failed: {err}"));
                state.set_takeover_desired(false);
                state.set_takeover_active(false);
                state.set_takeover_error(Some(err));
                if persistent_rx.is_none() {
                    state.clear_tun();
                }
                state.set_phase(Phase::Paused);
            }
        } else {
            state.set_takeover_active(false);
            state.set_phase(Phase::Paused);
            // 常驻 TUN 暂停期间丢弃通道残留旧帧，防止恢复瞬间灌入过期报文。
            if let Some(rx) = persistent_rx.as_mut() {
                while rx.try_recv().is_ok() {}
            }
            tokio::select! {
                _ = shutdown_signal() => state.set_phase(Phase::Stopping),
                _ = recovery.recovery_notify.notified() => {
                    let is_wake = recovery.wake_pending.swap(false, Ordering::AcqRel);
                    let interface_changed = recovery.interface_changed.swap(false, Ordering::AcqRel);
                    if is_wake || interface_changed {
                        let backend = Arc::clone(&backend);
                        match tokio::task::spawn_blocking(move || backend.probe_physical()).await {
                            Ok(Some(ep)) => {
                                let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
                                apply_physical_endpoint(&ep, &os_transport, &direct_dns, &current_runtime);
                                recovery.overlay_reprobe_notify.notify_one();
                            }
                            Ok(None) => {}
                            Err(err) => logging::warn("network-recovery", format!("physical probe failed: {err}")),
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
        }
    }

    drop(monitor_handle);
    server_task.abort();
    state.set_takeover_active(false);
    state.set_phase(Phase::Stopped);
    drop(overlay);
    Ok(())
}

fn apply_physical_endpoint(
    ep: &PhysicalEndpoint,
    os_transport: &Arc<OsTransport>,
    direct_dns: &Arc<RwLock<Vec<SocketAddr>>>,
    runtime: &Arc<Runtime>,
) {
    os_transport.update_interface(Some(ep.interface_binding()));
    if !ep.dns_upstreams.is_empty() {
        *direct_dns.write().unwrap_or_else(|e| e.into_inner()) = ep.dns_upstreams.clone();
        runtime
            .host_resolver()
            .update_upstreams(ep.dns_upstreams.clone());
    }
    logging::info(
        "physical",
        format!(
            "bound interface={} index={:?} gateway={:?} dns={}",
            ep.name,
            ep.index.map(NonZeroU32::get),
            ep.gateway,
            ep.dns_upstreams
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
}

#[allow(clippy::too_many_arguments)]
async fn takeover_cycle(
    backend: Arc<dyn PlatformBackend>,
    config: &ZnetConfig,
    os_transport: Arc<OsTransport>,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    persistent_rx: Option<&mut mpsc::Receiver<Result<Vec<u8>, String>>>,
    direct_dns: Arc<RwLock<Vec<SocketAddr>>>,
    recovery: &NotifyRecovery,
) -> Result<(), String> {
    state.set_phase(Phase::Starting);

    // 每轮接管前现场探测物理出口，避免开机无网、休眠唤醒或切网后绑定失效网卡。
    let physical = backend.probe_physical();
    if let Some(ref ep) = physical {
        apply_physical_endpoint(ep, &os_transport, &direct_dns, &runtime);
        recovery.overlay_reprobe_notify.notify_one();
    }

    let remote_subnets = remote_overlay_subnets(&state.overlay_routes(), &config.network.subnets);
    let mut session = backend.enter_takeover(config, &remote_subnets, physical.as_ref())?;
    let tun_name = session.tun_name.clone();
    let writer = Arc::clone(&session.writer);
    let active_physical = session.active_physical.clone().or(physical);
    let clear_tun_on_restore = session.clear_tun_on_restore;
    let mut cycle_rx = session.cycle_rx.take();

    state.set_tun(&tun_name);
    state.set_takeover_active(true);
    state.set_phase(Phase::Running);
    logging::info(
        "takeover",
        format!(
            "{} takeover active on {} (vip={}, capture_internet={}, dns={})",
            backend.label(),
            tun_name,
            config.network.virtual_ipv4,
            config.daemon.capture_internet,
            config.dns.enabled
        ),
    );

    let rx = match (cycle_rx.as_mut(), persistent_rx) {
        (Some(rx), _) => rx,
        (None, Some(rx)) => rx,
        (None, None) => {
            let _ = session.restore();
            return Err("platform backend provided no TUN packet receiver".into());
        }
    };

    let mut recovery_jobs = JoinSet::new();
    let cycle = data_loop(
        backend,
        config,
        os_transport,
        transport,
        runtime,
        Arc::clone(&state),
        tun_name,
        writer,
        rx,
        direct_dns,
        active_physical,
        &mut recovery_jobs,
        recovery,
    )
    .await;

    // A running blocking health check may still mutate routes. Drain it before restoring.
    while let Some(result) = recovery_jobs.join_next().await {
        if let Err(err) = result {
            logging::warn("network-recovery", format!("health check failed: {err}"));
        }
    }

    logging::info("takeover", "restoring system routes and DNS");
    let restore = session.restore();
    state.set_takeover_active(false);
    if clear_tun_on_restore {
        state.clear_tun();
    }
    state.registry().converge_all();
    if state.phase() != Phase::Stopping {
        state.set_phase(Phase::Paused);
    }
    match (cycle, restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(r)) => Err(r),
        (Err(e), Err(r)) => Err(format!("{e}; {r}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn data_loop(
    backend: Arc<dyn PlatformBackend>,
    config: &ZnetConfig,
    os_transport: Arc<OsTransport>,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    tun_name: String,
    writer: Arc<dyn PacketWriter>,
    rx: &mut mpsc::Receiver<Result<Vec<u8>, String>>,
    direct_dns: Arc<RwLock<Vec<SocketAddr>>>,
    initial_physical: Option<PhysicalEndpoint>,
    recovery_jobs: &mut JoinSet<(bool, bool, bool)>,
    recovery: &NotifyRecovery,
) -> Result<(), String> {
    let router = Arc::clone(runtime.router());
    let scene_router = Arc::new(runtime.scene_router());
    let mut tcp = TcpRelay::new(Arc::clone(&router), Arc::clone(state.registry()))
        .with_scene_router(Arc::clone(&scene_router));
    let mut dns = runtime.dns_interceptor();
    let mut active_epoch = state.epoch();
    let mut dns_enabled = config.dns.enabled;
    let active_config = Arc::new(RwLock::new(config.clone()));
    let tracked_physical = Arc::new(RwLock::new(initial_physical));

    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut direct_dns_udp = UdpSessionTable::new(Arc::clone(&transport), false, reply_tx.clone());
    let mut routed_udp = RoutedUdpTable::new(
        router,
        scene_router,
        Arc::clone(runtime.dns()),
        Arc::clone(state.registry()),
        reply_tx.clone(),
    );
    let dns_limit = Arc::new(Semaphore::new(MAX_BYPASS_DNS_CONCURRENCY));
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    let recovery_interval = config.daemon.recovery_poll().max(Duration::from_secs(2));
    let mut recovery_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + recovery_interval,
        recovery_interval,
    );
    recovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let recovery_busy = AtomicBool::new(false);

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                state.set_phase(Phase::Stopping);
                routed_udp.clear();
                direct_dns_udp.clear();
                return Ok(());
            }
            reply = reply_rx.recv() => {
                if let Some(reply) = reply {
                    writer.write_packet(&reply)?;
                }
            }
            _ = recovery_tick.tick() => {
                if !recovery_busy.load(Ordering::Acquire) {
                    recovery.recovery_notify.notify_one();
                }
            }
            // Leave the notification pending while a check is in flight.
            _ = recovery.recovery_notify.notified(), if !recovery_busy.load(Ordering::Acquire) => {
                let is_wake = recovery.wake_pending.swap(false, Ordering::AcqRel);
                let interface_changed = recovery.interface_changed.swap(false, Ordering::AcqRel);
                if is_wake {
                    logging::info(
                        "network-recovery",
                        "system wake detected; refreshing physical interface, sessions, DNS and overlay",
                    );
                }
                recovery_busy.store(true, Ordering::Release);
                let backend = Arc::clone(&backend);
                let tun_name = tun_name.clone();
                let cfg = active_config.read().unwrap_or_else(|e| e.into_inner()).clone();
                let tracked = Arc::clone(&tracked_physical);
                let os_transport = Arc::clone(&os_transport);
                let direct_dns = Arc::clone(&direct_dns);
                let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
                recovery_jobs.spawn_blocking(move || {
                    let current_phys = tracked.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let health = backend.check_and_heal(&tun_name, &cfg, current_phys.as_ref());
                    let explicitly_refreshed = matches!(health, HealthCheck::PhysicalRefreshed(_));
                    let (reapply, endpoint) = match health {
                        HealthCheck::Healthy => (false, None),
                        HealthCheck::Healed(msg) => {
                            logging::warn("route-heal", msg);
                            (false, None)
                        }
                        HealthCheck::PhysicalRefreshed(ep) => (false, Some(ep)),
                        HealthCheck::NeedReapply { reason, next_physical } => {
                            logging::warn("route-heal", format!("{reason}; recycling takeover"));
                            (true, next_physical)
                        }
                    };
                    // A healthy route table can still leave socket bindings and DNS
                    // stale after sleep. Reuse a freshly discovered endpoint if present.
                    let endpoint = endpoint.or_else(|| {
                        if is_wake || interface_changed { backend.probe_physical() } else { None }
                    });
                    let physical_refreshed = explicitly_refreshed || endpoint.as_ref().is_some_and(|ep| Some(ep) != current_phys.as_ref());
                    if let Some(ep) = endpoint {
                        apply_physical_endpoint(&ep, &os_transport, &direct_dns, &current_runtime);
                        *tracked.write().unwrap_or_else(|e| e.into_inner()) = Some(ep);
                    }
                    (reapply, is_wake, physical_refreshed)
                });
            }
            result = recovery_jobs.join_next(), if !recovery_jobs.is_empty() => {
                recovery_busy.store(false, Ordering::Release);
                match result {
                    Some(Ok((reapply, is_wake, physical_refreshed))) => {
                        if is_wake || physical_refreshed || reapply {
                            routed_udp.clear();
                            direct_dns_udp.clear();
                        }
                        if is_wake || physical_refreshed {
                            let cancelled = state.registry().converge_all();
                            if cancelled == 0 {
                                state.registry().flush_dns(if is_wake { "wake" } else { "interface-change" });
                            }
                            recovery.overlay_reprobe_notify.notify_one();
                        }
                        if reapply {
                            return Ok(());
                        }
                    }
                    Some(Err(err)) => {
                        logging::warn("network-recovery", format!("health check failed: {err}"));
                    }
                    _ => {}
                }
            }
            _ = tick.tick() => {
                if state.phase() == Phase::Stopping || !state.takeover_desired() {
                    routed_udp.clear();
                    direct_dns_udp.clear();
                    return Ok(());
                }
                let next_epoch = state.epoch();
                if next_epoch != active_epoch {
                    if let Some(current) = state.runtime() {
                        let router = Arc::clone(current.router());
                        let scene_router = Arc::new(current.scene_router());
                        tcp.update_routing(Arc::clone(&router), Arc::clone(&scene_router));
                        routed_udp.update_routing(router, scene_router, Arc::clone(current.dns()));
                        dns = current.dns_interceptor();
                        dns_enabled = current.config().dns.enabled;
                        *active_config.write().unwrap_or_else(|e| e.into_inner()) =
                            current.config().clone();
                        direct_dns_udp.clear();
                    }
                    active_epoch = next_epoch;
                }
                let now = znet_daemon::pipeline::now_millis();
                for packet in tcp.pump(now).await.map_err(|err| err.to_string())? {
                    writer.write_packet(&packet)?;
                }
                routed_udp.purge_finished();
                direct_dns_udp.purge_finished();
            }
            frame = rx.recv() => {
                let Some(frame) = frame else {
                    return Err("tun reader stopped".into());
                };
                let packet = frame?;
                let now = znet_daemon::pipeline::now_millis();

                // 0) EasyTier MagicDNS 桥接：当启用 MagicDNS 且查询命中后缀（默认 *.et.net）时，
                // 直接经 OverlayOsTransport 转发到 EasyTier 内部 DNS，不走 Fake-IP。
                if let Ok(datagram) = parse_udp(&packet) {
                    if datagram.dst.port() == 53 && dns_enabled {
                        let magic_zone = {
                            let cfg = active_config.read().unwrap_or_else(|e| e.into_inner());
                            cfg.network.enable_magic_dns.then(|| {
                                cfg.network
                                    .tld_dns_zone
                                    .clone()
                                    .unwrap_or_else(|| "et.net".to_owned())
                            })
                        };
                        if let Some(zone) = magic_zone {
                            if matches_magic_dns_zone(&datagram.payload, &zone) {
                                let overlay_transport = state
                                    .runtime()
                                    .map(|r| Arc::clone(r.transport()))
                                    .unwrap_or_else(|| Arc::clone(runtime.transport()));
                                spawn_magic_dns(
                                    &dns_limit,
                                    overlay_transport,
                                    datagram,
                                    reply_tx.clone(),
                                );
                                continue;
                            }
                        }
                    }
                }

                // 1) 内置 Fake-IP DNS 优先：UDP:53 命中则直接应答。
                if let DnsAction::Respond(reply) = dns.handle(&packet, now) {
                    if logging::is_enabled() {
                        if let Ok(dg) = parse_udp(&packet) {
                            logging::debug("dns", format!("fake-ip answered query from {} -> {}", dg.src, dg.dst));
                        }
                    }
                    writer.write_packet(&reply)?;
                    continue;
                }

                // 2) 未被 Fake-IP 应答的 UDP:53（fake_ip_filter 放行域名）异步转发上游物理 DNS。
                if let Ok(datagram) = parse_udp(&packet) {
                    if datagram.dst.port() == 53 && dns_enabled {
                        logging::debug(
                            "dns",
                            format!("bypass dns query {} -> {}", datagram.src, datagram.dst),
                        );
                        let upstreams = direct_dns.read().unwrap_or_else(|e| e.into_inner()).clone();
                        spawn_bypass_dns(
                            &dns_limit,
                            Arc::clone(&transport),
                            datagram,
                            upstreams,
                            reply_tx.clone(),
                        );
                        continue;
                    }
                    if is_ignored_udp_dst(datagram.dst.ip()) {
                        continue;
                    }
                    // 普通 UDP 交给场景分流，关闭内置 DNS 时保留原来的 53 端口直连。
                    if datagram.dst.port() == 53 {
                        direct_dns_udp.forward(datagram);
                    } else {
                        routed_udp.forward(datagram, packet);
                    }
                } else if is_tcp(&packet) {
                    for packet in tcp
                        .on_packet(packet, now)
                        .await
                        .map_err(|err| err.to_string())?
                    {
                        writer.write_packet(&packet)?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use znet_daemon::conns::{ConnectionRecord, RecordingDnsPurge};
    use znet_platform::{InterfaceKind, MockNetworkMonitor, NetworkEvent};

    struct MockBackend {
        monitor: Arc<MockNetworkMonitor>,
        checks: mpsc::UnboundedSender<()>,
        physical: PhysicalEndpoint,
        first_check: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl PlatformBackend for MockBackend {
        fn label(&self) -> &'static str {
            "mock"
        }

        fn prepare_startup(
            &self,
            _state: &DaemonState,
        ) -> Result<Option<mpsc::Receiver<Result<Vec<u8>, String>>>, String> {
            unreachable!()
        }

        fn probe_physical(&self) -> Option<PhysicalEndpoint> {
            Some(self.physical.clone())
        }

        fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
            Some(self.monitor.clone())
        }

        fn enter_takeover(
            &self,
            _config: &ZnetConfig,
            _remote_subnets: &[IpNet],
            _physical: Option<&PhysicalEndpoint>,
        ) -> Result<TakeoverSession, String> {
            Ok(TakeoverSession::new(
                "mock0".into(),
                Arc::new(MockWriter),
                None,
                None,
                false,
                || Ok(()),
            ))
        }

        fn check_and_heal(
            &self,
            _tun_name: &str,
            _config: &ZnetConfig,
            _active_physical: Option<&PhysicalEndpoint>,
        ) -> HealthCheck {
            let gate = self.first_check.lock().unwrap().take();
            self.checks.send(()).unwrap();
            if let Some(gate) = gate {
                gate.recv_timeout(Duration::from_secs(5)).unwrap();
                return HealthCheck::PhysicalRefreshed(self.physical.clone());
            }
            HealthCheck::Healthy
        }
    }

    struct MockWriter;

    impl PacketWriter for MockWriter {
        fn write_packet(&self, _packet: &[u8]) -> Result<(), String> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn interface_change_refresh_converges_sessions_and_reprobes_overlay() {
        let config = ZnetConfig::parse(
            r#"
            [network]
            instance_name = "test"
            network_name = "test"
            virtual_ipv4 = "10.144.0.2/24"

            [daemon]
            recovery_poll_millis = 60000

            [[outbounds]]
            name = "direct"
            type = "direct"
            "#,
        )
        .unwrap();
        let monitor = Arc::new(MockNetworkMonitor::default());
        let (checks, mut started) = mpsc::unbounded_channel();
        let (release, gate) = std::sync::mpsc::channel();
        let dns_server = SocketAddr::from(([192, 0, 2, 53], 53));
        let backend = Arc::new(MockBackend {
            monitor: monitor.clone(),
            checks,
            physical: PhysicalEndpoint {
                name: "test0".to_owned(),
                index: NonZeroU32::new(1),
                gateway: None,
                dns_upstreams: vec![dns_server],
            },
            first_check: std::sync::Mutex::new(Some(gate)),
        });
        let os_transport = Arc::new(OsTransport::new());
        let transport: Arc<dyn Transport> = os_transport.clone();
        let runtime = Arc::new(Runtime::build(config.clone(), transport.clone()).unwrap());
        let purge = Arc::new(RecordingDnsPurge::default());
        let registry = Arc::new(ConnectionRegistry::with_purge(purge.clone()));
        let (_, cancellation) = registry.register(ConnectionRecord::new("example.com:443"));
        let state = Arc::new(DaemonState::new().with_registry(registry.clone()));
        let cycle_state = state.clone();
        let overlay_notify = Arc::new(Notify::new());
        let recovery = Arc::new(NotifyRecovery {
            overlay_reprobe_notify: Arc::clone(&overlay_notify),
            ..NotifyRecovery::default()
        });
        let bridge = Arc::new(RecoveryBridge::new().with_hook(recovery.clone()));
        let supervisor = Arc::new(RecoverySupervisor::new(monitor.clone(), bridge));
        let handle = supervisor.start(NETWORK_MONITOR_INTERVAL).unwrap();
        let direct_dns = Arc::new(RwLock::new(Vec::new()));
        let cycle_direct_dns = Arc::clone(&direct_dns);
        let (_packet_tx, mut rx) = mpsc::channel(1);
        let cycle = tokio::spawn(async move {
            takeover_cycle(
                backend,
                &config,
                os_transport,
                transport,
                runtime,
                cycle_state,
                Some(&mut rx),
                cycle_direct_dns,
                &recovery,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while monitor.subscribers() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            while !state.status().takeover {
                tokio::task::yield_now().await;
            }
            overlay_notify.notified().await;
            assert!(started.try_recv().is_err());
            assert_eq!(
                monitor.emit(NetworkEvent::InterfaceChanged {
                    previous: None,
                    current: Some(PhysicalInterface::new(
                        "test0",
                        1,
                        InterfaceKind::Wifi,
                        None
                    )),
                }),
                1
            );
            assert_eq!(started.recv().await, Some(()));
            overlay_notify.notified().await;
            direct_dns.write().unwrap().clear();
            assert!(!cancellation.is_cancelled());
            release.send(()).unwrap();
            overlay_notify.notified().await;
            assert_eq!(*direct_dns.read().unwrap(), [dns_server]);
            assert!(cancellation.is_cancelled());
            assert!(registry.snapshot().is_empty());
            assert_eq!(purge.reasons(), ["exit-change"]);

            assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
            assert_eq!(started.recv().await, Some(()));
            while purge.reasons().len() < 2 {
                tokio::task::yield_now().await;
            }
            assert_eq!(purge.reasons(), ["exit-change", "wake"]);

            state.set_takeover_desired(false);
            cycle.await.unwrap().unwrap();
        })
        .await
        .expect("event checks and shutdown must finish before the 60-second fallback tick");

        assert_eq!(monitor.subscribers(), 1);
        drop(handle);
        assert_eq!(monitor.emit(NetworkEvent::Wake), 0);
    }

    #[tokio::test]
    async fn wake_through_recovery_bridge_marks_pending_and_notifies() {
        let recovery = Arc::new(NotifyRecovery::default());
        let bridge = Arc::new(RecoveryBridge::new().with_hook(recovery.clone()));
        let monitor = Arc::new(MockNetworkMonitor::new(None));
        let supervisor = Arc::new(RecoverySupervisor::new(monitor.clone(), bridge.clone()));
        let _handle = supervisor.start(NETWORK_MONITOR_INTERVAL).unwrap();

        assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
        assert_eq!(bridge.trace().last_reason.as_deref(), Some("wake"));
        tokio::time::timeout(Duration::from_secs(1), recovery.recovery_notify.notified())
            .await
            .expect("wake must notify the recovery loop");
        assert!(recovery.wake_pending.swap(false, Ordering::AcqRel));
        tokio::time::timeout(
            Duration::from_secs(1),
            recovery.overlay_reprobe_notify.notified(),
        )
        .await
        .expect("wake must notify overlay without an active takeover");
    }
}
