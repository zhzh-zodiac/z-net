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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;

use znet_daemon::logging;
use znet_daemon::pipeline::{RecoveryBridge, RecoveryHook};
use znet_platform::{NetworkMonitor, PhysicalInterface, RecoverySupervisor};
use znet_stack::parse_udp;
use znet_transport::InterfaceBinding;

use super::tun_common::{
    is_ignored_udp_dst, is_tcp, matches_magic_dns_zone, remote_overlay_subnets, spawn_bypass_dns,
    spawn_magic_dns, DnsJobs, RoutedUdpTable, UdpSessionTable,
};
use super::*;
use znet_daemon::diagnostics::{Observation, Probe};

const NETWORK_MONITOR_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct NotifyRecovery {
    owner: std::sync::Weak<DaemonState>,
    trial: std::sync::Mutex<Option<(Option<PhysicalEndpoint>, tokio::time::Instant)>>,
    wake_pending: AtomicBool,
    interface_changed: AtomicBool,
    network_generation: Arc<AtomicU64>,
    dns_invalidate: Notify,
    recovery_notify: Notify,
    overlay_reprobe_notify: Arc<Notify>,
}

impl NotifyRecovery {
    // A route reapply on the same link must not renew the verification budget.
    fn trial_start(
        &self,
        physical: &Option<PhysicalEndpoint>,
        now: tokio::time::Instant,
    ) -> tokio::time::Instant {
        let mut current = self.trial.lock().unwrap();
        if let Some((previous, start)) = current.as_ref() {
            let key = |ep: &PhysicalEndpoint| (ep.name.clone(), ep.index, ep.gateway);
            if previous.as_ref().map(key) == physical.as_ref().map(key) {
                return *start;
            }
        }
        *current = Some((physical.clone(), now));
        now
    }
    fn reset_trial(&self) {
        *self.trial.lock().unwrap() = None;
    }

    fn invalidate_dns(&self) {
        self.network_generation.fetch_add(1, Ordering::AcqRel);
        self.dns_invalidate.notify_one();
    }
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
        if let Some(owner) = self.owner.upgrade() {
            owner.physical_event(false);
        }
        self.interface_changed.store(true, Ordering::Release);
        self.invalidate_dns();
        self.recovery_notify.notify_one();
        self.overlay_reprobe_notify.notify_one();
    }

    fn reprobe(&self, reason: &str) {
        if reason == "wake" {
            if let Some(owner) = self.owner.upgrade() {
                owner.physical_event(true);
            }
            self.wake_pending.store(true, Ordering::Release);
            self.invalidate_dns();
            self.recovery_notify.notify_one();
            self.overlay_reprobe_notify.notify_one();
        }
    }
}

/// 活跃物理出口快照（统一描述物理网卡、默认网关与上游物理 DNS）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PhysicalEndpoint {
    pub name: String,
    pub service: Option<String>,
    pub address: Option<IpAddr>,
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
    RepairNeeded,
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    Mismatch(String),
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    Unverified(String),
    /// 物理出口发生变化，无需重建 TUN，只需热更新 `OsTransport` 与上游 DNS（如 Windows）。
    PhysicalRefreshed(PhysicalEndpoint),
    /// 物理网卡或网关变化，需要退出本轮接管并重新下发（如 macOS 切换网卡/网关同步切 DNS）。
    NeedReapply {
        reason: String,
        next_physical: Option<PhysicalEndpoint>,
    },
}

enum RecoveryOutcome {
    Superseded {
        wake: bool,
        interface_changed: bool,
    },
    Checked {
        problem: Option<String>,
        reapply: bool,
        reset_default: bool,
        physical_refreshed: bool,
    },
}

/// 统一的 TUN 写包接口（macOS 写 4 字节地址族头，Windows 写裸 IP 帧）。
pub(super) trait PacketWriter: Send + Sync {
    fn write_packet(&self, packet: &[u8]) -> Result<(), String>;
}

/// A takeover session and its retryable restore action.
pub(super) struct TakeoverSession {
    pub tun_name: String,
    pub writer: Arc<dyn PacketWriter>,
    pub active_physical: Option<PhysicalEndpoint>,
    /// 若本轮新建了读通道（如 Windows 每轮开关 Wintun），放到这里；
    /// 若复用常驻读通道（如 macOS 常驻 utun），则为 `None`。
    pub cycle_rx: Option<PacketReceiver>,
    /// 还原时是否应清空 `state.tun`（Windows 暂停时销毁虚拟网卡为 `true`，macOS 常驻 utun 为 `false`）。
    pub clear_tun_on_restore: bool,
    restore_fn: znet_daemon::state::RestoreAction,
}

impl TakeoverSession {
    #[allow(dead_code)]
    pub fn new(
        tun_name: String,
        writer: Arc<dyn PacketWriter>,
        active_physical: Option<PhysicalEndpoint>,
        cycle_rx: Option<PacketReceiver>,
        clear_tun_on_restore: bool,
        restore_fn: impl FnMut() -> Result<(), String> + Send + 'static,
    ) -> Self {
        Self {
            tun_name,
            writer,
            active_physical,
            cycle_rx,
            clear_tun_on_restore,
            restore_fn: Box::new(restore_fn),
        }
    }
}

pub(super) type PacketReceiver = mpsc::Receiver<Result<Vec<u8>, String>>;

/// 各操作系统只需实现的平台适配契约。
pub(super) trait PlatformBackend: Send + Sync {
    /// 平台标识（用于日志前缀）。
    fn label(&self) -> &'static str;

    /// 接管前检查设备，按需打开常驻 TUN 读通道。
    fn prepare_startup(&self, state: &DaemonState) -> Result<Option<PacketReceiver>, String>;

    /// Replace a stopped persistent reader before the next takeover.
    fn refresh_persistent_reader(
        &self,
        _state: &DaemonState,
    ) -> Result<Option<PacketReceiver>, String> {
        Ok(None)
    }

    /// 探测当前活跃物理出口。
    fn probe_physical(&self) -> Option<PhysicalEndpoint>;

    fn requires_physical(&self, _config: &ZnetConfig) -> bool {
        false
    }

    /// 构造本轮接管的网络变更监听器。
    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        None
    }

    /// Compare the configuration inputs to the installed platform plan.
    fn platform_takeover_config_changed(
        &self,
        _installed: &ZnetConfig,
        _next: &ZnetConfig,
    ) -> bool {
        false
    }

    // EasyTier owns its native TUN and subnet routes. [bypass] is a scene rule;
    // EasyTier binds the underlay itself. Do not steal application routes to peers.
    fn takeover_config_changed(&self, installed: &ZnetConfig, next: &ZnetConfig) -> bool {
        installed.daemon.capture_internet != next.daemon.capture_internet
            || installed.daemon.mtu != next.daemon.mtu
            || installed.dns.enabled != next.dns.enabled
            || (next.dns.enabled && installed.dns.fake_ip_range != next.dns.fake_ip_range)
            || znet_daemon::desktop_links::gateway_plan_changed(installed, next)
            || self.platform_takeover_config_changed(installed, next)
    }

    /// 进入一轮接管：配置 TUN IP/MTU、下发防环路与接管路由、接管系统 DNS。
    fn enter_takeover(
        &self,
        _state: &DaemonState,
        config: &ZnetConfig,
        remote_subnets: &[IpNet],
        physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String>;

    /// 周期性巡检：检查物理网卡/网关变化及关键接管路由是否丢失，必要时原地补回。
    fn repair_missing(&self, _valid: &dyn Fn() -> bool) -> HealthCheck {
        HealthCheck::Healthy
    }

    fn check_and_heal(
        &self,
        tun_name: &str,
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
        stop: &AtomicBool,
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
    overlay_reprobe_notify: Arc<Notify>,
) -> Result<(), String> {
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut persistent_rx = backend.prepare_startup(&state)?;
    #[cfg(any(windows, target_os = "macos"))]
    let mut persistent_rx = None;
    if state.restore_error().is_some() {
        state.set_phase(Phase::RestoreFailed);
    }
    let recovery = Arc::new(NotifyRecovery {
        owner: Arc::downgrade(&state),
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

    #[cfg(windows)]
    znet_platform::windows::report_daemon_ready();

    while state.phase() != Phase::Stopping {
        if state.takeover_requested() && state.restore_error().is_none() {
            let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
            let current_config = current_runtime.config().clone();
            let _ = takeover_cycle(
                Arc::clone(&backend),
                &current_config,
                Arc::clone(&os_transport),
                Arc::clone(&transport),
                current_runtime,
                Arc::clone(&state),
                &mut persistent_rx,
                &recovery,
            )
            .await;
        } else {
            if state.restore_retry_pending() {
                let _guard = state.takeover_lifecycle.lock().await;
                if state.restore_error().is_some() {
                    let _ = restore_pending(&state).await;
                }
            }
            state.set_takeover_active(false);
            if state.phase() != Phase::Stopping && state.restore_error().is_none() {
                state.set_phase(Phase::Paused);
            }
            // 常驻 TUN 暂停期间丢弃通道残留旧帧，防止恢复瞬间灌入过期报文。
            if let Some(rx) = persistent_rx.as_mut() {
                for _ in 0..rx.len() {
                    let _ = rx.try_recv();
                }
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
                                apply_physical_endpoint(&ep, &os_transport, &state, &runtime);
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
    let _ = server_task.await;
    let restore = if state.restore_error().is_some() {
        let _guard = state.takeover_lifecycle.lock().await;
        restore_pending(&state).await
    } else {
        Ok(())
    };
    state.set_takeover_active(false);
    state.set_phase(Phase::Stopped);
    restore
}

fn apply_physical_endpoint(
    ep: &PhysicalEndpoint,
    os_transport: &Arc<OsTransport>,
    state: &DaemonState,
    runtime: &Arc<Runtime>,
) {
    os_transport.update_interface(Some(ep.interface_binding()));
    state.set_direct_interface(Some(znet_daemon::state::DirectInterfaceInfo {
        name: ep.name.clone(),
        service: ep.service.clone(),
        address: ep.address,
    }));
    state.refresh_physical_dns(runtime, ep.dns_upstreams.clone());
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

async fn restore_pending(state: &DaemonState) -> Result<(), String> {
    let pending = Arc::clone(&state.pending_restore);
    let result =
        tokio::task::spawn_blocking(move || znet_daemon::state::retry_pending_restore(&pending))
            .await
            .unwrap_or_else(|err| Err(format!("restore task failed: {err}")));
    state.set_restore_error(result.as_ref().err().cloned());
    result
}

#[allow(clippy::too_many_arguments)]
async fn takeover_cycle(
    backend: Arc<dyn PlatformBackend>,
    config: &ZnetConfig,
    os_transport: Arc<OsTransport>,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    persistent_rx: &mut Option<PacketReceiver>,
    recovery: &NotifyRecovery,
) -> Result<(), String> {
    let _guard = state.takeover_lifecycle.lock().await;
    if !state.takeover_requested() || state.phase() == Phase::Stopping {
        return Ok(());
    }
    state.set_takeover_error(None);
    let result = run_takeover_cycle(
        Arc::clone(&backend),
        config,
        os_transport,
        transport,
        runtime,
        Arc::clone(&state),
        persistent_rx,
        recovery,
    )
    .await;
    if result.is_err()
        || !state.takeover_requested()
        || state.waiting_network()
        || state.phase() == Phase::Stopping
    {
        recovery.reset_trial();
    }
    if result.is_ok()
        && (!state.takeover_requested()
            || state.waiting_network()
            || state.phase() == Phase::Stopping)
    {
        if let Err(err) = state.end_network_trial() {
            logging::warn(
                "takeover",
                format!("cannot clear pending verification: {err}"),
            );
        }
    }
    if state.phase() == Phase::Starting && state.restore_error().is_none() {
        state.set_phase(Phase::Paused);
    }
    if let Err(err) = &result {
        logging::error(
            "takeover",
            format!("{} takeover failed: {err}", backend.label()),
        );
        if let Err(save) = state.fail_network_trial(err) {
            logging::error("takeover", format!("cannot persist fault pause: {save}"));
        }
        state.set_takeover_active(false);
        if persistent_rx.is_none() {
            state.clear_tun();
        }
        if state.phase() != Phase::Stopping && state.restore_error().is_none() {
            state.set_phase(Phase::Paused);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_takeover_cycle(
    backend: Arc<dyn PlatformBackend>,
    config: &ZnetConfig,
    os_transport: Arc<OsTransport>,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    persistent_rx: &mut Option<PacketReceiver>,
    recovery: &NotifyRecovery,
) -> Result<(), String> {
    if state.restore_error().is_some() {
        restore_pending(&state).await?;
    }
    if !state.takeover_requested() || state.phase() == Phase::Stopping {
        return Ok(());
    }
    state.set_phase(Phase::Starting);
    state.set_direct_interface(None);

    // 每轮接管前现场探测物理出口，放到 blocking 池避免 PowerShell / networksetup 阻塞 Tokio worker。
    let probe_backend = Arc::clone(&backend);
    let physical = tokio::task::spawn_blocking(move || probe_backend.probe_physical())
        .await
        .map_err(|err| format!("probe_physical task failed: {err}"))?;
    if physical.is_none() && backend.requires_physical(config) {
        state.set_waiting_network(true);
        // No route or DNS mutations until a fresh probe succeeds. Keep user intent.
        state.set_takeover_active(false);
        state.set_phase(Phase::Paused);
        tokio::select! {
            _ = shutdown_signal() => state.set_phase(Phase::Stopping),
            _ = recovery.recovery_notify.notified() => {},
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
        return Ok(());
    }
    state.set_waiting_network(false);
    if let Some(ref ep) = physical {
        apply_physical_endpoint(ep, &os_transport, &state, &runtime);
        recovery.overlay_reprobe_notify.notify_one();
    }

    if !state.takeover_requested() || state.phase() == Phase::Stopping {
        return Ok(());
    }
    state.begin_network_trial().map_err(|e| e.to_string())?;
    let trial_started = recovery.trial_start(&physical, tokio::time::Instant::now());
    if matches!(state.launch_mode, "service" | "standalone")
        && trial_started.elapsed() >= Duration::from_secs(15)
    {
        return Err("同一物理出口反复重建，接管核验超时（15 秒）".into());
    }
    let initialize = cfg!(any(windows, target_os = "macos")) && persistent_rx.is_none();
    let reader_backend = Arc::clone(&backend);
    let reader_state = Arc::clone(&state);
    if let Some(rx) = tokio::task::spawn_blocking(move || {
        if initialize {
            reader_backend.prepare_startup(&reader_state)
        } else {
            reader_backend.refresh_persistent_reader(&reader_state)
        }
    })
    .await
    .map_err(|err| format!("TUN reader setup failed: {err}"))??
    {
        *persistent_rx = Some(rx);
    }
    if !state.takeover_requested() || state.phase() == Phase::Stopping {
        return Ok(());
    }
    let remote_subnets = remote_overlay_subnets(&state.overlay_routes(), &config.network.subnets);
    let enter_backend = Arc::clone(&backend);
    let enter_config = config.clone();
    let enter_physical = physical.clone();
    let enter_state = Arc::clone(&state);
    let mut session = tokio::task::spawn_blocking(move || {
        enter_backend.enter_takeover(
            &enter_state,
            &enter_config,
            &remote_subnets,
            enter_physical.as_ref(),
        )
    })
    .await
    .map_err(|err| format!("enter_takeover task failed: {err}"))??;
    let tun_name = session.tun_name.clone();
    let writer = Arc::clone(&session.writer);
    let active_physical = session.active_physical.clone().or(physical);
    let clear_tun_on_restore = session.clear_tun_on_restore;
    let mut cycle_rx = session.cycle_rx.take();

    state.set_tun(&tun_name);
    if state.phase() != Phase::Stopping {
        state.set_takeover_active(true);
        state.set_phase(Phase::Running);
    }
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

    *state.pending_restore.lock().unwrap() = Some(session.restore_fn);
    // Real installations must not wait for a user-configured long poll interval
    // before the first read-back during an upgrade.
    if matches!(state.launch_mode, "service" | "standalone") {
        recovery.recovery_notify.notify_one();
    }
    let mut recovery_jobs = JoinSet::new();
    let health_stop = Arc::new(AtomicBool::new(false));
    let cycle = match cycle_rx.as_mut().or(persistent_rx.as_mut()) {
        _ if matches!(state.launch_mode, "service" | "standalone")
            && trial_started.elapsed() >= Duration::from_secs(15) =>
        {
            Err("接管初始化超时（15 秒）".into())
        }
        Some(rx) => {
            data_loop(
                backend,
                config,
                os_transport,
                transport,
                runtime,
                Arc::clone(&state),
                tun_name,
                writer,
                rx,
                active_physical,
                trial_started,
                &mut recovery_jobs,
                health_stop.clone(),
                recovery,
            )
            .await
        }
        None => Err("platform backend provided no TUN packet receiver".into()),
    };

    // Persist before draining blocking jobs or touching routes. A crash in
    // restoration must not restart a previously verified but now broken link.
    if let Err(reason) = &cycle {
        if let Err(e) = state.fail_network_trial(reason) {
            logging::error(
                "takeover",
                format!("cannot persist fault before restore: {e}"),
            );
        }
    }
    health_stop.store(true, Ordering::Release);
    if state.phase() != Phase::Stopping {
        state.set_phase(Phase::Restoring);
    }
    // A running blocking health check may still mutate routes. Drain it before restoring.
    while let Some(result) = recovery_jobs.join_next().await {
        if let Err(err) = result {
            logging::warn("network-recovery", format!("health check failed: {err}"));
        }
    }

    logging::info("takeover", "restoring system routes and DNS");
    let restore = restore_pending(&state).await;
    if clear_tun_on_restore {
        state.clear_tun();
    }
    state.registry().converge_all();
    match (cycle, restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(r)) => Err(r),
        (Err(e), Err(r)) => Err(format!("{e}; {r}")),
    }
}

fn direct_dns_session(
    transport: &Arc<dyn Transport>,
) -> (UdpSessionTable, mpsc::Receiver<Vec<u8>>) {
    let (tx, rx) = mpsc::channel(256);
    (UdpSessionTable::new(Arc::clone(transport), false, tx), rx)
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
    rx: &mut PacketReceiver,
    initial_physical: Option<PhysicalEndpoint>,
    trial_started: tokio::time::Instant,
    recovery_jobs: &mut JoinSet<RecoveryOutcome>,
    health_stop: Arc<AtomicBool>,
    recovery: &NotifyRecovery,
) -> Result<(), String> {
    let router = Arc::clone(runtime.router());
    let scene_router = Arc::new(runtime.scene_router());
    let mut tcp = TcpRelay::new(Arc::clone(&router), Arc::clone(state.registry()))
        .with_scene_router(Arc::clone(&scene_router));
    let mut active_runtime = Arc::clone(&runtime);
    let mut dns = active_runtime.dns_interceptor();
    let mut active_epoch = None;
    let mut diagnostics_scope: Arc<str> = Arc::from("physical");
    let mut dns_enabled = config.dns.enabled;
    let active_config = Arc::new(RwLock::new(config.clone()));
    let tracked_physical = Arc::new(RwLock::new(initial_physical));

    let (reply_tx, mut reply_rx) = mpsc::channel(256);
    let (mut direct_dns_udp, mut direct_dns_replies) = direct_dns_session(&transport);
    let mut routed_udp = RoutedUdpTable::new(
        router,
        scene_router,
        Arc::clone(runtime.dns()),
        Arc::clone(state.registry()),
        reply_tx.clone(),
    );
    let mut dns_jobs = DnsJobs::new();
    let mut dns_generation = 0u64;
    let mut active_network_generation = recovery.network_generation.load(Ordering::Acquire);
    let mut dns_recovering = false;
    let mut publish_network_observer = false;
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    let mut last_verified = trial_started;
    let mut last_retry = last_verified;
    let mut problem = None;
    let recovery_interval = config.daemon.recovery_poll().max(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut recovery_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + recovery_interval,
        recovery_interval,
    );
    recovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if state.phase() == Phase::Stopping || !state.takeover_requested() {
            routed_udp.clear();
            direct_dns_udp.clear();
            return Ok(());
        }
        let next_epoch = state.epoch();
        let network_generation = recovery.network_generation.load(Ordering::Acquire);
        let refresh_runtime = Some(next_epoch) != active_epoch;
        if refresh_runtime || network_generation != active_network_generation {
            active_network_generation = network_generation;
            dns_generation = dns_generation.wrapping_add(1);
            dns_jobs.abort_all();
            direct_dns_udp.clear();
            (direct_dns_udp, direct_dns_replies) = direct_dns_session(&transport);
        }
        if refresh_runtime {
            if let Some(current) = state.runtime() {
                if backend.takeover_config_changed(config, current.config()) {
                    return Ok(());
                }
                let router = Arc::clone(current.router());
                let scene_router = Arc::new(current.scene_router());
                tcp.update_routing(Arc::clone(&router), Arc::clone(&scene_router));
                routed_udp.update_routing(router, scene_router, Arc::clone(current.dns()));
                dns = current.dns_interceptor();
                dns_enabled = current.config().dns.enabled;
                *active_config.write().unwrap_or_else(|e| e.into_inner()) =
                    current.config().clone();
                active_runtime = current;
            }
            active_epoch = Some(next_epoch);
        }
        if refresh_runtime || publish_network_observer {
            diagnostics_scope = tracked_physical
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map_or_else(|| Arc::from("physical"), |ep| Arc::from(ep.name.as_str()));
            if publish_network_observer {
                state.diagnostics.advance_network();
            }
            let observer = state.diagnostics.observer();
            tcp.set_diagnostics(observer.clone(), diagnostics_scope.clone(), dns_enabled);
            routed_udp.diagnostics = Some(observer);
            routed_udp.diagnostics_scope = diagnostics_scope.clone();
            routed_udp.fake_ip_enabled = dns_enabled;
            if publish_network_observer {
                publish_network_observer = false;
                recovery.overlay_reprobe_notify.notify_one();
            }
        }
        tokio::select! {
            _ = &mut shutdown => {
                state.set_phase(Phase::Stopping);
                routed_udp.clear();
                direct_dns_udp.clear();
                return Ok(());
            }
            _ = recovery.dns_invalidate.notified() => {}
            reply = dns_jobs.join_next(), if !dns_jobs.is_empty() => {
                if let Some(Ok((generation, Some(packet), guard))) = reply {
                    if generation == dns_generation
                        && guard.is_none_or(|g| g.is_current())
                        && active_network_generation == recovery.network_generation.load(Ordering::Acquire)
                        && active_epoch == Some(state.epoch())
                        && !recovery.wake_pending.load(Ordering::Acquire)
                        && !recovery.interface_changed.load(Ordering::Acquire)
                        && !dns_recovering
                    {
                        writer.write_packet(&packet)?;
                    }
                }
            }
            reply = direct_dns_replies.recv() => {
                if let Some(packet) = reply {
                    if active_epoch == Some(state.epoch())
                        && active_network_generation == recovery.network_generation.load(Ordering::Acquire)
                        && !recovery.wake_pending.load(Ordering::Acquire)
                        && !recovery.interface_changed.load(Ordering::Acquire)
                        && !dns_recovering
                    {
                        writer.write_packet(&packet)?;
                    }
                }
            }
            reply = reply_rx.recv() => {
                if let Some(reply) = reply {
                    if active_network_generation == recovery.network_generation.load(Ordering::Acquire) && routed_udp.accepts(&reply) {
                        writer.write_packet(&reply)?;
                    }
                }
            }
            _ = recovery_tick.tick() => {
                if recovery_jobs.is_empty() {
                    recovery.recovery_notify.notify_one();
                }
            }
            // Leave the notification pending while a check is in flight.
            _ = recovery.recovery_notify.notified(), if recovery_jobs.is_empty() => {
                let is_wake = recovery.wake_pending.swap(false, Ordering::AcqRel);
                let interface_changed = recovery.interface_changed.swap(false, Ordering::AcqRel);
                dns_recovering = is_wake || interface_changed;
                if is_wake {
                    logging::info(
                        "network-recovery",
                        "system wake detected; refreshing physical interface, sessions, DNS and overlay",
                    );
                }
                let backend = Arc::clone(&backend);
                let tun_name = tun_name.clone();
                let cfg = active_config.read().unwrap_or_else(|e| e.into_inner()).clone();
                let tracked = Arc::clone(&tracked_physical);
                let os_transport = Arc::clone(&os_transport);
                let state = Arc::clone(&state);
                let runtime = Arc::clone(&runtime);
                let observer = state.diagnostics.observer();
                let scope = diagnostics_scope.clone();
                let stop = health_stop.clone();
                // The captured config belongs to this iteration, even if a
                // reload published a newer epoch while select! was waiting.
                let expected_epoch = next_epoch;
                let generation = recovery.network_generation.clone();
                let expected_generation = generation.load(Ordering::Acquire);
                recovery_jobs.spawn_blocking(move || {
                    let current_phys = tracked.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let valid = || !stop.load(Ordering::Acquire) && state.takeover_requested()
                        && state.phase()==Phase::Running && state.epoch()==expected_epoch
                        && generation.load(Ordering::Acquire)==expected_generation;
                    let superseded = RecoveryOutcome::Superseded { wake: is_wake, interface_changed };
                    if !valid() {
                        return superseded;
                    }
                    let mut health = backend.check_and_heal(&tun_name, &cfg, current_phys.as_ref(), &stop);
                    if valid() && health==HealthCheck::RepairNeeded {
                        health=backend.repair_missing(&valid);
                        // A repaired route alone cannot confirm all DNS and
                        // physical checks made before the repair.
                        if valid() && matches!(health, HealthCheck::Healed(_)) {
                            let verified=backend.check_and_heal(&tun_name,&cfg,current_phys.as_ref(),&stop);
                            if verified!=HealthCheck::Healthy {health=verified;}
                        }
                    }
                    if !valid() {
                        return superseded;
                    }
                    let verified = matches!(health, HealthCheck::Healthy | HealthCheck::Healed(_));
                    let explicitly_refreshed = matches!(health, HealthCheck::PhysicalRefreshed(_));
                    let probe = match &health {
                        HealthCheck::Healthy => Some(Probe::Healthy),
                        HealthCheck::Unverified(_) => Some(Probe::Unverified),
                        HealthCheck::Healed(reason) => Some(Probe::Healed(reason.clone())),
                        HealthCheck::Mismatch(reason) => Some(Probe::Mismatch(reason.clone())),
                        _ => None,
                    };
                    if let Some(probe) = probe {
                        observer.record(Observation::Health { scope, probe });
                    }
                    let problem = match &health {
                        HealthCheck::Mismatch(msg) | HealthCheck::Unverified(msg) => Some(msg.clone()),
                        HealthCheck::RepairNeeded => Some("路由修复尚未完成".to_string()),
                        _ => None,
                    };
                    let (reapply, endpoint) = match health {
                        HealthCheck::Healthy | HealthCheck::RepairNeeded => (false, None),
                        HealthCheck::Mismatch(msg) | HealthCheck::Unverified(msg) => {
                            logging::warn("route-heal", msg);
                            (false, None)
                        }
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
                    if !valid() { return superseded; }
                    let link_changed=endpoint.as_ref().is_some_and(|ep|current_phys.as_ref().is_none_or(|old|
                        ep.index!=old.index || ep.name!=old.name || ep.gateway!=old.gateway || ep.address!=old.address));
                    if let Some(ep) = endpoint {
                        apply_physical_endpoint(&ep, &os_transport, &state, &runtime);
                        *tracked.write().unwrap_or_else(|e| e.into_inner()) = Some(ep);
                    }
                    if !valid() { return superseded; }
                    state.set_network_verified(verified);
                    RecoveryOutcome::Checked {
                        problem,
                        reapply,
                        reset_default: is_wake || link_changed,
                        physical_refreshed: physical_refreshed || interface_changed,
                    }
                });
            }
            result = recovery_jobs.join_next(), if !recovery_jobs.is_empty() => {
                dns_recovering = false;
                match result {
                    Some(Ok(RecoveryOutcome::Superseded { wake, interface_changed })) => {
                        // A reload or a second network event invalidates the
                        // observations, not the work requested by the first event.
                        state.set_network_verified(false);
                        if wake { recovery.wake_pending.store(true, Ordering::Release); }
                        if interface_changed { recovery.interface_changed.store(true, Ordering::Release); }
                        recovery.recovery_notify.notify_one();
                    }
                    Some(Ok(RecoveryOutcome::Checked { problem: cause, reapply, reset_default, physical_refreshed })) => {
                        problem = cause;
                        state.complete_network_trial().map_err(|e|e.to_string())?;
                        if state.network_verified() { recovery.reset_trial(); }
                        if physical_refreshed {
                            recovery.invalidate_dns();
                        }
                        if reset_default || physical_refreshed || reapply {
                            dns_generation = dns_generation.wrapping_add(1);
                            dns_jobs.abort_all();
                            if reapply {
                                reply_rx = routed_udp.reset_network();
                            } else if reset_default {
                                routed_udp.reset_automatic();
                            }
                            direct_dns_udp.clear();
                            (direct_dns_udp, direct_dns_replies) = direct_dns_session(&transport);
                        }
                        if reset_default || physical_refreshed || reapply {
                            if reapply {
                                state.registry().converge_all();
                            } else if reset_default {
                                state.close_automatic_paths();
                            }
                            if reapply {
                                state.diagnostics.advance_network();
                                recovery.overlay_reprobe_notify.notify_one();
                                return Ok(());
                            }
                            publish_network_observer = true;
                        }
                    }
                    Some(Err(err)) => {
                        logging::warn("network-recovery", format!("health check failed: {err}"));
                    }
                    _ => {}
                }
            }
            _ = tick.tick() => {
                if state.phase() == Phase::Stopping || !state.takeover_requested() {
                    routed_udp.clear();
                    direct_dns_udp.clear();
                    return Ok(());
                }
                if matches!(state.launch_mode, "service" | "standalone") {
                    if os_transport.bound_route_unreachable() {
                        let probe = backend.clone();
                        let current = tokio::task::spawn_blocking(move || probe.probe_physical()).await
                            .map_err(|e|e.to_string())?;
                        if current.is_none() || current != *tracked_physical.read().unwrap() {
                            // Link loss / change: restore, then re-probe without dropping intent.
                            return Ok(());
                        }
                        return Err("物理出口绑定后访问多个网段均无可用路由，请检查默认网关".into());
                    }
                    if state.network_verified() {
                        last_verified = tokio::time::Instant::now();
                    } else if last_verified.elapsed() >= Duration::from_secs(15) {
                        return Err(format!("接管核验超时（15 秒）：{}",problem.as_deref().unwrap_or("未确认物理出口、路由或 DNS")));
                    } else if last_retry.elapsed() >= Duration::from_secs(2) && recovery_jobs.is_empty() {
                        last_retry = tokio::time::Instant::now();
                        recovery.recovery_notify.notify_one();
                    }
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
                let now = znet_daemon::pipeline::now_millis();
                let mut fed_tcp = false;
                // Bound each turn so timers, replies and recovery can make progress.
                for frame in std::iter::once(frame).chain(std::iter::from_fn(|| rx.try_recv().ok())).take(32) {
                    let packet = frame?;
                    if active_epoch != Some(state.epoch()) { break; }
                    if is_tcp(&packet) {
                        tcp.feed(packet);
                        fed_tcp = true;
                        continue;
                    }
                    let Ok(datagram) = parse_udp(&packet) else { continue };
                    if datagram.dst.port() == 53 {
                        if dns_recovering || recovery.wake_pending.load(Ordering::Acquire)
                            || recovery.interface_changed.load(Ordering::Acquire) {
                            continue;
                        }
                        if dns_enabled {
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
                                    let overlay_transport = Arc::clone(active_runtime.transport());
                                    spawn_magic_dns(
                                        &mut dns_jobs,
                                        dns_generation,
                                        overlay_transport,
                                        datagram,
                                    );
                                    continue;
                                }
                            }
                            if let DnsAction::Respond(reply) = dns.handle_udp(&datagram, now) {
                                if logging::is_enabled() {
                                    logging::debug("dns", format!("fake-ip answered query from {} -> {}", datagram.src, datagram.dst));
                                }
                                writer.write_packet(&reply)?;
                            } else {
                                if logging::is_enabled() {
                                    logging::debug("dns", format!("bypass dns query {} -> {}", datagram.src, datagram.dst));
                                }
                                let Ok(query)=znet_stack::dns::parse_query(&datagram.payload) else {continue;};
                                if active_runtime.guards_early_dns(&query.name) {
                                    if dns_jobs.len() < crate::tun_common::MAX_BYPASS_DNS_CONCURRENCY {
                                        let rt = active_runtime.clone();
                                        dns_jobs.spawn(async move {
                                            let (reply, guard) = rt.guarded_dns_reply(&query).await;
                                            let packet = znet_stack::build_udp(datagram.dst, datagram.src, &reply).ok();
                                            (dns_generation, packet, guard)
                                        });
                                    }
                                } else {
                                    spawn_bypass_dns(&mut dns_jobs, dns_generation, Arc::clone(&transport),
                                        datagram, active_runtime.direct_dns());
                                }
                            }
                            continue;
                        }
                    }
                    if is_ignored_udp_dst(datagram.dst.ip()) { continue; }
                    if datagram.dst.port() == 53 {
                        direct_dns_udp.forward(datagram);
                    } else {
                        routed_udp.forward(datagram, packet);
                    }
                }
                if fed_tcp {
                    for packet in tcp.pump(now).await.map_err(|err| err.to_string())? {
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
    #[test]
    fn repeated_reapply_shares_budget_until_verified_or_link_changes() {
        let recovery = NotifyRecovery::default();
        let now = tokio::time::Instant::now();
        let mut link = Some(PhysicalEndpoint {
            name: "en0".into(),
            index: None,
            service: None,
            address: None,
            gateway: None,
            dns_upstreams: vec![],
        });
        assert_eq!(recovery.trial_start(&link, now), now);
        let later = now + Duration::from_secs(16);
        assert_eq!(recovery.trial_start(&link, later), now);
        link.as_mut().unwrap().name = "en8".into();
        assert_eq!(recovery.trial_start(&link, later), later);
        recovery.reset_trial();
        assert_eq!(
            recovery.trial_start(&link, later + Duration::from_secs(1)),
            later + Duration::from_secs(1)
        );
    }

    use std::sync::{atomic::AtomicUsize, Mutex};
    use znet_daemon::conns::{ConnectionRecord, RecordingDnsPurge};
    use znet_platform::{InterfaceKind, MockNetworkMonitor, NetworkEvent};

    struct MockBackend {
        monitor: Arc<MockNetworkMonitor>,
        checks: mpsc::UnboundedSender<()>,
        physical: Option<PhysicalEndpoint>,
        gates: Mutex<std::collections::VecDeque<Option<std::sync::mpsc::Receiver<()>>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl PlatformBackend for MockBackend {
        fn label(&self) -> &'static str {
            "mock"
        }

        fn prepare_startup(&self, _state: &DaemonState) -> Result<Option<PacketReceiver>, String> {
            Ok(None)
        }

        fn probe_physical(&self) -> Option<PhysicalEndpoint> {
            self.physical.clone()
        }

        fn requires_physical(&self, _config: &ZnetConfig) -> bool {
            true
        }

        fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
            Some(self.monitor.clone())
        }

        fn enter_takeover(
            &self,
            _state: &DaemonState,
            _config: &ZnetConfig,
            _remote_subnets: &[IpNet],
            _physical: Option<&PhysicalEndpoint>,
        ) -> Result<TakeoverSession, String> {
            let events = Arc::clone(&self.events);
            Ok(TakeoverSession::new(
                "mock0".into(),
                Arc::new(MockWriter),
                None,
                None,
                false,
                move || {
                    events.lock().unwrap().push("restore");
                    Ok(())
                },
            ))
        }

        fn check_and_heal(
            &self,
            _tun_name: &str,
            _config: &ZnetConfig,
            _active_physical: Option<&PhysicalEndpoint>,
            stop: &AtomicBool,
        ) -> HealthCheck {
            let gate = self.gates.lock().unwrap().pop_front().flatten();
            self.checks.send(()).unwrap();
            if let Some(gate) = gate {
                gate.recv_timeout(Duration::from_secs(5)).unwrap();
                if stop.load(Ordering::Acquire) {
                    self.events.lock().unwrap().push("cancelled");
                    return HealthCheck::Healthy;
                }
                self.events.lock().unwrap().push("heal route");
                return HealthCheck::PhysicalRefreshed(self.physical.clone().unwrap());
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
    async fn offline_capture_skips_installation_and_preserves_intent() {
        let mut config = ZnetConfig::parse(
            r#"
            [network]
            instance_name = "node"
            network_name = "mesh"
            virtual_ipv4 = "10.144.0.3/24"
            [[outbounds]]
            name = "direct"
            type = "direct"
        "#,
        )
        .unwrap();
        for capture in [true, false] {
            config.daemon.capture_internet = capture;
            let events = Arc::new(Mutex::new(Vec::new()));
            let backend = Arc::new(MockBackend {
                monitor: Arc::new(MockNetworkMonitor::default()),
                checks: mpsc::unbounded_channel().0,
                physical: None,
                gates: Mutex::default(),
                events: events.clone(),
            });
            let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
            let runtime = Arc::new(Runtime::build(config.clone(), transport.clone()).unwrap());
            let state = Arc::new(DaemonState::new().with_runtime(runtime.clone()));
            state.set_takeover_desired(true);
            let recovery = NotifyRecovery::default();
            recovery.recovery_notify.notify_one();
            takeover_cycle(
                backend,
                &config,
                Arc::new(OsTransport::new()),
                transport,
                runtime,
                state.clone(),
                &mut None,
                &recovery,
            )
            .await
            .unwrap();
            assert_eq!(state.phase(), Phase::Paused);
            assert!(state.takeover_desired());
            assert!(!state.status().takeover);
            assert!(state.waiting_network());
            assert!(events.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn wake_and_takeover_reload_cancel_pending_dns() {
        let config = ZnetConfig::parse(
            r#"
            [network]
            instance_name = "test"
            network_name = "test"
            virtual_ipv4 = "10.144.0.2/24"

            [dns]
            fake_ip_filter = ["x.example"]

            [[outbounds]]
            name = "direct"
            type = "direct"
        "#,
        )
        .unwrap();
        let (checks, mut started) = mpsc::unbounded_channel();
        let upstream = "192.0.2.53:53".parse().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let backend = Arc::new(MockBackend {
            monitor: Arc::new(MockNetworkMonitor::default()),
            checks,
            physical: Some(PhysicalEndpoint {
                service: None,
                address: None,
                name: "test0".into(),
                index: NonZeroU32::new(1),
                gateway: None,
                dns_upstreams: vec![upstream],
            }),
            gates: Mutex::default(),
            events: events.clone(),
        });
        let os = Arc::new(OsTransport::new());
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut dns = transport
            .bind_udp(znet_core::Endpoint::direct(upstream))
            .await
            .unwrap();
        let runtime = Arc::new(Runtime::build(config.clone(), transport.clone()).unwrap());
        let state = Arc::new(DaemonState::new().with_runtime(runtime.clone()));
        let mut next = config.clone();
        next.dns.enabled = !config.dns.enabled;
        let cycle_state = state.clone();
        let (packet_tx, rx) = mpsc::channel(1);
        let recovery = Arc::new(NotifyRecovery::default());
        let cycle_recovery = recovery.clone();
        let cycle = tokio::spawn(async move {
            takeover_cycle(
                backend,
                &config,
                os,
                transport,
                runtime,
                cycle_state,
                &mut Some(rx),
                &cycle_recovery,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !state.status().takeover {
                tokio::task::yield_now().await;
            }
            recovery.overlay_reprobe_notify.notified().await;
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x07example\x00\x00\x01\x00\x01";
            let packet = znet_stack::build_udp(
                "100.127.255.1:53000".parse().unwrap(),
                "198.18.0.1:53".parse().unwrap(),
                query,
            ).unwrap();
            let mut response = [0; 512];
            packet_tx.send(Ok(packet.clone())).await.unwrap();
            let (len, old_source) = dns.recv_from(&mut response).await.unwrap();
            response[2] |= 0x80;
            recovery.reprobe("wake");
            started.recv().await.unwrap();
            // The mock TUN writer panics if a stale response is delivered.
            let _ = dns.send_to(&response[..len], old_source).await;
            recovery.overlay_reprobe_notify.notified().await;
            // The wake hook itself also wakes the overlay supervisor. Retry until
            // the data plane resumes forwarding after physical recovery.
            let new_source = loop {
                packet_tx.send(Ok(packet.clone())).await.unwrap();
                if let Ok(result) = tokio::time::timeout(Duration::from_millis(50), dns.recv_from(&mut response)).await {
                    break result.unwrap().1;
                }
            };
            assert_ne!(old_source, new_source);
            assert!(dns.send_to(&response[..len], old_source).await.is_err());
            state.reload_config(&next).unwrap();
            response[2] |= 0x80;
            let _ = dns.send_to(&response[..len], new_source).await;
            cycle.await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert_eq!(*events.lock().unwrap(), ["restore"]);
        assert!(state.takeover_requested());
    }

    #[tokio::test]
    async fn same_binding_refresh_preserves_sessions_until_wake_and_reprobes_overlay() {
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
        let (release_reload, reload_gate) = std::sync::mpsc::channel();
        let (release_last, last_gate) = std::sync::mpsc::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let dns_server = SocketAddr::from(([192, 0, 2, 53], 53));
        let backend = Arc::new(MockBackend {
            monitor: monitor.clone(),
            checks,
            physical: Some(PhysicalEndpoint {
                service: None,
                address: None,
                name: "test0".to_owned(),
                index: NonZeroU32::new(1),
                gateway: None,
                dns_upstreams: vec![dns_server],
            }),
            gates: Mutex::new([Some(gate), None, Some(reload_gate), None, Some(last_gate)].into()),
            events: Arc::clone(&events),
        });
        let os_transport = Arc::new(OsTransport::new());
        let transport: Arc<dyn Transport> = os_transport.clone();
        let runtime = Arc::new(Runtime::build(config.clone(), transport.clone()).unwrap());
        let purge = Arc::new(RecordingDnsPurge::default());
        let registry = Arc::new(ConnectionRegistry::with_purge(purge.clone()));
        let (_, cancellation) = registry.register(ConnectionRecord::new("example.com:443"));
        let state = Arc::new(
            DaemonState::new()
                .with_runtime(runtime.clone())
                .with_registry(registry.clone()),
        );
        let cycle_state = state.clone();
        let overlay_notify = Arc::new(Notify::new());
        let recovery = Arc::new(NotifyRecovery {
            overlay_reprobe_notify: Arc::clone(&overlay_notify),
            ..NotifyRecovery::default()
        });
        let bridge = Arc::new(RecoveryBridge::new().with_hook(recovery.clone()));
        let supervisor = Arc::new(RecoverySupervisor::new(monitor.clone(), bridge));
        let handle = supervisor.start(NETWORK_MONITOR_INTERVAL).unwrap();
        let cycle_runtime = Arc::clone(&runtime);
        let (_packet_tx, rx) = mpsc::channel(1);
        let mut rx = Some(rx);
        let cycle = tokio::spawn(async move {
            takeover_cycle(
                backend,
                &config,
                os_transport,
                transport,
                cycle_runtime,
                cycle_state,
                &mut rx,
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
            runtime.update_physical_dns(Vec::new());
            assert!(!cancellation.is_cancelled());
            assert_eq!(
                state.diagnostics.details(Some(0), None).network_generation,
                0
            );
            release.send(()).unwrap();
            overlay_notify.notified().await;
            assert_eq!(runtime.direct_dns()[0], dns_server);
            assert!(
                !cancellation.is_cancelled(),
                "the same binding was revalidated"
            );
            assert_eq!(registry.snapshot().len(), 1);
            assert_eq!(
                state.diagnostics.details(Some(0), None).network_generation,
                1
            );
            assert!(purge.reasons().is_empty());

            assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
            assert_eq!(started.recv().await, Some(()));
            while state.diagnostics.details(Some(0), None).network_generation < 2 {
                tokio::task::yield_now().await;
            }
            assert!(cancellation.is_cancelled());
            assert!(registry.snapshot().is_empty());
            assert!(purge.reasons().is_empty());

            // A config publication supersedes a check, not the wake that
            // triggered it. Retry now, even with a long fallback interval.
            let (_, during_reload) = registry.register(ConnectionRecord::new("stale.example:443"));
            assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
            assert_eq!(started.recv().await, Some(()));
            let mut next = runtime.config().clone();
            next.network.latency_first = !next.network.latency_first;
            state.reload_config(&next).unwrap();
            assert!(!during_reload.is_cancelled());
            release_reload.send(()).unwrap();
            assert_eq!(started.recv().await, Some(()));
            while !during_reload.is_cancelled() {
                tokio::task::yield_now().await;
            }
            assert!(state.network_verified());
            assert_eq!(state.status().direct_interface.unwrap().name, "test0");

            assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
            assert_eq!(started.recv().await, Some(()));
            state.set_takeover_desired(false);
            while state.phase() != Phase::Restoring {
                tokio::task::yield_now().await;
            }
            assert_eq!(*events.lock().unwrap(), ["heal route", "heal route"]);
            assert_eq!(monitor.emit(NetworkEvent::Wake), 1);
            release_last.send(()).unwrap();
            cycle.await.unwrap().unwrap();
            assert_eq!(state.phase(), Phase::Paused);
            assert_eq!(
                *events.lock().unwrap(),
                ["heal route", "heal route", "cancelled", "restore"]
            );
            assert!(started.try_recv().is_err());
        })
        .await
        .expect("event checks and shutdown must finish before the 60-second fallback tick");

        assert_eq!(monitor.subscribers(), 1);
        drop(handle);
        assert_eq!(monitor.emit(NetworkEvent::Wake), 0);
    }

    #[tokio::test]
    async fn failed_session_restore_is_reported_and_retryable() {
        let state = DaemonState::new();
        state.set_phase(Phase::Restoring);
        let attempts = Arc::new(AtomicUsize::new(0));
        *state.pending_restore.lock().unwrap() = Some(Box::new({
            let attempts = Arc::clone(&attempts);
            move || {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err("DNS restore failed".into());
                }
                Ok(())
            }
        }));

        assert!(restore_pending(&state).await.is_err());
        assert_eq!(state.phase(), Phase::RestoreFailed);
        assert_eq!(
            state.status().restore_error.as_deref(),
            Some("DNS restore failed")
        );
        assert!(state.pending_restore.lock().unwrap().is_some());

        restore_pending(&state).await.unwrap();
        assert_eq!(state.phase(), Phase::Paused);
        assert!(state.status().restore_error.is_none());
        assert!(state.pending_restore.lock().unwrap().is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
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
