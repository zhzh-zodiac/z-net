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
use tokio::sync::{mpsc, Semaphore};

use znet_daemon::bypass::BypassList;
use znet_daemon::dispatch::{Dispatcher, Egress};
use znet_daemon::forward::{Line, LineRouter};
use znet_daemon::logging;
use znet_daemon::packet;
use znet_stack::parse_udp;
use znet_transport::InterfaceBinding;

use super::tun_common::{
    build_icmp_port_unreachable, is_direct_outbound, is_fake_ip, is_ignored_udp_dst, is_tcp,
    remote_overlay_subnets, spawn_bypass_dns, UdpSessionTable, MAX_BYPASS_DNS_CONCURRENCY,
};
use super::*;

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
    initial_direct_dns: Vec<SocketAddr>,
) -> Result<(), String> {
    let mut persistent_rx = backend.prepare_startup(&state)?;
    let direct_dns = Arc::new(RwLock::new(initial_direct_dns));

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
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
        }
    }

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
) -> Result<(), String> {
    state.set_phase(Phase::Starting);

    // 每轮接管前现场探测物理出口，避免开机无网、休眠唤醒或切网后绑定失效网卡。
    let physical = backend.probe_physical();
    if let Some(ref ep) = physical {
        apply_physical_endpoint(ep, &os_transport, &direct_dns, &runtime);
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
    )
    .await;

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
) -> Result<(), String> {
    let mut bypass = BypassList::new();
    for cidr in config.bypass.effective_cidrs() {
        bypass = bypass.with_custom(&cidr.to_string());
    }
    let mut router = Arc::clone(runtime.router());
    let mut tcp = TcpRelay::new(Arc::clone(&router), Arc::clone(state.registry()))
        .with_scene_router(Arc::new(runtime.scene_router()));
    let mut overlay_router = LineRouter::new();
    overlay_router.insert(
        "overlay",
        Line::overlay_direct(Arc::clone(runtime.transport())),
    );
    overlay_router.set_default("overlay");
    let mut overlay_tcp = TcpRelay::new(Arc::new(overlay_router), Arc::clone(state.registry()));
    let mut dns = runtime.dns_interceptor();
    let mut scene_router = runtime.scene_router();
    let mut active_epoch = state.epoch();
    let mut dns_enabled = config.dns.enabled;
    let active_config = Arc::new(RwLock::new(config.clone()));
    let tracked_physical = Arc::new(RwLock::new(initial_physical));

    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(256);
    let mut stack_udp = UdpSessionTable::new(Arc::clone(&transport), false, reply_tx.clone());
    let mut overlay_udp =
        UdpSessionTable::new(Arc::clone(runtime.transport()), true, reply_tx.clone());
    let dns_limit = Arc::new(Semaphore::new(MAX_BYPASS_DNS_CONCURRENCY));
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    let recovery_interval = config.daemon.recovery_poll().max(Duration::from_secs(2));
    let mut recovery_tick = tokio::time::interval(recovery_interval);
    recovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let recovery_busy = Arc::new(AtomicBool::new(false));
    let need_reapply = Arc::new(AtomicBool::new(false));

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                state.set_phase(Phase::Stopping);
                stack_udp.clear();
                overlay_udp.clear();
                return Ok(());
            }
            reply = reply_rx.recv() => {
                if let Some(reply) = reply {
                    writer.write_packet(&reply)?;
                }
            }
            _ = recovery_tick.tick() => {
                if need_reapply.load(Ordering::Relaxed) {
                    stack_udp.clear();
                    overlay_udp.clear();
                    return Ok(());
                }
                if recovery_busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    let busy = Arc::clone(&recovery_busy);
                    let reapply_flag = Arc::clone(&need_reapply);
                    let backend = Arc::clone(&backend);
                    let tun_name = tun_name.clone();
                    let cfg = active_config.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let tracked = Arc::clone(&tracked_physical);
                    let os_transport = Arc::clone(&os_transport);
                    let direct_dns = Arc::clone(&direct_dns);
                    let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
                    tokio::task::spawn_blocking(move || {
                        let current_phys = tracked.read().unwrap_or_else(|e| e.into_inner()).clone();
                        match backend.check_and_heal(&tun_name, &cfg, current_phys.as_ref()) {
                            HealthCheck::Healthy => {}
                            HealthCheck::Healed(msg) => {
                                logging::warn("route-heal", msg);
                            }
                            HealthCheck::PhysicalRefreshed(ep) => {
                                apply_physical_endpoint(&ep, &os_transport, &direct_dns, &current_runtime);
                                *tracked.write().unwrap_or_else(|e| e.into_inner()) = Some(ep);
                            }
                            HealthCheck::NeedReapply { reason, next_physical } => {
                                logging::warn("route-heal", format!("{reason}; recycling takeover"));
                                if let Some(ep) = next_physical {
                                    apply_physical_endpoint(&ep, &os_transport, &direct_dns, &current_runtime);
                                    *tracked.write().unwrap_or_else(|e| e.into_inner()) = Some(ep);
                                }
                                reapply_flag.store(true, Ordering::Release);
                            }
                        }
                        busy.store(false, Ordering::Release);
                    });
                }
            }
            _ = tick.tick() => {
                if state.phase() == Phase::Stopping
                    || !state.takeover_desired()
                    || need_reapply.load(Ordering::Relaxed)
                {
                    stack_udp.clear();
                    overlay_udp.clear();
                    return Ok(());
                }
                let next_epoch = state.epoch();
                if next_epoch != active_epoch {
                    if let Some(current) = state.runtime() {
                        router = Arc::clone(current.router());
                        tcp.update_routing(
                            Arc::clone(&router),
                            Arc::new(current.scene_router()),
                        );
                        dns = current.dns_interceptor();
                        scene_router = current.scene_router();
                        bypass = BypassList::new();
                        for cidr in current.config().bypass.effective_cidrs() {
                            bypass = bypass.with_custom(&cidr.to_string());
                        }
                        dns_enabled = current.config().dns.enabled;
                        *active_config.write().unwrap_or_else(|e| e.into_inner()) =
                            current.config().clone();
                        stack_udp.clear();
                        overlay_udp.clear();
                    }
                    active_epoch = next_epoch;
                }
                let now = znet_daemon::pipeline::now_millis();
                for packet in tcp.pump(now).await.map_err(|err| err.to_string())? {
                    writer.write_packet(&packet)?;
                }
                for packet in overlay_tcp.pump(now).await.map_err(|err| err.to_string())? {
                    writer.write_packet(&packet)?;
                }
                stack_udp.purge_finished();
                overlay_udp.purge_finished();
            }
            frame = rx.recv() => {
                let Some(frame) = frame else {
                    return Err("tun reader stopped".into());
                };
                let packet = frame?;
                let now = znet_daemon::pipeline::now_millis();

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
                }

                let Some(dst) = packet::dst_ip(
                    if packet.first().map(|byte| byte >> 4) == Some(6) {
                        znet_platform::IpFamily::V6
                    } else {
                        znet_platform::IpFamily::V4
                    },
                    &packet,
                ) else {
                    continue;
                };
                let egress = if is_fake_ip(dst) {
                    Egress::Stack
                } else {
                    Dispatcher::new(state.overlay_routes(), false)
                        .with_default_bypass()
                        .with_bypass_list(bypass.clone())
                        .decide(dst)
                };
                match egress {
                    Egress::Overlay => {
                        if let Ok(datagram) = parse_udp(&packet) {
                            overlay_udp.forward(datagram);
                        } else if is_tcp(&packet) {
                            for packet in overlay_tcp
                                .on_packet(packet, now)
                                .await
                                .map_err(|err| err.to_string())?
                            {
                                writer.write_packet(&packet)?;
                            }
                        }
                    }
                    Egress::Stack => {
                        if let Ok(datagram) = parse_udp(&packet) {
                            if is_fake_ip(datagram.dst.ip()) {
                                if let Some(icmp) = build_icmp_port_unreachable(&packet) {
                                    let _ = writer.write_packet(&icmp);
                                }
                                continue;
                            }
                            if datagram.dst.port() == 443 {
                                let route = scene_router.decide(
                                    &znet_core::Target::Ip(datagram.dst),
                                    datagram.src,
                                    datagram.dst,
                                    znet_platform::SocketProto::Udp,
                                );
                                let proxied_quic = route
                                    .as_ref()
                                    .is_some_and(|r| !is_direct_outbound(&router, &r.outbound));
                                if proxied_quic {
                                    if let Some(icmp) = build_icmp_port_unreachable(&packet) {
                                        let _ = writer.write_packet(&icmp);
                                    }
                                    continue;
                                }
                            }
                            stack_udp.forward(datagram);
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
    }
}
