//! `znetd` —— z-net 常驻守护进程入口（Wave 2.5 分组 A）。
//!
//! 用法：
//!
//! ```text
//! znetd --config <path> [--dry-run] [--service] [--socket <path>]
//! ```
//!
//! - **默认（真实模式）**：打开 macOS `utun`、下发路由与 DNS、跑单 TUN 数据面，
//!   收到 `SIGINT` / `SIGTERM` 时**逆序回滚**（`Takeover::restore`）后再退出。
//! - **`--dry-run`**：不需要 root、不碰系统状态；完整跑一遍配置校验与运行期装配，
//!   打开 UDS 控制面供 `znet-cli` 查询 / 触发 URLTest / 热重载。
//!
//! 真实模式通过 EasyTier 子进程的 SOCKS5 门户拨号；其门户不支持入站监听。

#[cfg(test)]
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(not(windows))]
mod macos_mode;
mod tun_common;
mod tun_runner;
#[cfg(windows)]
mod windows_mode;
#[cfg(windows)]
mod windows_service;
use std::time::Duration;

use znet_core::{DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT};
use znet_daemon::config::ZnetConfig;
use znet_daemon::conns::{ConnectionRegistry, DnsCachePurge, NoopDnsPurge, SystemDnsCachePurge};
use znet_daemon::exit_server::shared_exit_acl;
use znet_daemon::forward::TcpRelay;
use znet_daemon::pipeline::DnsAction;
use znet_daemon::runtime::Runtime;
use znet_daemon::state::normalize_virtual_cidr;
use znet_daemon::server::BoundControlServer;
use znet_daemon::{ControlServer, DaemonState, Phase};
#[cfg(feature = "easytier-native")]
use znet_overlay::NativeEasyTierProvider;
#[cfg(not(feature = "easytier-native"))]
use znet_overlay::SubprocessEasyTierProvider;
#[cfg(all(test, unix, feature = "easytier-native"))]
use znet_overlay::SubprocessEasyTierProvider;
use znet_overlay::{
    EasyTierConfig, EasyTierProvider, OverlayOsTransport, OverlayTransport, PeerInfo, SubnetRoute,
};
#[cfg(windows)]
#[cfg(not(target_os = "windows"))]
use znet_platform::SystemRunner;
use znet_platform::{DnsPlan, RoutePlan, TakeoverPlan};
#[cfg(test)]
use znet_proxy::exit::ExitAcl;
use znet_transport::{OsTransport, Transport};

const USAGE: &str = "\
znetd - z-net 常驻守护进程

用法:
  znetd --config <path> [--dry-run] [--service] [--socket <path>]

选项:
  --config <path>   配置文件名（TOML）
  --dry-run         只做配置校验与运行期装配，不需要 root，不改系统路由 / DNS
  --service         作为系统服务运行
  --socket <path>   覆盖本地控制地址（Unix socket 或 tcp://127.0.0.1:port）
  -h, --help        显示本帮助
";

/// 解析后的命令行参数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    config: PathBuf,
    dry_run: bool,
    service: bool,
    socket: Option<PathBuf>,
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Some(args)) => args,
        Ok(None) => {
            print!("{USAGE}");
            return;
        }
        Err(err) => {
            eprintln!("znetd: {err}");
            eprint!("{USAGE}");
            std::process::exit(2);
        }
    };

    #[cfg(windows)]
    if args.service {
        if let Err(err) = windows_service::run(args) {
            eprintln!("znetd: {err}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(err) = run_with_runtime(args) {
        eprintln!("znetd: {err}");
        std::process::exit(1);
    }
}

fn run_with_runtime(args: Args) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("cannot create tokio runtime: {err}"))?;
    runtime.block_on(run(args))
}

fn parse_args<I, S>(args: I) -> Result<Option<Args>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut config = None;
    let mut dry_run = false;
    let mut service = false;
    let mut socket = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--config requires a path".to_owned())?;
                config = Some(PathBuf::from(value));
                index += 2;
            }
            "--socket" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                socket = Some(PathBuf::from(value));
                index += 2;
            }
            "--dry-run" => {
                dry_run = true;
                index += 1;
            }
            "--service" => {
                service = true;
                index += 1;
            }
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let config = config.ok_or_else(|| "--config <path> is required".to_owned())?;
    Ok(Some(Args {
        config,
        dry_run,
        service,
        socket,
    }))
}

async fn run(args: Args) -> Result<(), String> {
    let (config, converted_from_gbk) =
        ZnetConfig::load_validated_and_normalize_encoding(&args.config)
            .map_err(|err| format!("config {}: {err}", args.config.display()))?;

    let log_path = default_log_path(&args.config, args.service);
    znet_daemon::logging::init(config.daemon.debug_logging, Some(log_path.clone()));

    if converted_from_gbk {
        let msg = format!(
            "detected GBK/GB18030 encoding in {}, converted and saved as UTF-8",
            args.config.display()
        );
        println!("encoding     {msg}");
        znet_daemon::logging::info("config", &msg);
    }

    println!("config       {}", args.config.display());
    println!(
        "logging      {} ({})",
        if config.daemon.debug_logging { "on" } else { "off" },
        log_path.display()
    );
    let summary = config.summary();
    println!(
        "network      {} {}",
        summary["network"]["network_name"].as_str().unwrap_or("?"),
        summary["network"]["virtual_ipv4"].as_str().unwrap_or("?")
    );
    println!(
        "outbounds    {} / urltest {} / scenes {}",
        config.outbounds.len(),
        config.urltest.len(),
        config.scenes.len()
    );

    let socket = args
        .socket
        .clone()
        .or_else(|| config.daemon.socket.clone())
        .unwrap_or_else(znet_daemon::default_socket_path);

    let server = ControlServer::new(&socket).allow_non_root(args.service).bind().await
        .map_err(|e| format!("bind control endpoint {}: {e}",socket.display()))?;

    #[cfg(windows)]
    let (os_transport, transport, direct_dns): (
        Arc<OsTransport>,
        Arc<dyn Transport>,
        Vec<std::net::SocketAddr>,
    ) = if args.dry_run {
        let os = Arc::new(OsTransport::new());
        let t: Arc<dyn Transport> = os.clone();
        (os, t, Vec::new())
    } else {
        let source = Arc::new(znet_platform::windows::SystemInterfaceSource);
        let monitor = znet_platform::windows::WindowsNetworkMonitor::new(source);
        use znet_platform::NetworkMonitor;
        match monitor.probe() {
            Ok(Some(interface)) => {
                if let Some(index) = std::num::NonZeroU32::new(interface.index) {
                    println!("physical     {} (index {})", interface.name, index);
                    // 接管前先抓住物理网卡的 DNS：公司内网域名只有它能解析。
                    let dns = windows_mode::physical_dns_upstreams(index.get());
                    println!(
                        "direct dns   {}",
                        dns.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    );
                    let os = Arc::new(OsTransport::with_interface_index(index));
                    let t: Arc<dyn Transport> = os.clone();
                    (os, t, dns)
                } else {
                    eprintln!("znetd: warning: physical interface index is zero; starting unbound");
                    let os = Arc::new(OsTransport::new());
                    let t: Arc<dyn Transport> = os.clone();
                    (os, t, vec![std::net::SocketAddr::from(([223, 5, 5, 5], 53))])
                }
            }
            Ok(None) => {
                eprintln!("znetd: warning: no physical default IPv4 interface found at startup; will re-probe on takeover");
                let os = Arc::new(OsTransport::new());
                let t: Arc<dyn Transport> = os.clone();
                (os, t, vec![std::net::SocketAddr::from(([223, 5, 5, 5], 53))])
            }
            Err(err) => {
                eprintln!("znetd: warning: physical interface probe failed at startup: {err}");
                let os = Arc::new(OsTransport::new());
                let t: Arc<dyn Transport> = os.clone();
                (os, t, vec![std::net::SocketAddr::from(([223, 5, 5, 5], 53))])
            }
        }
    };
    #[cfg(not(windows))]
    let (os_transport, transport, direct_dns, physical_device): (
        Arc<OsTransport>,
        Arc<dyn Transport>,
        Vec<std::net::SocketAddr>,
        Option<String>,
    ) = if args.dry_run {
        let os = Arc::new(OsTransport::new());
        let t: Arc<dyn Transport> = os.clone();
        (os, t, Vec::new(), None)
    } else {
        let iface = macos_mode::probe_physical_interface();
        let (os, dev_name): (Arc<OsTransport>, Option<String>) = match iface {
            Some(iface) => {
                println!("physical     {} (index {})", iface.name, iface.index);
                let t = match std::num::NonZeroU32::new(iface.index) {
                    Some(index) => OsTransport::with_interface_index(index),
                    None => OsTransport::with_interface_name(iface.name.clone()),
                };
                (Arc::new(t), Some(iface.name))
            }
            None => {
                eprintln!("znetd: warning: no physical default IPv4 interface found");
                (Arc::new(OsTransport::new()), None)
            }
        };
        let dns = macos_mode::physical_dns_upstreams();
        println!(
            "direct dns   {}",
            dns.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" -> ")
        );
        let t: Arc<dyn Transport> = os.clone();
        (os, t, dns, dev_name)
    };

    // 真实模式总是构造 provider；是否启动由配置和后台 supervisor 决定。
    #[cfg(not(feature = "easytier-native"))]
    let easytier_bin = config.daemon.resolve_easytier_bin();
    #[cfg(not(feature = "easytier-native"))]
    println!("easytier     {}", easytier_bin.display());
    #[cfg(feature = "easytier-native")]
    println!("easytier     embedded v2.7.1");
    let provider: Option<Arc<dyn EasyTierProvider>> = if args.dry_run {
        None
    } else {
        #[cfg(feature = "easytier-native")]
        {
            Some(Arc::new(NativeEasyTierProvider::new(
                tokio::runtime::Handle::current(),
            )))
        }
        #[cfg(not(feature = "easytier-native"))]
        {
            let mut subprocess = SubprocessEasyTierProvider::new(easytier_bin);
            if let Some(port) = config.daemon.easytier_socks5_port {
                subprocess =
                    subprocess.with_socks5(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
            }
            Some(Arc::new(subprocess))
        }
    };

    // 启动期拉起一次；虚拟 Socket 会在首次绑定时等待数据面就绪。
    let mut overlay_running = false;
    let mut overlay_error = None;
    if let Some(provider) = &provider {
        if config.network.enabled {
            match provider.start(&config.network.to_easytier().map_err(|e| e.to_string())?) {
                Ok(()) => overlay_running = true,
                Err(err) => {
                    eprintln!("znetd: warning: EasyTier unavailable: {err}");
                    overlay_error = Some(err.to_string());
                }
            }
        }
    }
    let overlay = if overlay_running {
        provider.clone().map(OverlaySession)
    } else {
        None
    };
    let overlay_transport = overlay.as_ref().and_then(|session| {
        session
            .0
            .data_plane()
            .map(|plane| Arc::new(OverlayTransport::new(plane)) as Arc<dyn Transport>)
    });
    let overlay_slot = Arc::new(std::sync::RwLock::new(overlay_transport));
    let runtime = Arc::new(
        Runtime::build_with_overlay_slot(
            config.clone(),
            Arc::clone(&transport),
            overlay_slot.clone(),
            direct_dns.clone(),
        )
        .map_err(|err| format!("runtime assembly failed: {err}"))?,
    );

    let dns_purge: Arc<dyn DnsCachePurge> = if args.dry_run {
        Arc::new(NoopDnsPurge)
    } else {
        Arc::new(SystemDnsCachePurge::new())
    };
    let registry = Arc::new(ConnectionRegistry::with_purge(dns_purge));
    let outbounds = config
        .outbounds()
        .map_err(|err| format!("outbounds: {err}"))?;
    let state = DaemonState::new()
        .with_overlay_slot(overlay_slot)
        .with_config_path(args.config.clone())
        .with_runtime(Arc::clone(&runtime))
        .with_registry(registry)
        .with_outbounds(outbounds)
        .with_scenes(config.scenes());
    // 首次启动默认不接管：只有配置里显式写 `auto_takeover = true`（用户上次
    // 打开过总开关）才进入接管循环，否则 daemon 停在 Paused 等用户操作。
    state.set_takeover_desired(config.daemon.auto_takeover);
    if let Some(default_exit) = config.default_exit() {
        state
            .set_exit(&default_exit)
            .map_err(|err| format!("default exit {default_exit:?}: {err}"))?;
    }
    state.update_overlay(
        overlay
            .as_ref()
            .and_then(|s| s.0.peers().ok())
            .unwrap_or_default(),
        Some(config.network.virtual_ipv4),
    );
    // 组网配置种子：`net join` 之前 supervisor 与 `status` 都以启动配置为准。
    state.set_network_config(
        config.network.network_name.clone(),
        Some(config.network.virtual_ipv4),
        config.network.peers.clone(),
        config
            .network
            .subnets
            .iter()
            .map(ToString::to_string)
            .collect(),
    );
    state.set_overlay_status(overlay_running, overlay_error);
    let state = Arc::new(state);
    let _subscription_refresh = ExitServerTask(tokio::spawn(
        znet_daemon::subscriptions::scheduled_refresh(Arc::clone(&state)),
    ));

    for group in runtime.urltest_names() {
        if let Some(view) = runtime.urltest_view(&group) {
            println!(
                "urltest      {} ({} nodes, fastest={})",
                view.name,
                view.nodes.len(),
                view.fastest.as_deref().unwrap_or("-")
            );
        }
    }
    if args.dry_run {
        return dry_run(config, runtime, state, socket, server).await;
    }
    state.set_network_reset_hook(Arc::new(|| {
        let mut runner = znet_platform::SystemRunner;
        znet_platform::emergency_reset_network(&mut runner)
    }));
    // 后台覆盖网监督：配置世代变化时热重启 EasyTier，并每 3 秒同步实时对端 / 子网。
    let supervisor = spawn_overlay_supervisor(
        Arc::clone(&state),
        provider.clone(),
        Arc::clone(&transport),
        direct_dns.clone(),
    );
    let shutdown_provider = provider;
    #[cfg(windows)]
    let backend: Arc<dyn tun_runner::PlatformBackend> =
        Arc::new(windows_mode::WindowsBackend::new());
    #[cfg(not(windows))]
    let backend: Arc<dyn tun_runner::PlatformBackend> =
        Arc::new(macos_mode::MacosBackend::new(physical_device));

    let outcome = tun_runner::real_mode(
        backend,
        os_transport,
        transport,
        runtime,
        state,
        server,
        overlay,
        direct_dns,
    )
    .await;
    supervisor.abort();
    if let Some(provider) = shutdown_provider {
        let _ = tokio::task::spawn_blocking(move || provider.stop()).await;
    }
    outcome
}

/// 后台 EasyTier 监督任务的句柄。
fn spawn_overlay_supervisor(
    state: Arc<DaemonState>,
    provider: Option<Arc<dyn EasyTierProvider>>,
    transport: Arc<dyn Transport>,
    dns: Vec<std::net::SocketAddr>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(provider) = provider else {
            return;
        };
        if let Err(err) = supervise_overlay(Arc::clone(&state), provider, transport, dns).await {
            eprintln!("znetd: warning: overlay supervisor stopped: {err}");
        }
    })
}

/// 覆盖网监督循环。
///
/// 两件事：
///
/// 1. **热重启**：盯着 [`DaemonState::overlay_generation`]，世代一变就按运行期里
///    最新的 `[network]` 重建 EasyTier 子进程——用户 `net join` 之后不再需要重启 daemon；
/// 2. **实时同步**：运行期间每 3 秒拉一次 `easytier-cli` 的对端与路由，
///    让 `status` / `net routes` 永远反映真实在线的对端与子网（对端掉线即时消失）。
async fn supervise_overlay(
    state: Arc<DaemonState>,
    provider: Arc<dyn EasyTierProvider>,
    transport: Arc<dyn Transport>,
    dns: Vec<std::net::SocketAddr>,
) -> Result<(), String> {
    let overlay_os = Arc::new(OverlayOsTransport::new());
    let mut applied = state.overlay_generation();
    let mut running = state.status().overlay_running;
    let mut applied_network = state
        .runtime()
        .map(|runtime| runtime.config().network.clone())
        .filter(|network| running && network.enabled);
    let mut live_vip = applied_network
        .as_ref()
        .and_then(|n| (!n.dhcp).then_some(n.virtual_ipv4));
    if running {
        refresh_overlay_transport(&state, &provider, &overlay_os, live_vip);
    }
    let mut exit_server = if running {
        start_exit_servers(&state, &provider, &transport, &dns, live_vip).await
    } else {
        None
    };
    let mut applied_exit_runtime = state.runtime();
    let mut applied_exit_vip = exit_server.as_ref().and(live_vip);
    let mut last_poll = std::time::Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        ticker.tick().await;
        if state.phase() == Phase::Stopping {
            break;
        }

        let generation = state.overlay_generation();
        let network = state
            .runtime()
            .map(|runtime| runtime.config().network.clone());
        if generation != applied || network != applied_network {
            applied = generation;
            applied_network = network.clone();
            stop_exit_servers(&mut exit_server).await;
            applied_exit_vip = None;
            overlay_os.update_interface(None);
            state.set_overlay_transport(None);
            if running {
                if let Err(err) = stop_overlay(&provider).await {
                    eprintln!("znetd: warning: EasyTier stop failed: {err}");
                }
                running = false;
            }
            live_vip = None;
            let Some(network) = network else {
                continue;
            };
            if !network.enabled {
                state.set_overlay_status(false, None);
                state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
                last_poll = std::time::Instant::now();
                continue;
            }
            let easytier = network.to_easytier().map_err(|err| err.to_string())?;
            match start_overlay(&provider, easytier).await {
                Ok(()) => {
                    running = true;
                    live_vip = (!network.dhcp).then_some(network.virtual_ipv4);
                    state.set_overlay_status(true, None);
                    refresh_overlay_transport(&state, &provider, &overlay_os, live_vip);
                    exit_server =
                        start_exit_servers(&state, &provider, &transport, &dns, live_vip).await;
                    applied_exit_runtime = state.runtime();
                    applied_exit_vip = exit_server.as_ref().and(live_vip);
                }
                Err(err) => {
                    // 起不来不是致命错误：控制面继续活着，用户还能改配置重试。
                    eprintln!("znetd: warning: EasyTier restart failed: {err}");
                    state.set_overlay_status(false, Some(err));
                }
            }
            last_poll = std::time::Instant::now();
            continue;
        }

        if running && !provider.is_alive() {
            eprintln!("znetd: warning: easytier-core exited unexpectedly; restarting");
            stop_exit_servers(&mut exit_server).await;
            applied_exit_vip = None;
            overlay_os.update_interface(None);
            state.set_overlay_transport(None);
            let _ = stop_overlay(&provider).await;
            running = false;
            live_vip = None;
            state.set_overlay_status(
                false,
                Some("easytier-core exited unexpectedly; restarting".into()),
            );
            // 重置 applied_network 触发下一拍按当前配置重新拉起。
            applied_network = None;
            continue;
        }

        if running {
            let current = state.runtime();
            let runtime_changed = match (&current, &applied_exit_runtime) {
                (Some(new), Some(old)) => !Arc::ptr_eq(new, old),
                (None, None) => false,
                _ => true,
            };
            let vip_changed = live_vip.is_some() && live_vip != applied_exit_vip;
            if runtime_changed || vip_changed {
                stop_exit_servers(&mut exit_server).await;
                exit_server =
                    start_exit_servers(&state, &provider, &transport, &dns, live_vip).await;
                applied_exit_runtime = current;
                applied_exit_vip = exit_server.as_ref().and(live_vip);
            }
        }

        if running && last_poll.elapsed() >= Duration::from_secs(3) {
            last_poll = std::time::Instant::now();
            match refresh_overlay_snapshot(&provider).await {
                Ok((peers, routes, node_vip)) => {
                    if let Some(vip) = node_vip {
                        live_vip = Some(vip);
                        state.set_live_virtual_ipv4(vip);
                    }
                    refresh_overlay_transport(&state, &provider, &overlay_os, live_vip);
                    state.update_overlay_snapshot(peers, routes);
                }
                // 查询失败不代表子进程已死（例如 RPC 门户刚好在重启），
                // 保留运行态等下一轮，避免把一次抖动误报成「覆盖网挂了」。
                Err(err) => eprintln!("znetd: warning: EasyTier snapshot failed: {err}"),
            }
        }
    }

    stop_exit_servers(&mut exit_server).await;
    overlay_os.update_interface(None);
    state.set_overlay_transport(None);
    stop_overlay(&provider).await?;
    state.set_overlay_status(false, None);
    Ok(())
}

fn refresh_overlay_transport(
    state: &DaemonState,
    provider: &Arc<dyn EasyTierProvider>,
    overlay_os: &Arc<OverlayOsTransport>,
    live_vip: Option<ipnet::IpNet>,
) {
    if let Some(plane) = provider.data_plane() {
        state.set_overlay_transport(Some(
            Arc::new(OverlayTransport::new(plane)) as Arc<dyn Transport>
        ));
        return;
    }
    // 双 TUN 解耦模式：把 OverlayOsTransport 强绑定到 EasyTier 原生 TUN 接口索引，
    // 未就绪或断线时传 None 触发防环路拦截。
    let binding = live_vip
        .and_then(|net| match net.addr() {
            std::net::IpAddr::V4(v4) => znet_platform::find_interface_index_by_ipv4(v4),
            std::net::IpAddr::V6(_) => None,
        })
        .map(znet_transport::InterfaceBinding::Index);
    overlay_os.update_interface(binding);
    state.set_overlay_transport(Some(Arc::clone(overlay_os) as Arc<dyn Transport>));
}

async fn stop_exit_servers(tasks: &mut Option<Vec<ExitServerTask>>) {
    if let Some(tasks) = tasks.take() {
        for task in &tasks {
            task.0.abort();
        }
        for mut task in tasks {
            let _ = (&mut task.0).await;
        }
    }
}

async fn start_exit_servers(
    state: &DaemonState,
    provider: &Arc<dyn EasyTierProvider>,
    transport: &Arc<dyn Transport>,
    dns: &[std::net::SocketAddr],
    live_vip: Option<ipnet::IpNet>,
) -> Option<Vec<ExitServerTask>> {
    let runtime = state.runtime()?;
    let network = &runtime.config().network;
    let plane = provider.data_plane();
    let vip = live_vip
        .map(|net| net.addr())
        .or_else(|| (!network.dhcp).then(|| network.virtual_ipv4.addr()))?;
    let global_acl = match runtime.config().sharing.acl.to_exit_acl() {
        Ok(acl) => Some(acl),
        Err(err) => {
            eprintln!("znetd: invalid sharing.acl, denying all shared exit peers: {err}");
            None
        }
    };
    let mut tasks = Vec::new();
    let mut exits = Vec::new();
    let mut listeners = Vec::new();
    let mut router = runtime.router().as_ref().clone();
    if network.enable_exit_node {
        let direct_name = runtime
            .config()
            .outbounds
            .iter()
            .find(|outbound| matches!(outbound, znet_daemon::config::OutboundConfig::Direct { .. }))
            .map(|outbound| outbound.name().to_owned())
            .unwrap_or_else(|| {
                router.insert(
                    "__builtin-direct",
                    znet_daemon::forward::Line::direct_with_dns_list(
                        Arc::clone(transport),
                        dns.to_vec(),
                    ),
                );
                "__builtin-direct".into()
            });
        exits.push(znet_daemon::exit_server::DiscoveredPeerExit {
            id: "default".into(),
            name: "默认直连出口".into(),
            outbound: "direct".into(),
            port: DEFAULT_PEER_EXIT_PORT,
        });
        listeners.push((
            DEFAULT_PEER_EXIT_PORT,
            direct_name,
            shared_exit_acl(global_acl.as_ref(), &[]),
        ));
    }
    let router = Arc::new(router);
    for exit in runtime
        .config()
        .daemon
        .shared_exits
        .iter()
        .filter(|exit| exit.enabled)
    {
        exits.push(znet_daemon::exit_server::DiscoveredPeerExit {
            id: exit.id.clone(),
            name: exit.name.clone(),
            outbound: exit.outbound.clone(),
            port: exit.port,
        });
        listeners.push((
            exit.port,
            exit.outbound.clone(),
            shared_exit_acl(global_acl.as_ref(), &exit.allowed_peers),
        ));
    }
    if exits.is_empty() {
        return Some(tasks);
    }
    let os_listener_transport = OsTransport::new();
    let mut bind_failed = false;
    for (port, outbound, acl) in listeners {
        let local = std::net::SocketAddr::new(vip, port);
        let listen_res = match &plane {
            Some(plane) => plane.listen_tcp(local).await.map_err(|e| e.to_string()),
            None => os_listener_transport
                .listen(znet_core::Endpoint::direct(local))
                .await
                .map_err(|e| e.to_string()),
        };
        match listen_res {
            Ok(listener) => {
                let router = Arc::clone(&router);
                tasks.push(ExitServerTask(tokio::spawn(async move {
                    if let Err(err) = znet_daemon::exit_server::serve_routed(
                        listener,
                        router,
                        outbound,
                        Arc::new(acl),
                    )
                    .await
                    {
                        eprintln!("znetd: warning: shared exit listener stopped: {err}");
                    }
                })));
            }
            Err(err) => {
                eprintln!("znetd: warning: shared exit {local} unavailable: {err}");
                bind_failed = true;
            }
        }
    }
    let disc_local = std::net::SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT);
    let disc_res = match &plane {
        Some(plane) => plane.listen_tcp(disc_local).await.map_err(|e| e.to_string()),
        None => os_listener_transport
            .listen(znet_core::Endpoint::direct(disc_local))
            .await
            .map_err(|e| e.to_string()),
    };
    match disc_res {
        Ok(listener) => {
            let hostname = network.instance_name.clone();
            tasks.push(ExitServerTask(tokio::spawn(async move {
                if let Err(err) =
                    znet_daemon::exit_server::serve_discovery(listener, hostname, exits).await
                {
                    eprintln!("znetd: warning: exit discovery stopped: {err}");
                }
            })));
        }
        Err(err) => {
            eprintln!("znetd: warning: exit discovery {disc_local} unavailable: {err}");
            bind_failed = true;
        }
    }
    // 若 EasyTier 网卡刚启动尚未配好 VIP 导致任意端口 bind 失败，中止已启动的局部任务
    // 并返回 None，让后台 supervisor 在下一轮完整重试，避免部分监听永久缺失。
    if bind_failed {
        for task in &tasks {
            task.0.abort();
        }
        return None;
    }
    Some(tasks)
}

async fn start_overlay(
    provider: &Arc<dyn EasyTierProvider>,
    config: EasyTierConfig,
) -> Result<(), String> {
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || provider.start(&config).map_err(|err| err.to_string()))
        .await
        .map_err(|err| format!("overlay start task failed: {err}"))?
}

async fn stop_overlay(provider: &Arc<dyn EasyTierProvider>) -> Result<(), String> {
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || provider.stop().map_err(|err| err.to_string()))
        .await
        .map_err(|err| format!("overlay stop task failed: {err}"))?
}

type OverlaySnapshot = (Vec<PeerInfo>, Vec<SubnetRoute>, Option<ipnet::IpNet>);

/// 拉一次实时对端、子网路由与本机 VIP（`easytier-cli` 是阻塞调用，必须挪出 async 上下文）。
async fn refresh_overlay_snapshot(
    provider: &Arc<dyn EasyTierProvider>,
) -> Result<OverlaySnapshot, String> {
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || -> Result<OverlaySnapshot, String> {
        let peers = provider.peers().map_err(|err| err.to_string())?;
        let routes = provider.subnet_routes().map_err(|err| err.to_string())?;
        let node_vip = provider
            .local_node()
            .ok()
            .flatten()
            .and_then(|node| node.vip);
        Ok((peers, routes, node_vip))
    })
    .await
    .map_err(|err| format!("overlay snapshot task failed: {err}"))?
}

struct OverlaySession(Arc<dyn EasyTierProvider>);

struct ExitServerTask(tokio::task::JoinHandle<()>);

impl Drop for ExitServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Drop for OverlaySession {
    fn drop(&mut self) {
        let _ = self.0.stop();
    }
}

/// 空跑：不建 TUN、不改路由 / DNS，只验证装配 + 提供控制面。
async fn dry_run(
    config: ZnetConfig,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    socket: PathBuf,
    server: BoundControlServer,
) -> Result<(), String> {
    // 预览接管命令（用假接口名，不执行）。
    let route_plan = RoutePlan::build(
        "utun0",
        [normalize_virtual_cidr(config.network.virtual_ipv4)],
        config.network.subnets.clone(),
        config.daemon.capture_internet,
    )
    .map_err(|err| format!("route plan: {err}"))?;
    let dns_plan = if config.dns.enabled {
        Some(
            DnsPlan::new(
                config.daemon.dns_service.clone(),
                vec![config
                    .dns
                    .listen_addr()
                    .map_err(|err| err.to_string())?
                    .ip()],
            )
            .map_err(|err| format!("dns plan: {err}"))?,
        )
    } else {
        None
    };
    let plan = TakeoverPlan::new(route_plan, dns_plan);
    println!("dry-run      {} takeover command(s)", plan.pairs().len());
    for line in plan.preview() {
        println!("  apply   {line}");
    }
    for line in plan.preview_restore() {
        println!("  restore {line}");
    }
    println!(
        "dns          fake-ip={} ttl={}s filter={} listener={}",
        config.dns.fake_ip_range,
        config.dns.ttl_secs,
        config.dns.fake_ip_filter.len(),
        config.dns.listen
    );
    println!("control      {}", socket.display());
    println!(
        "rule engine  {} scene(s)",
        runtime.rules().snapshot().groups().len()
    );

    state.set_phase(Phase::Degraded);
    eprintln!("znetd: dry-run ready (no root, no system changes); Ctrl-C to quit");
    tokio::select! {
        result = server.serve(Arc::clone(&state)) => {
            result.map_err(|err| format!("control server: {err}"))
        }
        _ = shutdown_signal() => {
            state.set_phase(Phase::Stopped);
            Ok(())
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = match signal(SignalKind::interrupt()) {
        Ok(signal) => signal,
        Err(_) => return,
    };
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(signal) => signal,
        Err(_) => {
            let _ = interrupt.recv().await;
            return;
        }
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

#[cfg(windows)]
async fn shutdown_signal() {
    if let Some(mut stop) = windows_service::subscribe() {
        if *stop.borrow() {
            return;
        }
        let _ = stop.changed().await;
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn default_log_path(config_path: &std::path::Path, service: bool) -> PathBuf {
    #[cfg(target_os = "macos")]
    if service {
        return PathBuf::from("/Library/Logs/z-net/znetd.log");
    }
    #[cfg(not(target_os = "macos"))]
    let _ = service;
    config_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join("znetd.log"))
        .unwrap_or_else(|| std::env::temp_dir().join("znetd.log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_exit_inherits_or_overrides_global_peer_policy() {
        let local = IpAddr::from([127, 0, 0, 1]);
        let global_peer = IpAddr::from([10, 144, 0, 7]);
        let exit_peer = IpAddr::from([10, 144, 0, 8]);

        let default = znet_daemon::config::ExitAclConfig::default();
        let default_acl = default.to_exit_acl().unwrap();
        assert!(!shared_exit_acl(Some(&default_acl), &[]).allows_ip(global_peer));

        for allow_any in [false, true] {
            let global = znet_daemon::config::ExitAclConfig {
                allow_any,
                peers: vec![global_peer.to_string()],
                username: Some("peer".into()),
                password: Some("secret".into()),
                ..default.clone()
            }
            .to_exit_acl()
            .unwrap();
            let inherited = shared_exit_acl(Some(&global), &[]);
            assert_eq!(inherited, global);
            assert!(inherited.allows_ip(global_peer));
            assert_eq!(inherited.allows_ip(exit_peer), allow_any);

            let overridden = shared_exit_acl(Some(&global), &[exit_peer]);
            assert!(overridden.allows_ip(exit_peer));
            assert!(!overridden.allows_ip(global_peer));
            assert!(!overridden.allows_ip(local));
            assert_eq!(overridden.credential(), global.credential());
        }
        assert_eq!(shared_exit_acl(None, &[]), ExitAcl::deny_all());
        assert_eq!(shared_exit_acl(None, &[exit_peer]), ExitAcl::deny_all());
    }

    #[test]
    fn parses_config_and_dry_run() {
        let args = parse_args(["--config", "/tmp/znet.toml", "--dry-run"])
            .unwrap()
            .expect("not help");
        assert_eq!(args.config, PathBuf::from("/tmp/znet.toml"));
        assert!(args.dry_run);
        assert!(args.socket.is_none());
    }

    #[test]
    fn socket_flag_is_accepted_anywhere() {
        let args = parse_args(["--socket", "/tmp/x.sock", "--config", "/tmp/z.toml"])
            .unwrap()
            .unwrap();
        assert_eq!(args.socket, Some(PathBuf::from("/tmp/x.sock")));
    }

    #[test]
    fn service_flag_is_accepted() {
        let args = parse_args(["--service", "--config", "/tmp/z.toml"])
            .unwrap()
            .unwrap();
        assert!(args.service);
    }

    #[test]
    fn help_and_missing_config() {
        assert!(parse_args(["--help"]).unwrap().is_none());
        assert!(parse_args(["--dry-run"]).unwrap_err().contains("--config"));
        assert!(parse_args(["--nope"]).unwrap_err().contains("unknown"));
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_session_starts_and_reaps_core() {
        use std::os::unix::fs::PermissionsExt;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let path =
            std::env::temp_dir().join(format!("znetd-fake-core-{}-{port}", std::process::id()));
        std::fs::write(&path, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let provider = Arc::new(SubprocessEasyTierProvider::new(&path));
        let config = znet_daemon::config::NetworkConfig {
            listeners: vec!["tcp://127.0.0.1:11010".into()],
            rpc_portal: format!("127.0.0.1:{port}"),
            ..znet_daemon::config::NetworkConfig::default()
        };
        provider.start(&config.to_easytier().unwrap()).unwrap();
        assert!(provider.is_running());
        let session = OverlaySession(Arc::clone(&provider) as Arc<dyn EasyTierProvider>);
        drop(session);
        assert!(!provider.is_running());
        std::fs::remove_file(path).unwrap();
    }
}
