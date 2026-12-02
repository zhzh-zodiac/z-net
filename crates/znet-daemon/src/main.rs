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

use std::path::PathBuf;
use std::sync::Arc;
#[cfg(windows)]
mod windows_mode;
#[cfg(windows)]
mod windows_service;
use std::time::Duration;

use znet_core::{Endpoint, DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT};
#[cfg(not(windows))]
use znet_daemon::bypass::BypassList;
use znet_daemon::config::ZnetConfig;
use znet_daemon::conns::{ConnectionRegistry, DnsCachePurge};
#[cfg(not(windows))]
use znet_daemon::dispatch::{Dispatcher, Egress};
#[cfg(not(windows))]
use znet_daemon::forward::{Line, LineRouter};
use znet_daemon::forward::{TcpRelay, UdpRelay};
#[cfg(not(windows))]
use znet_daemon::packet;
use znet_daemon::pipeline::DnsAction;
use znet_daemon::runtime::Runtime;
use znet_daemon::state::normalize_virtual_cidr;
use znet_daemon::{ControlServer, DaemonState, Phase};
#[cfg(feature = "easytier-native")]
use znet_overlay::NativeEasyTierProvider;
#[cfg(not(feature = "easytier-native"))]
use znet_overlay::SubprocessEasyTierProvider;
#[cfg(all(test, unix, feature = "easytier-native"))]
use znet_overlay::SubprocessEasyTierProvider;
use znet_overlay::{EasyTierConfig, EasyTierProvider, OverlayTransport, PeerInfo, SubnetRoute};
use znet_platform::{DnsPlan, RoutePlan, SystemRunner, TakeoverPlan};
#[cfg(not(windows))]
use znet_platform::{TunDevice, FRAME_HEADER_LEN, MAX_PACKET_LEN};
use znet_stack::parse_udp;
#[cfg(not(windows))]
use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram};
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
    let config = ZnetConfig::load_validated(&args.config)
        .map_err(|err| format!("config {}: {err}", args.config.display()))?;

    println!("config       {}", args.config.display());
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

    #[cfg(windows)]
    let (transport, direct_dns): (Arc<dyn Transport>, Vec<std::net::SocketAddr>) = if args.dry_run {
        (Arc::new(OsTransport::new()), Vec::new())
    } else {
        let source = Arc::new(znet_platform::windows::SystemInterfaceSource);
        let monitor = znet_platform::windows::WindowsNetworkMonitor::new(source);
        use znet_platform::NetworkMonitor;
        let interface = monitor
            .probe()
            .map_err(|e| format!("physical interface: {e}"))?
            .ok_or("no physical default IPv4 interface found")?;
        let index =
            std::num::NonZeroU32::new(interface.index).ok_or("physical interface index is zero")?;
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
        (Arc::new(OsTransport::with_interface_index(index)), dns)
    };
    #[cfg(not(windows))]
    let (transport, direct_dns): (Arc<dyn Transport>, Vec<std::net::SocketAddr>) =
        (Arc::new(OsTransport::new()), Vec::new());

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
        if config.network.enabled && !config.network.peers.is_empty() {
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
    let overlay_transport = overlay
        .as_ref()
        .map(|session| {
            OverlayTransport::from_provider(session.0.as_ref())
                .map(|t| Arc::new(t) as Arc<dyn Transport>)
        })
        .transpose()
        .map_err(|e| e.to_string())?;
    let runtime = Arc::new(
        Runtime::build_with_overlay_and_dns(
            config.clone(),
            Arc::clone(&transport),
            overlay_transport,
            direct_dns.clone(),
        )
        .map_err(|err| format!("runtime assembly failed: {err}"))?,
    );

    let socket = args
        .socket
        .clone()
        .or_else(|| config.daemon.socket.clone())
        .unwrap_or_else(znet_daemon::default_socket_path);

    let registry = Arc::new(ConnectionRegistry::with_purge(
        Arc::clone(runtime.dns()) as Arc<dyn DnsCachePurge>
    ));
    let outbounds = config
        .outbounds()
        .map_err(|err| format!("outbounds: {err}"))?;
    let state = DaemonState::new()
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
    if let Some(plan) = runtime.sharing() {
        println!("sharing      vip={} ports={:?}", plan.vip(), plan.ports());
    }

    if args.dry_run {
        return dry_run(config, runtime, state, socket, args.service).await;
    }
    // 后台覆盖网监督：配置世代变化时热重启 EasyTier，并每 3 秒同步实时对端 / 子网。
    let supervisor = spawn_overlay_supervisor(
        Arc::clone(&state),
        provider.clone(),
        Arc::clone(&transport),
        direct_dns.clone(),
    );
    let shutdown_provider = provider;
    #[cfg(windows)]
    let outcome = windows_mode::real_mode(
        config, transport, runtime, state, socket, overlay, direct_dns,
    )
    .await;
    #[cfg(not(windows))]
    let outcome = real_mode(
        config,
        transport,
        runtime,
        state,
        socket,
        overlay,
        args.service,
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
    // 启动期已经按配置同步拉起过（见 `run`），这里把当前世代视为「已应用」。
    let mut applied = state.overlay_generation();
    let mut running = state.status().overlay_running;
    let mut applied_network = state
        .runtime()
        .map(|runtime| runtime.config().network.clone())
        .filter(|network| running && network.enabled);
    if running {
        refresh_overlay_transport(&state, &provider);
    }
    let mut exit_server = if running {
        start_exit_servers(&state, &provider, &transport, &dns).await
    } else {
        None
    };
    let mut applied_exit_runtime = state.runtime();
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
            state.set_overlay_transport(None);
            if running {
                if let Err(err) = stop_overlay(&provider).await {
                    eprintln!("znetd: warning: EasyTier stop failed: {err}");
                }
                running = false;
            }
            let Some(network) = network else {
                continue;
            };
            if !network.enabled {
                state.set_overlay_status(false, None);
                state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
                last_poll = std::time::Instant::now();
                continue;
            }
            if network.peers.is_empty() {
                // 没有静态对端：干净的「未加入」状态，等下一次 `net join`。
                state.set_overlay_status(false, None);
                state.update_overlay_snapshot(Vec::new(), Vec::new());
                last_poll = std::time::Instant::now();
                continue;
            }
            let easytier = network.to_easytier().map_err(|err| err.to_string())?;
            match start_overlay(&provider, easytier).await {
                Ok(()) => {
                    running = true;
                    state.set_overlay_status(true, None);
                    refresh_overlay_transport(&state, &provider);
                    exit_server = start_exit_servers(&state, &provider, &transport, &dns).await;
                    applied_exit_runtime = state.runtime();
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

        if running {
            let current = state.runtime();
            let changed = match (&current, &applied_exit_runtime) {
                (Some(new), Some(old)) => !Arc::ptr_eq(new, old),
                (None, None) => false,
                _ => true,
            };
            if changed {
                stop_exit_servers(&mut exit_server).await;
                exit_server = start_exit_servers(&state, &provider, &transport, &dns).await;
                applied_exit_runtime = current;
            }
        }

        if running && last_poll.elapsed() >= Duration::from_secs(3) {
            last_poll = std::time::Instant::now();
            match refresh_overlay_snapshot(&provider).await {
                Ok((peers, routes)) => state.update_overlay_snapshot(peers, routes),
                // 查询失败不代表子进程已死（例如 RPC 门户刚好在重启），
                // 保留运行态等下一轮，避免把一次抖动误报成「覆盖网挂了」。
                Err(err) => eprintln!("znetd: warning: EasyTier snapshot failed: {err}"),
            }
        }
    }

    stop_exit_servers(&mut exit_server).await;
    state.set_overlay_transport(None);
    stop_overlay(&provider).await?;
    state.set_overlay_status(false, None);
    Ok(())
}

fn refresh_overlay_transport(state: &DaemonState, provider: &Arc<dyn EasyTierProvider>) {
    state.set_overlay_transport(
        provider
            .data_plane()
            .map(|plane| Arc::new(OverlayTransport::new(plane)) as Arc<dyn Transport>),
    );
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
) -> Option<Vec<ExitServerTask>> {
    let runtime = state.runtime()?;
    let network = &runtime.config().network;
    let plane = provider.data_plane()?;
    let vip = network.virtual_ipv4.addr();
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
        listeners.push((DEFAULT_PEER_EXIT_PORT, direct_name, Vec::new()));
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
        listeners.push((exit.port, exit.outbound.clone(), exit.allowed_peers.clone()));
    }
    if exits.is_empty() {
        return Some(tasks);
    }
    for (port, outbound, allowed) in listeners {
        let local = std::net::SocketAddr::new(vip, port);
        match plane.listen_tcp(local).await {
            Ok(listener) => {
                let router = Arc::clone(&router);
                tasks.push(ExitServerTask(tokio::spawn(async move {
                    if let Err(err) =
                        znet_daemon::exit_server::serve_routed(listener, router, outbound, allowed)
                            .await
                    {
                        eprintln!("znetd: warning: shared exit listener stopped: {err}");
                    }
                })));
            }
            Err(err) => eprintln!("znetd: warning: shared exit {port} unavailable: {err}"),
        }
    }
    match plane
        .listen_tcp(std::net::SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT))
        .await
    {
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
        Err(err) => eprintln!("znetd: warning: exit discovery unavailable: {err}"),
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

type OverlaySnapshot = (Vec<PeerInfo>, Vec<SubnetRoute>);

/// 拉一次实时对端与子网路由（`easytier-cli` 是阻塞调用，必须挪出 async 上下文）。
async fn refresh_overlay_snapshot(
    provider: &Arc<dyn EasyTierProvider>,
) -> Result<OverlaySnapshot, String> {
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || -> Result<OverlaySnapshot, String> {
        let peers = provider.peers().map_err(|err| err.to_string())?;
        let routes = provider.subnet_routes().map_err(|err| err.to_string())?;
        Ok((peers, routes))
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

/// Adapt the NAT's direct-address UDP contract to EasyTier's SOCKS5 data plane.
#[cfg(not(windows))]
struct OverlayNatTransport(Arc<dyn znet_overlay::OverlayDataPlane>);

#[cfg(not(windows))]
impl Transport for OverlayNatTransport {
    fn name(&self) -> &str {
        "overlay-nat"
    }
    fn dial(&self, _: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamConn>> {
        Box::pin(async {
            Err(znet_core::NetError::Unsupported(
                "TCP not supported by UDP adapter".into(),
            ))
        })
    }
    fn listen(&self, _: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamAcceptor>> {
        Box::pin(async {
            Err(znet_core::NetError::Unsupported(
                "listen not supported by UDP adapter".into(),
            ))
        })
    }
    fn bind_udp(&self, endpoint: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxDatagram>> {
        Box::pin(async move {
            let Endpoint::Direct { addr } = endpoint else {
                return Err(znet_core::NetError::InvalidEndpoint(
                    "UDP NAT expects direct local endpoint".into(),
                ));
            };
            let socket = self
                .0
                .bind_udp(addr)
                .await
                .map_err(znet_core::NetError::Io)?;
            Ok(Box::new(OverlayNatDatagram(socket)) as BoxDatagram)
        })
    }
}

#[cfg(not(windows))]
struct OverlayNatDatagram(BoxDatagram);
#[cfg(not(windows))]
impl Datagram for OverlayNatDatagram {
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        dst: Endpoint,
    ) -> BoxFuture<'a, std::io::Result<usize>> {
        let endpoint = match dst {
            Endpoint::Direct { addr } => Endpoint::overlay(addr.ip(), addr.port()),
            other => other,
        };
        self.0.send_to(buf, endpoint)
    }
    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, std::io::Result<(usize, Endpoint)>> {
        self.0.recv_from(buf)
    }
    fn local_endpoint(&self) -> Option<Endpoint> {
        self.0.local_endpoint()
    }
}

/// 空跑：不建 TUN、不改路由 / DNS，只验证装配 + 提供控制面。
async fn dry_run(
    config: ZnetConfig,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    socket: PathBuf,
    service: bool,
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
    let server = ControlServer::new(&socket).allow_non_root(service);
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

/// 真实模式：打开 utun、下发路由 / DNS、跑数据面；退出前逆序回滚。
#[cfg(not(windows))]
async fn real_mode(
    config: ZnetConfig,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    socket: PathBuf,
    overlay: Option<OverlaySession>,
    service: bool,
) -> Result<(), String> {
    if !znet_platform::tun_available() {
        return Err("real TUN is not available on this platform; use --dry-run".into());
    }

    let tun =
        Arc::new(TunDevice::open(None).map_err(|err| format!("open utun (need root): {err}"))?);
    state.set_tun(tun.name());
    state.set_phase(Phase::Starting);
    println!("tun          {}", tun.name());

    let route_plan = RoutePlan::build(
        tun.name(),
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
    let mut runner = SystemRunner;
    let server = ControlServer::new(&socket).allow_non_root(service);
    let server_state = Arc::clone(&state);
    let server_task = tokio::spawn(async move { server.serve(server_state).await });
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(256);
    let reader = Arc::clone(&tun);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PACKET_LEN];
        loop {
            match reader.read_frame(&mut buf) {
                Ok((_, len)) => {
                    if tx
                        .blocking_send(Ok(buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(err.to_string()));
                    break;
                }
            }
        }
    });
    let mut outcome = Ok(());
    while state.phase() != Phase::Stopping {
        if !state.takeover_desired() {
            state.set_phase(Phase::Paused);
            tokio::select! {
                _ = shutdown_signal() => state.set_phase(Phase::Stopping),
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
            continue;
        }
        let mut takeover = match plan.apply(&mut runner) {
            Ok(takeover) => takeover,
            Err(err) => {
                outcome = Err(format!("system takeover failed: {err}"));
                break;
            }
        };
        state.set_phase(Phase::Running);
        println!("takeover     {} command(s) applied", plan.pairs().len());
        let cycle = data_loop(
            &config,
            Arc::clone(&transport),
            Arc::clone(&runtime),
            Arc::clone(&state),
            &tun,
            overlay.as_ref(),
            &mut rx,
        )
        .await;
        let restore = takeover
            .restore(&mut runner)
            .map_err(|err| format!("system restore failed: {err}"));
        if let Err(err) = cycle {
            outcome = Err(err);
            break;
        }
        if let Err(err) = restore {
            outcome = Err(err);
            break;
        }
    }
    server_task.abort();
    state.set_phase(Phase::Stopped);
    drop(overlay);
    outcome
}

#[cfg(not(windows))]
async fn data_loop(
    config: &ZnetConfig,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    tun: &Arc<TunDevice>,
    overlay: Option<&OverlaySession>,
    rx: &mut tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
) -> Result<(), String> {
    let mut bypass = BypassList::new();
    for cidr in config.bypass.effective_cidrs() {
        bypass = bypass.with_custom(&cidr.to_string());
    }
    let mut tcp = TcpRelay::new(Arc::clone(runtime.router()), Arc::clone(state.registry()))
        .with_scene_router(Arc::new(runtime.scene_router()));
    let mut overlay_router = LineRouter::new();
    let overlay_transport: Arc<dyn Transport> = match overlay {
        Some(session) => Arc::new(
            OverlayTransport::from_provider(session.0.as_ref()).map_err(|e| e.to_string())?,
        ),
        None => Arc::clone(&transport),
    };
    overlay_router.insert("overlay", Line::overlay_direct(overlay_transport));
    overlay_router.set_default("overlay");
    let mut overlay_tcp = TcpRelay::new(Arc::new(overlay_router), Arc::clone(state.registry()));
    let mut udp = UdpRelay::new(Arc::clone(&transport));
    let mut overlay_udp = overlay
        .and_then(|session| session.0.data_plane())
        .map(|plane| UdpRelay::new(Arc::new(OverlayNatTransport(plane))));
    let mut dns = runtime.dns_interceptor();
    let mut scene_router = runtime.scene_router();
    let mut active_epoch = state.epoch();
    let mut capture_internet = config.daemon.capture_internet;

    let mut tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            _ = shutdown_signal() => { state.set_phase(Phase::Stopping); return Ok(()); },
            _ = tick.tick() => {
                if state.phase() == Phase::Stopping || !state.takeover_desired() { return Ok(()); }
                if state.epoch() != active_epoch {
                    if let Some(current) = state.runtime() {
                        // 只换选路，不重建 relay：重建会丢掉存量会话与 smoltcp 状态。
                        tcp.update_routing(
                            Arc::clone(current.router()),
                            Arc::new(current.scene_router()),
                        );
                        dns = current.dns_interceptor();
                        scene_router = current.scene_router();
                        bypass = BypassList::new();
                        for cidr in current.config().bypass.effective_cidrs() {
                            bypass = bypass.with_custom(&cidr.to_string());
                        }
                        capture_internet = current.config().daemon.capture_internet;
                    }
                    active_epoch = state.epoch();
                }
                let now = znet_daemon::pipeline::now_millis();
                for packet in tcp.pump(now).await.map_err(|err| err.to_string())? {
                    tun.write_packet(&packet).map_err(|err| err.to_string())?;
                }
                for packet in overlay_tcp.pump(now).await.map_err(|err| err.to_string())? {
                    tun.write_packet(&packet).map_err(|err| err.to_string())?;
                }
                udp.purge_idle(now);
                if let Some(relay) = &mut overlay_udp { relay.purge_idle(now); }
            }
            frame = rx.recv() => {
                let Some(frame) = frame else {
                    return Err("tun reader stopped".into());
                };
                let packet = frame?;
                let now = znet_daemon::pipeline::now_millis();

                // 1) 内置 DNS 优先：UDP:53 直接应答，不进 NAT。
                if let DnsAction::Respond(reply) = dns.handle(&packet, now) {
                    tun.write_packet(&reply).map_err(|err| err.to_string())?;
                    continue;
                }

                // 2) 分流：覆盖网方向当前未接入，如实计数丢弃。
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
                let dispatcher = Dispatcher::new(state.overlay_routes(), capture_internet).with_default_bypass().with_bypass_list(bypass.clone());
                match dispatcher.decide(dst) {
                    Egress::Overlay => {
                        if let Ok(datagram) = parse_udp(&packet) {
                            if let Some(relay) = &mut overlay_udp {
                                relay.outbound(&datagram, now).await.map_err(|e| e.to_string())?;
                                let key = znet_stack::UdpKey::new(datagram.src, datagram.dst);
                                if let Ok(reply) = relay.inbound(key, now).await { tun.write_packet(&reply).map_err(|e| e.to_string())?; }
                            }
                        } else {
                            for packet in overlay_tcp.on_packet(packet, now).await.map_err(|err| err.to_string())? {
                                tun.write_packet(&packet).map_err(|err| err.to_string())?;
                            }
                        }
                    }
                    Egress::Stack => {
                        if let Ok(datagram) = parse_udp(&packet) {
                            // 让规则引擎有机会为 UDP 流量选线路（诊断 / 未来 UoT）。
                            let _ = scene_router.decide(
                                &znet_core::Target::Ip(datagram.dst),
                                datagram.src,
                                datagram.dst,
                                znet_platform::SocketProto::Udp,
                            );
            let _ = udp.outbound(&datagram, now).await;
                            let key = znet_stack::UdpKey::new(datagram.src, datagram.dst);
                            if let Ok(reply) = udp.inbound(key, now).await {
                                tun.write_packet(&reply).map_err(|err| err.to_string())?;
                            }
                        } else {
                            for packet in tcp
                                .on_packet(packet, now)
                                .await
                                .map_err(|err| err.to_string())?
                            {
                                tun.write_packet(&packet).map_err(|err| err.to_string())?;
                            }
                        }
                    }
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let provider = Arc::new(
            SubprocessEasyTierProvider::new(&path)
                .with_socks5(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
        );
        let config = znet_daemon::config::NetworkConfig {
            listeners: vec!["tcp://127.0.0.1:11010".into()],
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
