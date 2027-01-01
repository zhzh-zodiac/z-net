//! `znetd` —— z-net 常驻守护进程入口。
//!
//! 用法：
//!
//! ```text
//! znetd --config <path> [--dry-run] [--service] [--socket <path>] [--web-listen <addr>]
//! ```
//!
//! - **默认（真实模式）**：桌面端采用双 TUN 解耦架构（托管带物理出口约束的 `easytier-core` 原生 TUN +
//!   `z-net` 代理 TUN），下发路由与 DNS 并在收到 `SIGINT` / `SIGTERM` 时**逆序回滚**
//!   （`Takeover::restore`）；Linux 无头模式仅托管 `easytier-core`、运行共享出口与监控。
//! - **`--dry-run`**：不需要 root、不碰系统状态；完整跑一遍配置校验与运行期装配，
//!   打开本地控制面供 `znet-cli` 查询、测速与热重载。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
#[cfg(not(any(windows, target_os = "macos")))]
mod linux_mode;
#[cfg(target_os = "macos")]
mod macos_mode;
#[cfg(any(windows, target_os = "macos"))]
mod recovery;
mod tun_common;
mod tun_runner;
mod underlay;
#[cfg(windows)]
mod windows_mode;
#[cfg(windows)]
mod windows_service;
use std::time::Duration;

use tokio::sync::Notify;
use znet_core::{DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT, DEFAULT_SPEEDTEST_PORT};
use znet_daemon::config::ZnetConfig;
use znet_daemon::conns::{ConnectionRegistry, DnsCachePurge, NoopDnsPurge, SystemDnsCachePurge};
use znet_daemon::exit_server::{
    shared_exit_acl, AdvertisedExit, DiscoveredPeerExit, ExitRouter, SharedRouter, UdpRelay,
};
use znet_daemon::forward::TcpRelay;
use znet_daemon::logging;
use znet_daemon::pipeline::DnsAction;
use znet_daemon::runtime::Runtime;
use znet_daemon::server::BoundControlServer;
use znet_daemon::state::{normalize_virtual_cidr, SharedExitRuntimeStatus};
use znet_daemon::{ControlServer, DaemonState, Phase};
use znet_overlay::{
    EasyTierConfig, EasyTierProvider, OverlayOsTransport, OverlayTransport, PeerInfo, SubnetRoute,
    SubprocessEasyTierProvider,
};
use znet_platform::{DnsPlan, RoutePlan, TakeoverPlan};
use znet_transport::{BoxStreamAcceptor, OsTransport, Transport};

const USAGE: &str = "\
znetd - z-net 常驻守护进程

用法:
  znetd --config <path> [--dry-run] [--service] [--socket <path>] [--web-listen <addr>]

选项:
  --config <path>      配置文件名（TOML）
  --dry-run            只做配置校验与运行期装配，不需要 root，不改系统路由 / DNS
  --service            作为系统服务运行
  --socket <path>      覆盖本地控制地址（Unix socket 或 tcp://127.0.0.1:port）
  --check-config <path>  只读校验配置并返回版本和升级摘要
  --recover-network     独占恢复已确认归属的桌面网络改动
  --web-listen <addr>  开启内嵌只读 Web 监控面板（例如 127.0.0.1:17780 或 EasyTier 虚拟 IP）
  -h, --help           显示本帮助
";

/// 解析后的命令行参数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    config: PathBuf,
    dry_run: bool,
    service: bool,
    socket: Option<PathBuf>,
    web_listen: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionMode {
    DryRun,
    User,
    Privileged,
}

impl ExecutionMode {
    fn detect(args: &Args) -> Self {
        #[cfg(unix)]
        let privileged = args.service || nix::unistd::geteuid().is_root();
        #[cfg(not(unix))]
        let privileged = args.service;
        if args.dry_run {
            Self::DryRun
        } else if privileged {
            Self::Privileged
        } else {
            Self::User
        }
    }

    fn easytier_bin(self, config: &ZnetConfig) -> Result<PathBuf, String> {
        match self {
            Self::Privileged => {
                let exe = std::env::current_exe()
                    .map_err(|error| format!("resolve service executable: {error}"))?;
                Ok(exe.with_file_name(format!(
                    "{}{}",
                    znet_daemon::config::EASYTIER_CORE_NAME,
                    std::env::consts::EXE_SUFFIX
                )))
            }
            Self::User | Self::DryRun => Ok(config.daemon.resolve_easytier_bin()),
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!(
            "znetd {} ({}, {})",
            znet_updater::VERSION,
            znet_updater::GIT_SHA,
            znet_updater::BUILD_TARGET
        );
        return;
    }
    if std::env::args().len() == 2
        && std::env::args().nth(1).as_deref() == Some("--print-service-installer")
    {
        #[cfg(target_os = "macos")]
        print!(
            "{}",
            include_str!("../../../scripts/install-macos-helper.sh")
        );
        #[cfg(windows)]
        print!(
            "{}",
            include_str!("../../../scripts/install-windows-service.ps1")
        );
        #[cfg(not(any(windows, target_os = "macos")))]
        std::process::exit(2);
        #[cfg(any(windows, target_os = "macos"))]
        return;
    }
    #[cfg(any(target_os = "macos", windows))]
    if std::env::args().len() == 3
        && matches!(
            std::env::args().nth(1).as_deref(),
            Some("--record-service-stop" | "--retire-service")
        )
    {
        let args: Vec<_> = std::env::args().collect();
        let result = if args[1] == "--record-service-stop" {
            znet_daemon::handoff::record_service_stop(std::path::Path::new(&args[2]))
                .map(|pending| println!("{}", if pending { "pending" } else { "idle" }))
                .map_err(|e| e.to_string())
        } else {
            recover_offline(Some((&args[1], &args[2], "")))
        };
        if let Err(err) = result {
            eprintln!("znetd: {err}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(any(target_os = "macos", windows))]
    if std::env::args().len() == 4
        && matches!(
            std::env::args().nth(1).as_deref(),
            Some(
                "--stage-service"
                    | "--verify-service"
                    | "--rollback-service"
                    | "--service-receipt"
                    | "--end-rollback"
            )
        )
    {
        let args: Vec<_> = std::env::args().collect();
        if args[1] == "--service-receipt" {
            match znet_daemon::handoff::service_committed(std::path::Path::new(&args[2]), &args[3])
            {
                Ok(true) => return,
                Ok(false) => std::process::exit(1),
                Err(e) => {
                    eprintln!("Cannot read service receipt: {e}");
                    std::process::exit(2);
                }
            }
        }
        // The restored process is already running when rollback is acknowledged.
        if args[1] == "--end-rollback" {
            if let Err(e) =
                znet_daemon::handoff::end_rollback(std::path::Path::new(&args[2]), &args[3])
            {
                eprintln!("znetd: {e}");
                std::process::exit(1);
            }
            return;
        }
        if let Err(err) = recover_offline(Some((&args[1], &args[2], &args[3]))) {
            eprintln!("znetd: {err}");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().len() == 3 && std::env::args().nth(1).as_deref() == Some("--check-config") {
        let path = PathBuf::from(std::env::args_os().nth(2).unwrap());
        match znet_daemon::handoff::check_file(&path) {
            Ok(data) => println!("{data}"),
            Err(_) => {
                eprintln!("znetd: configuration preflight failed");
                std::process::exit(1);
            }
        }
        return;
    }
    #[cfg(any(target_os = "macos", windows))]
    if std::env::args().len() == 2
        && std::env::args().nth(1).is_some_and(|v| {
            v == "--recover-network" || (cfg!(target_os = "macos") && v == "--restore-macos-dns")
        })
    {
        if let Err(err) = recover_offline(None) {
            eprintln!("znetd: {err}");
            std::process::exit(1);
        }
        return;
    }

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

#[cfg(any(target_os = "macos", windows))]
fn recover_offline(operation: Option<(&str, &str, &str)>) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let _owner = znet_daemon::server::exclusive_file_lock(std::path::Path::new(
        "/var/run/znetd.instance.lock",
    ))
    .map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let _owner = znet_platform::windows::daemon_instance().map_err(|e| e.to_string())?;
    recovery::recover()?;
    #[cfg(target_os = "macos")]
    znet_platform::macos::reset::restore_and_verify_dns()?;
    if let Some((action, path, id)) = operation {
        znet_daemon::handoff::offline_service(std::path::Path::new(path), id, action)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn run_with_runtime(args: Args) -> Result<(), String> {
    // Keep the machine-wide lease until runtime teardown and log drain finish.
    // A custom control endpoint must not create a second network owner.
    #[cfg(target_os = "macos")]
    let _instance = if !args.dry_run {
        Some(
            znet_daemon::server::exclusive_file_lock(std::path::Path::new(
                "/var/run/znetd.instance.lock",
            ))
            .map_err(|e| format!("cannot acquire znetd instance lock: {e}"))?,
        )
    } else {
        None
    };
    #[cfg(windows)]
    let _instance = if !args.dry_run {
        Some(
            znet_platform::windows::daemon_instance()
                .map_err(|e| format!("cannot acquire znetd instance lock: {e}"))?,
        )
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("cannot create tokio runtime: {err}"))?;
    let result = runtime.block_on(run(args));
    runtime.shutdown_timeout(Duration::from_secs(1));
    if !znet_daemon::logging::flush(Duration::from_secs(2)) {
        eprintln!("znetd: log writer drain timed out");
    }
    result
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
    let mut web_listen = None;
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
            "--web-listen" => {
                let value = args.get(index + 1).ok_or_else(|| {
                    "--web-listen requires an address like 127.0.0.1:17780".to_owned()
                })?;
                web_listen = Some(value.clone());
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
        web_listen,
    }))
}

async fn run(args: Args) -> Result<(), String> {
    // Already holding the machine lease. Recovery must work with damaged TOML or a missing driver.
    #[cfg(any(windows, target_os = "macos"))]
    let recovery_error = if args.dry_run {
        None
    } else {
        recovery::recover().err()
    };
    let (config, converted_from_gbk) =
        ZnetConfig::load_validated_and_normalize_encoding(&args.config)
            .map_err(|err| format!("config {}: {err}", args.config.display()))?;

    let log_path = default_log_path(&args.config, args.service);
    znet_daemon::logging::init(config.daemon.debug_logging, Some(log_path.clone()));

    #[cfg(any(windows, target_os = "macos"))]
    if let Err(err) = znet_daemon::sync::reconcile(&args.config) {
        znet_daemon::logging::warn("sync", format!("无法核对上次同步记录，保留当前文件：{err}"));
    }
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
        if config.daemon.debug_logging {
            "on"
        } else {
            "off"
        },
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

    let control = ControlServer::new(&socket);
    #[cfg(unix)]
    let control = if nix::unistd::geteuid().is_root() {
        match std::env::var("ZNET_CONTROL_UID").or_else(|_| std::env::var("SUDO_UID")) {
            Ok(uid) => control.authorized_uid(uid.parse().map_err(|_| "invalid control UID")?),
            Err(_) => control,
        }
    } else {
        control
    };
    let server = control
        .bind()
        .await
        .map_err(|e| format!("bind control endpoint {}: {e}", socket.display()))?;

    #[cfg(windows)]
    let (os_transport, transport, physical_dns): (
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
                        "physical dns {}",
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
                    (os, t, Vec::new())
                }
            }
            Ok(None) => {
                eprintln!("znetd: warning: no physical default IPv4 interface found at startup; will re-probe on takeover");
                let os = Arc::new(OsTransport::new());
                let t: Arc<dyn Transport> = os.clone();
                (os, t, Vec::new())
            }
            Err(err) => {
                eprintln!("znetd: warning: physical interface probe failed at startup: {err}");
                let os = Arc::new(OsTransport::new());
                let t: Arc<dyn Transport> = os.clone();
                (os, t, Vec::new())
            }
        }
    };
    #[cfg(target_os = "macos")]
    let (os_transport, transport, physical_dns, physical_device): (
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
            "physical dns {}",
            dns.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" -> ")
        );
        let t: Arc<dyn Transport> = os.clone();
        (os, t, dns, dev_name)
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let (os_transport, transport, physical_dns, physical_device): (
        Arc<OsTransport>,
        Arc<dyn Transport>,
        Vec<std::net::SocketAddr>,
        Option<String>,
    ) = if args.dry_run {
        let os = Arc::new(OsTransport::new());
        let t: Arc<dyn Transport> = os.clone();
        (os, t, Vec::new(), None)
    } else {
        let endpoint = linux_mode::probe_physical_endpoint();
        let dev_name = endpoint.as_ref().map(|ep| {
            println!(
                "physical     {} (index {})",
                ep.name,
                ep.index.map(|i| i.get()).unwrap_or(0)
            );
            ep.name.clone()
        });
        let dns = endpoint
            .map(|ep| ep.dns_upstreams)
            .unwrap_or_else(linux_mode::physical_dns_upstreams);
        if !dns.is_empty() {
            println!(
                "physical dns {}",
                dns.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" -> ")
            );
        }
        // Linux 无头模式不接管本机默认路由，OsTransport 不强绑物理接口以兼容多网卡/策略路由。
        let os = Arc::new(OsTransport::new());
        let t: Arc<dyn Transport> = os.clone();
        (os, t, dns, dev_name)
    };

    // 真实模式总是构造托管子进程 provider；是否启动由配置和后台 supervisor 决定。
    let mode = ExecutionMode::detect(&args);
    let easytier_bin = mode.easytier_bin(&config)?;
    println!("easytier     {}", easytier_bin.display());
    let supervisor_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let provider: Option<Arc<dyn EasyTierProvider>> = if mode == ExecutionMode::DryRun {
        None
    } else {
        let token_env = config.daemon.remote_control.env_var_name();
        let cli = znet_overlay::ProcessEasyTierCli::beside_core(&easytier_bin)
            .without_token_env(token_env)
            .without_token_env(config.daemon.mobile_gateway.env_var_name())
            .with_cancellation(supervisor_stop.clone());
        let mut subprocess = SubprocessEasyTierProvider::new(easytier_bin)
            .without_token_env(token_env)
            .without_token_env(config.daemon.mobile_gateway.env_var_name())
            .with_cli(Arc::new(cli));
        if let Some(port) = config.daemon.easytier_socks5_port {
            subprocess = subprocess.with_socks5(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
        }
        Some(Arc::new(subprocess))
    };

    // 首次启动和 peers 查询也交给后台监督，避免阻塞控制服务与历史 DNS 恢复。
    let overlay = provider.clone().map(OverlaySession);
    let overlay_slot = Arc::new(std::sync::RwLock::new(None));
    let runtime = Arc::new(
        Runtime::build_with_overlay_slot(
            config.clone(),
            Arc::clone(&transport),
            overlay_slot.clone(),
            physical_dns,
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
    let mut state = DaemonState::new()
        .with_control_socket(socket.clone())
        .with_overlay_slot(overlay_slot)
        .with_config_path(args.config.clone())
        .with_runtime(Arc::clone(&runtime))
        .with_registry(registry)
        .with_outbounds(outbounds)
        .with_scenes(config.scenes());
    // 首次启动默认不接管：只有配置里显式写 `auto_takeover = true`（用户上次
    // 打开过总开关）才进入接管循环，否则 daemon 停在 Paused 等用户操作。
    state.launch_mode = if args.dry_run {
        "dry-run"
    } else if args.service {
        "service"
    } else {
        "standalone"
    };
    let desired = state
        .startup_intent(&config)
        .map_err(|e| format!("upgrade handoff: {e}"))?;
    state.set_takeover_desired(desired);
    #[cfg(any(windows, target_os = "macos"))]
    if let Some(err) = recovery_error {
        state.retain_failed_restore(err, Box::new(recovery::recover));
    }
    if let Some(default_exit) = config.default_exit() {
        state
            .set_exit(&default_exit)
            .map_err(|err| format!("default exit {default_exit:?}: {err}"))?;
    }
    state.update_overlay(Vec::new(), Some(config.network.virtual_ipv4));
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
    let metrics_cfg = config.metrics.clone();
    let metrics_store = if metrics_cfg.enabled && !metrics_cfg.db_path.trim().is_empty() {
        let raw_db = PathBuf::from(metrics_cfg.db_path.trim());
        let resolved_db = if raw_db.is_absolute() {
            raw_db
        } else {
            args.config
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join(&raw_db))
                .unwrap_or(raw_db)
        };
        match znet_daemon::metrics::MetricsStore::open(&resolved_db) {
            Ok(store) => {
                println!("metrics db   {}", resolved_db.display());
                Some(Arc::new(store))
            }
            Err(err) => {
                eprintln!(
                    "znetd: warning: failed to open metrics db {}: {err} (running in-memory)",
                    resolved_db.display()
                );
                None
            }
        }
    } else {
        None
    };
    state.set_metrics(Arc::new(znet_daemon::metrics::MetricsEngine::new(
        metrics_cfg,
        metrics_store,
    )));
    let state = Arc::new(state);
    if !args.service && std::env::var("ZNET_DESKTOP_OWNER_STDIN").as_deref() == Ok("1") {
        let owner = Arc::downgrade(&state);
        std::thread::Builder::new()
            .name("desktop-owner".into())
            .spawn(move || {
                // Only a daemon launched with an owned pipe participates. The OS closes
                // the last writer when the UI dies, including forced process termination.
                let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
                if let Some(state) = owner.upgrade() {
                    state.set_phase(Phase::Stopping);
                }
            })
            .map_err(|e| e.to_string())?;
    }
    let _subscription_refresh = ExitServerTask(tokio::spawn(
        znet_daemon::subscriptions::scheduled_refresh(Arc::clone(&state)),
    ));
    #[cfg(windows)]
    let physical_device = None;
    let _metrics_supervisor = ExitServerTask(spawn_metrics_supervisor(
        Arc::clone(&state),
        physical_device.clone(),
    ));
    let web_listen_raw = args
        .web_listen
        .as_deref()
        .or(config.metrics.web_listen.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let _web_metrics_task = if let Some(raw) = web_listen_raw {
        match raw.parse::<SocketAddr>() {
            Ok(addr) => Some(ExitServerTask(znet_daemon::web_metrics::spawn(
                Arc::clone(&state),
                addr,
            ))),
            Err(err) => {
                return Err(format!("invalid web_listen address {raw:?}: {err}"));
            }
        }
    } else {
        None
    };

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
    // A non-privileged desktop still needs read-only interface discovery
    // for editing local lines and validating sync mappings before installation.
    let link_watch = {
        let state = state.clone();
        tokio::spawn(async move {
            let mut was_active = false;
            let mut revision = None;
            loop {
                if state.phase() == Phase::Stopping {
                    break;
                }
                let active = state.runtime().is_some_and(|r| {
                    znet_daemon::desktop_links::configured(r.config())
                        .next()
                        .is_some()
                });
                if active || was_active {
                    let epoch = (
                        state.epoch(),
                        state
                            .link_revision
                            .load(std::sync::atomic::Ordering::Acquire),
                    );
                    let rows = if active {
                        match tokio::task::spawn_blocking(znet_daemon::desktop_links::discover)
                            .await
                        {
                            Ok(Ok(rows)) => rows,
                            _ => Vec::new(),
                        }
                    } else {
                        Vec::new()
                    };
                    if epoch
                        == (
                            state.epoch(),
                            state
                                .link_revision
                                .load(std::sync::atomic::Ordering::Acquire),
                        )
                    {
                        // A scene edit changes epoch but does not invalidate an
                        // unchanged physical path or its in-flight DNS queries.
                        state.refresh_links(rows, revision != Some(epoch.1));
                        revision = Some(epoch.1);
                        was_active = active;
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                    _ = state.links_changed.notified() => {},
                }
            }
        })
    };
    if args.dry_run {
        let outcome = dry_run(config, runtime, state, socket, server).await;
        link_watch.abort();
        let _ = link_watch.await;
        return outcome;
    }
    state.set_network_reset_hook(Arc::new(|| {
        let mut runner = znet_platform::SystemRunner;
        znet_platform::emergency_reset_network(&mut runner)
    }));
    // 后台覆盖网监督：配置世代变化时热重启 EasyTier，并每 3 秒同步实时对端 / 子网。
    let overlay_reprobe_notify = Arc::new(Notify::new());
    let supervisor = spawn_overlay_supervisor(
        Arc::clone(&state),
        provider.clone(),
        Arc::clone(&overlay_reprobe_notify),
        Arc::clone(&supervisor_stop),
    );
    let supervisor_notify = Arc::clone(&overlay_reprobe_notify);
    let shutdown_provider = provider;
    #[cfg(windows)]
    let backend: Arc<dyn tun_runner::PlatformBackend> =
        Arc::new(windows_mode::WindowsBackend::new());
    #[cfg(target_os = "macos")]
    let backend: Arc<dyn tun_runner::PlatformBackend> =
        Arc::new(macos_mode::MacosBackend::new(physical_device));
    #[cfg(not(any(windows, target_os = "macos")))]
    let backend: Arc<dyn tun_runner::PlatformBackend> =
        Arc::new(linux_mode::LinuxHeadlessBackend::new());

    let shutdown_state = Arc::clone(&state);
    let outcome = tun_runner::real_mode(
        backend,
        os_transport,
        transport,
        runtime,
        state,
        server,
        overlay_reprobe_notify,
    )
    .await;
    supervisor_stop.store(true, std::sync::atomic::Ordering::Release);
    shutdown_state.set_phase(Phase::Stopping);
    link_watch.abort();
    let _ = link_watch.await;
    supervisor_notify.notify_one();
    let supervisor_result = supervisor.await;
    let metrics_state = Arc::clone(&shutdown_state);
    let _ = tokio::task::spawn_blocking(move || {
        let now_ts = znet_daemon::metrics::engine::now_unix_secs();
        let _ = metrics_state.metrics().flush_to_store(now_ts);
    })
    .await;
    // Keep the lifecycle guard alive until the supervisor has joined its blocking start.
    let stop_result = tokio::task::spawn_blocking(move || {
        let result = shutdown_provider.map_or(Ok(()), |provider| provider.stop());
        drop(overlay);
        result.map_err(|err| err.to_string())
    })
    .await
    .map_err(|err| format!("overlay stop task failed: {err}"))?;
    shutdown_state.set_phase(Phase::Stopped);
    outcome?;
    supervisor_result.map_err(|err| format!("overlay supervisor task failed: {err}"))?;
    stop_result
}

/// 后台实时监控采样与持久化任务：
/// - 每 1 秒采样活跃连接速率 + OS 网卡分层字节数，推进 120s 波形与实时速率；
/// - 每 30 秒单事务批量刷盘至 SQLite；
/// - 启动后 60 秒以及此后每 1 小时执行一次 Rollup 归档 + TTL 清理 + 磁盘配额裁剪。
fn spawn_metrics_supervisor(
    state: Arc<DaemonState>,
    physical_hint: Option<String>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut secs_since_flush: u64 = 0;
        let mut secs_since_maint: u64 = 0;
        let mut initial_maint_done = false;

        loop {
            ticker.tick().await;
            let now_ts = znet_daemon::metrics::engine::now_unix_secs();

            let znet_tun = state.tun_device_name();
            let easytier_tun = state
                .runtime()
                .and_then(|rt| rt.config().network.dev_name.clone());
            let phys = physical_hint.clone();
            let sampler = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || {
                sampler.sample_active_connections(now_ts);
                let layered = znet_platform::sample_layered_bytes(
                    znet_tun.as_deref(),
                    easytier_tun.as_deref(),
                    phys.as_deref(),
                )
                .ok();
                sampler.metrics().tick_1s(now_ts, layered);
            })
            .await;
            let metrics = state.metrics();

            secs_since_flush += 1;
            secs_since_maint += 1;

            let due_maint = (!initial_maint_done && secs_since_maint >= 60)
                || (initial_maint_done && secs_since_maint >= 3600);
            if secs_since_flush >= 30 && !due_maint {
                secs_since_flush = 0;
                let m = Arc::clone(&metrics);
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = m.flush_to_store(now_ts) {
                        znet_daemon::logging::warn(
                            "metrics",
                            format!("flush_to_store failed: {err}"),
                        );
                    }
                })
                .await;
            }

            if due_maint {
                secs_since_flush = 0;
                initial_maint_done = true;
                secs_since_maint = 0;
                let m = Arc::clone(&metrics);
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = m.run_maintenance(now_ts) {
                        znet_daemon::logging::warn(
                            "metrics",
                            format!("run_maintenance failed: {err}"),
                        );
                    }
                })
                .await;
            }
        }
    })
}

/// 后台 EasyTier 监督任务的句柄。
fn spawn_overlay_supervisor(
    state: Arc<DaemonState>,
    provider: Option<Arc<dyn EasyTierProvider>>,
    overlay_reprobe_notify: Arc<Notify>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(provider) = provider else {
            return;
        };
        if let Err(err) = supervise_overlay(state, provider, overlay_reprobe_notify, stop).await {
            eprintln!("znetd: warning: overlay supervisor stopped: {err}");
        }
    })
}

type OverlayTarget = (u64, znet_daemon::config::NetworkConfig, underlay::Egress);

// Starting / stopping are serialized awaits inside the supervisor. Only Running
// and Disabled carry applied configuration. A failed stop always retries stop first.
enum OverlayPhase {
    Idle,
    Disabled(OverlayTarget),
    Running {
        target: OverlayTarget,
        since: tokio::time::Instant,
        attempts: u32,
    },
    Backoff {
        failed: OverlayTarget,
        retry_at: tokio::time::Instant,
        attempts: u32,
        needs_stop: bool,
    },
}

impl OverlayPhase {
    fn backoff(failed: OverlayTarget, attempts: u32, needs_stop: bool) -> Self {
        let delay = Duration::from_secs((1u64 << attempts.min(5)).min(30));
        Self::Backoff {
            failed,
            retry_at: tokio::time::Instant::now() + delay,
            attempts: attempts.saturating_add(1),
            needs_stop,
        }
    }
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
    overlay_reprobe_notify: Arc<Notify>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), String> {
    let should_stop =
        || stop.load(std::sync::atomic::Ordering::Acquire) || state.phase() == Phase::Stopping;
    let overlay_os = Arc::new(OverlayOsTransport::new());
    #[cfg(target_os = "linux")]
    let mut mobile = znet_daemon::mobile_gateway::GatewayTasks::default();
    let mut remote = RemoteControlManager::default();
    let remote_notify = state.remote_control_notify();
    let mut remote_vip = None;
    let mut phase = OverlayPhase::Idle;
    let mut physical = underlay::Monitor::default();
    let mut live_vip = None;
    let mut exit_servers = ExitServerManager::default();
    let mut speedtest = SpeedtestServerManager::default();
    exit_servers.remote = remote.discovery.clone();
    let mut speedtest_vip = None;
    let mut last_poll = std::time::Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        let retry = async {
            if let OverlayPhase::Backoff { retry_at, .. } = &phase {
                tokio::time::sleep_until(*retry_at).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let mut force_reprobe = tokio::select! {
            _ = ticker.tick() => false,
            _ = retry => false,
            _ = remote_notify.notified()=>false,
            _ = state.overlay_changed() => false,
            _ = overlay_reprobe_notify.notified() => true,
        };
        if should_stop() {
            break;
        }

        let generation = state.overlay_generation();
        let Some(runtime) = state.runtime() else {
            continue;
        };
        #[cfg(target_os = "linux")]
        mobile
            .reconcile(&state, &runtime.config().daemon.mobile_gateway)
            .await;
        let network = &runtime.config().network;
        let egress = physical
            .refresh(
                network.enabled && provider.requires_physical_underlay(),
                force_reprobe,
            )
            .await;
        if should_stop() {
            break;
        }
        let matches_target =
            |(g, n, e): &OverlayTarget| *g == generation && n == network && *e == egress;
        let mut early_exit = false;
        let (reconcile, needs_stop, attempts) = match &phase {
            OverlayPhase::Idle => (true, false, 0),
            OverlayPhase::Disabled(applied) if matches_target(applied) => continue,
            OverlayPhase::Disabled(_) => (true, false, 0),
            OverlayPhase::Running {
                target,
                since,
                attempts,
            } => {
                let changed = !matches_target(target);
                let restart = changed || !provider.is_alive();
                early_exit = restart && !changed && since.elapsed() < Duration::from_secs(30);
                (restart, restart, if early_exit { *attempts } else { 0 })
            }
            OverlayPhase::Backoff {
                failed,
                retry_at,
                attempts,
                needs_stop,
            } => {
                let unchanged = matches_target(failed);
                if unchanged && tokio::time::Instant::now() < *retry_at {
                    continue;
                }
                (true, *needs_stop, if unchanged { *attempts } else { 0 })
            }
        };
        if reconcile {
            state.invalidate_overlay_session();
            remote.stop(&state, None).await;
            remote_vip = None;
            let target = (generation, network.clone(), egress.clone());
            speedtest.stop(&state).await;
            exit_servers.stop(&state).await;
            overlay_os.update_interface(None);
            state.set_overlay_transport(None);
            state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
            if needs_stop {
                if let Err(err) = stop_overlay(&provider).await {
                    let alive = provider.is_alive();
                    eprintln!("znetd: warning: EasyTier stop failed: {err}");
                    state.set_overlay_status(alive, Some(err));
                    audit_overlay(generation, network.enabled, alive, false, None);
                    phase = OverlayPhase::backoff(target, attempts, true);
                    continue;
                }
            }
            state.set_overlay_status(false, None);
            if early_exit {
                state.set_overlay_status(
                    false,
                    Some("EasyTier exited shortly after startup; retrying".into()),
                );
                audit_overlay(generation, true, false, true, Some(false));
                phase = OverlayPhase::backoff(target, attempts, false);
                continue;
            }
            if !network.enabled {
                phase = OverlayPhase::Disabled(target);
                audit_overlay(generation, false, false, true, None);
                continue;
            }
            if should_stop() {
                break;
            }
            let start_result = match overlay_config(network, runtime.config().daemon.mtu) {
                Ok(mut easytier) => match egress.index() {
                    Ok(index) => {
                        easytier.underlay_index = index;
                        easytier.underlay_dns = egress
                            .resolvers(&runtime.config().dns.upstream_addrs().unwrap_or_default());
                        if let Some(index) = index {
                            znet_daemon::logging::info(
                                "overlay",
                                format!("EasyTier physical interface index={index}"),
                            );
                        }
                        start_overlay(&provider, easytier).await
                    }
                    Err(err) => Err(err.to_owned()),
                },
                Err(err) => Err(err.to_string()),
            };
            let started = start_result.is_ok();
            audit_overlay(generation, true, started, true, Some(started));
            if let Err(err) = start_result {
                eprintln!("znetd: warning: EasyTier start failed: {err}");
                state.set_overlay_status(false, Some(err));
                phase = OverlayPhase::backoff(target, attempts, false);
                continue;
            }
            phase = OverlayPhase::Running {
                target,
                since: tokio::time::Instant::now(),
                attempts,
            };
            if should_stop() {
                break;
            }
            live_vip = (!network.dhcp).then_some(network.virtual_ipv4);
            speedtest_vip = live_vip;
            state.set_overlay_status(true, None);
            force_reprobe = true;
        }

        if force_reprobe || last_poll.elapsed() >= Duration::from_secs(3) {
            last_poll = std::time::Instant::now();
            let session = state.overlay_session();
            match refresh_overlay_snapshot(&provider).await {
                Ok((peers, routes, node)) => {
                    if generation != state.overlay_generation()
                        || session != state.overlay_session()
                        || state
                            .runtime()
                            .is_none_or(|r| r.config().network != *network)
                    {
                        continue;
                    }
                    let local_id = node.as_ref().ok().and_then(|n| n.as_ref()?.peer_id);
                    let node_vip = node.map(|node| node.and_then(|n| n.vip));
                    remote_vip = node_vip.as_ref().ok().copied().flatten();
                    match node_vip {
                        Ok(vip) => {
                            speedtest_vip =
                                vip.or_else(|| (!network.dhcp).then_some(network.virtual_ipv4));
                            live_vip = speedtest_vip;
                            if let Some(vip) = vip {
                                state.set_live_virtual_ipv4(vip);
                            }
                        }
                        Err(err) => eprintln!(
                            "znetd: warning: EasyTier VIP query failed: {:?}",
                            err.kind()
                        ),
                    }
                    state.update_supervised_snapshot(
                        generation, session, &provider, local_id, peers, routes,
                    );
                }
                // 查询失败不代表子进程已死（例如 RPC 门户刚好在重启），
                // 保留运行态等下一轮，避免把一次抖动误报成「覆盖网挂了」。
                Err(err) => {
                    eprintln!("znetd: warning: EasyTier snapshot failed: {err}");
                }
            }
        }
        if should_stop() {
            break;
        }
        let ready = refresh_overlay_transport(&state, &provider, &overlay_os, live_vip);
        let usable_vip = live_vip.filter(|_| ready);
        remote
            .reconcile(
                &state,
                remote_vip.filter(|_| ready),
                provider.data_plane().is_none(),
            )
            .await;
        reconcile_speedtest_and_exits(
            &state,
            &mut speedtest,
            &mut exit_servers,
            &provider,
            speedtest_vip.filter(|_| ready),
            usable_vip,
        )
        .await;
    }

    state.invalidate_overlay_session();
    remote.stop(&state, None).await;
    speedtest.stop(&state).await;
    exit_servers.stop(&state).await;
    overlay_os.update_interface(None);
    state.set_overlay_transport(None);
    let stopped = stop_overlay(&provider).await;
    audit_overlay(
        state.overlay_generation(),
        false,
        stopped.is_err() && provider.is_alive(),
        stopped.is_ok(),
        None,
    );
    stopped?;
    state.set_overlay_status(false, None);
    Ok(())
}

/// 预留给 EasyTier UDP 封装与外层 TUN 头的安全余量，避免动态 UDP 节点经 `z-net` TUN 转发时触发 MTU 黑洞。
const OVERLAY_UDP_OVERHEAD: u16 = 100;

fn overlay_config(
    network: &znet_daemon::config::NetworkConfig,
    daemon_mtu: u16,
) -> znet_core::NetResult<znet_overlay::EasyTierConfig> {
    let mut cfg = network.to_easytier()?;
    let safe_mtu = daemon_mtu.saturating_sub(OVERLAY_UDP_OVERHEAD).max(576);
    if cfg.mtu > safe_mtu {
        cfg.mtu = safe_mtu;
    }
    Ok(cfg)
}

fn audit_overlay(
    generation: u64,
    enabled: bool,
    running: bool,
    stop_ok: bool,
    start_ok: Option<bool>,
) {
    znet_daemon::logging::audit(
        "audit",
        serde_json::json!({
            "cmd": "overlay-reconcile", "generation": generation, "enabled": enabled,
            "running": running, "stop_ok": stop_ok, "start_ok": start_ok,
            "result": if stop_ok && start_ok.unwrap_or(true) { "ok" } else { "err" },
        })
        .to_string(),
    );
}

// A VIP alone can also match a physical address on an overlapping LAN.
fn active_tun_index(_state: &DaemonState, ip: std::net::Ipv4Addr) -> Option<std::num::NonZeroU32> {
    let index = znet_platform::find_interface_index_by_ipv4(ip)?;
    #[cfg(target_os = "linux")]
    {
        let iface = std::fs::read_dir("/sys/class/net")
            .ok()?
            .flatten()
            .find(|entry| {
                std::fs::read_to_string(entry.path().join("ifindex"))
                    .is_ok_and(|s| s.trim() == index.to_string())
            })?
            .path();
        let flags = std::fs::read_to_string(iface.join("flags")).ok()?;
        if !iface.join("tun_flags").exists()
            || u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()? & 1 == 0
        {
            return None;
        }
    }
    #[cfg(target_os = "macos")]
    if !znet_platform::active_ipv4_interfaces()
        .iter()
        .any(|(name, i, addr)| {
            *addr == ip && *i == index && (name.starts_with("utun") || name.starts_with("tun"))
        })
    {
        return None;
    }
    #[cfg(windows)]
    {
        let name = _state.runtime()?.config().network.effective_dev_name()?;
        if !znet_platform::windows::is_active_tunnel(index.get(), &name) {
            return None;
        }
    }
    Some(index)
}

type DiscoveryState = Arc<RwLock<Option<znet_daemon::exit_server::RemoteControlDiscoveryInfo>>>;
#[derive(Default)]
struct RemoteControlManager {
    active: Option<(
        SocketAddr,
        std::num::NonZeroU32,
        znet_daemon::config::RemoteControlConfig,
        tokio::task::JoinHandle<std::io::Result<()>>,
    )>,
    discovery: DiscoveryState,
}
impl Drop for RemoteControlManager {
    fn drop(&mut self) {
        if let Some((_, _, _, task)) = &self.active {
            task.abort()
        }
    }
}
impl RemoteControlManager {
    async fn stop(&mut self, state: &DaemonState, error: Option<String>) {
        *self.discovery.write().unwrap() = None;
        state.set_remote_control_status(false, error);
        if let Some((_, _, _, task)) = self.active.take() {
            task.abort();
            let _ = task.await;
        }
    }
    async fn reconcile(
        &mut self,
        state: &Arc<DaemonState>,
        vip: Option<ipnet::IpNet>,
        native: bool,
    ) {
        let Some(runtime) = state.runtime() else {
            return self.stop(state, None).await;
        };
        let daemon = &runtime.config().daemon;
        let config = &daemon.remote_control;
        if !config.enabled {
            return self.stop(state, None).await;
        }
        let binding = vip.filter(|_| native).and_then(|n| match n.addr() {
            IpAddr::V4(v) => {
                active_tun_index(state, v).map(|i| (SocketAddr::new(v.into(), config.port), i))
            }
            _ => None,
        });
        self.apply(state, daemon, binding).await
    }

    async fn apply(
        &mut self,
        state: &Arc<DaemonState>,
        daemon: &znet_daemon::config::DaemonConfig,
        binding: Option<(SocketAddr, std::num::NonZeroU32)>,
    ) {
        let config = &daemon.remote_control;
        let Some((addr, index)) = binding.filter(|_| state.remote_snapshot_valid()) else {
            return self
                .stop(
                    state,
                    Some("waiting for live overlay interface and peers".into()),
                )
                .await;
        };
        if daemon
            .shared_exits
            .iter()
            .any(|e| e.enabled && e.port == config.port)
        {
            return self
                .stop(state, Some("shared exit port conflict".into()))
                .await;
        }
        let Ok(token) = config.resolve_secret() else {
            return self
                .stop(state, Some("remote secret unavailable".into()))
                .await;
        };
        if self.active.as_ref().is_some_and(|(a, i, c, t)| {
            *a == addr && *i == index && c == config && !t.is_finished()
        }) {
            state.set_remote_control_status(true, None);
            return;
        }
        self.stop(state, None).await;
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                let task = tokio::spawn(znet_daemon::server::serve_remote(
                    listener,
                    state.clone(),
                    Arc::from(token.as_str()),
                    config.clone(),
                ));
                self.active = Some((addr, index, config.clone(), task));
                *self.discovery.write().unwrap() =
                    Some(znet_daemon::exit_server::RemoteControlDiscoveryInfo {
                        port: config.port,
                        allowed_peers: config.allowed_peers.clone(),
                    });
                state.set_remote_control_status(true, None);
            }
            Err(e) => state.set_remote_control_status(
                false,
                Some(format!("remote listener unavailable: {e}")),
            ),
        }
    }
}

fn refresh_overlay_transport(
    state: &DaemonState,
    provider: &Arc<dyn EasyTierProvider>,
    overlay_os: &Arc<OverlayOsTransport>,
    live_vip: Option<ipnet::IpNet>,
) -> bool {
    if let Some(plane) = provider.data_plane() {
        state.set_overlay_transport(Some(
            Arc::new(OverlayTransport::new(plane)) as Arc<dyn Transport>
        ));
        return true;
    }
    // Authorize listeners and the transport using the same device lookup.
    // A second unqualified lookup can select an overlapping LAN during a switch.
    let desktop = provider.requires_physical_underlay();
    let binding = live_vip
        .and_then(|net| match net.addr() {
            IpAddr::V4(v4) if desktop && state.remote_snapshot_valid() => {
                active_tun_index(state, v4)
            }
            IpAddr::V4(v4) if !desktop => znet_platform::find_interface_index_by_ipv4(v4),
            _ => None,
        })
        .map(znet_transport::InterfaceBinding::Index);
    let ready = !desktop || binding.is_some();
    overlay_os.update_interface(binding);
    if ready {
        state.set_overlay_transport(Some(Arc::clone(overlay_os) as Arc<dyn Transport>));
    } else if state.overlay_transport().is_some() {
        state.set_overlay_transport(None);
        state.invalidate_sync_transport();
    }
    ready
}

enum ExitListener {
    Routed {
        vip: IpAddr,
        advertised: AdvertisedExit,
    },
    Discovery {
        remote: DiscoveryState,
        vip: IpAddr,
        hostname: String,
        /// 配置意图（出口集合 + ACL），仅用于判断 Discovery 是否需要重启。
        configured: Vec<AdvertisedExit>,
        /// 当前真实在跑的出口列表，由 `ExitServerManager::apply` 每轮刷新。
        active: Arc<RwLock<Vec<AdvertisedExit>>>,
    },
}

/// `active` 是共享的实时视图，不参与相等判定：出口上下线不应重启 Discovery 任务。
impl PartialEq for ExitListener {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Routed { vip, advertised },
                Self::Routed {
                    vip: other_vip,
                    advertised: other_advertised,
                },
            ) => vip == other_vip && advertised == other_advertised,
            (
                Self::Discovery {
                    vip,
                    hostname,
                    configured,
                    ..
                },
                Self::Discovery {
                    vip: other_vip,
                    hostname: other_hostname,
                    configured: other_configured,
                    ..
                },
            ) => vip == other_vip && hostname == other_hostname && configured == other_configured,
            _ => false,
        }
    }
}

impl Eq for ExitListener {}

impl ExitListener {
    fn vip(&self) -> IpAddr {
        match self {
            Self::Routed { vip, .. } | Self::Discovery { vip, .. } => *vip,
        }
    }

    async fn serve(
        &self,
        listener: BoxStreamAcceptor,
        router: SharedRouter,
        udp: UdpRelay,
        registry: Arc<ConnectionRegistry>,
    ) -> std::io::Result<()> {
        match self {
            Self::Routed { advertised, .. } => {
                znet_daemon::exit_server::serve_routed(
                    listener,
                    router,
                    advertised.router_outbound.clone(),
                    Arc::new(advertised.acl.clone()),
                    udp,
                    advertised.exit.id.clone(),
                    registry,
                )
                .await
            }
            Self::Discovery {
                hostname,
                active,
                remote,
                ..
            } => {
                znet_daemon::exit_server::serve_discovery(
                    remote.clone(),
                    listener,
                    hostname.clone(),
                    active.clone(),
                    router,
                )
                .await
            }
        }
    }
}

const SPEEDTEST_BIND_RETRIES: u8 = 3;
const SPEEDTEST_BIND_RETRY_DELAY: Duration = Duration::from_millis(20);

struct SpeedtestServerManager {
    transport: Arc<dyn Transport>,
    port: u16,
    bound_vip: Option<IpAddr>,
    task: Option<ExitServerTask>,
    port_occupied: bool,
    /// 上一次绑定失败的可见错误（含 addr 与 OS 错误码），成功绑定或停用时清空。
    bind_error: Option<String>,
    /// 前任共享出口刚刚让出端口，本次 reconcile 允许窄范围瞬时重试。
    predecessor_released: bool,
}

impl Default for SpeedtestServerManager {
    fn default() -> Self {
        Self::new(Arc::new(OsTransport::new()))
    }
}

fn speedtest_port_contended(state: &DaemonState, port: u16) -> bool {
    state.runtime().is_some_and(|runtime| {
        runtime
            .config()
            .daemon
            .shared_exits
            .iter()
            .any(|exit| exit.enabled && exit.port == port)
    })
}

fn speedtest_bind_error(addr: SocketAddr, err: &znet_core::NetError) -> String {
    match err {
        znet_core::NetError::Io(io_err) => format!(
            "speedtest listener {addr} bind failed: {io_err} (os error {})",
            io_err
                .raw_os_error()
                .map_or_else(|| "n/a".to_owned(), |code| code.to_string())
        ),
        other => format!("speedtest listener {addr} bind failed: {other}"),
    }
}

impl SpeedtestServerManager {
    fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            port: DEFAULT_SPEEDTEST_PORT,
            bound_vip: None,
            task: None,
            port_occupied: false,
            bind_error: None,
            predecessor_released: false,
        }
    }

    #[cfg(test)]
    fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// 仅停止旧监听任务，保留 `bind_error`（供 `reconcile` 重绑前使用，避免持续占用时日志刷屏或错误闪烁）。
    async fn stop_listener(&mut self) {
        self.bound_vip = None;
        if let Some(mut task) = self.task.take() {
            task.0.abort();
            let _ = (&mut task.0).await;
        }
    }

    /// 彻底停用测速监听并清空绑定错误（供关闭 overlay / 停止 supervisor / 端口让位使用）。
    async fn stop(&mut self, state: &DaemonState) {
        self.stop_listener().await;
        self.bind_error = None;
        state.set_speedtest_listen_error(None);
    }

    /// 前任共享出口刚释放本端口：允许针对交接后的瞬时 AddrInUse 做短退避。
    async fn reconcile_after_exit_release(
        &mut self,
        state: &Arc<DaemonState>,
        live_vip: Option<ipnet::IpNet>,
    ) {
        self.predecessor_released = true;
        self.reconcile(state, live_vip).await;
    }

    async fn reconcile(&mut self, state: &Arc<DaemonState>, live_vip: Option<ipnet::IpNet>) {
        let port = self.port;
        let predecessor_released = std::mem::take(&mut self.predecessor_released);
        let port_occupied = speedtest_port_contended(state, port);
        if port_occupied && !self.port_occupied {
            eprintln!(
                "znetd: warning: speedtest port {port} is reserved by an enabled shared exit"
            );
        }
        self.port_occupied = port_occupied;
        let vip = live_vip
            .map(|net| net.addr())
            .filter(|ip| !ip.is_unspecified());
        let Some(vip) = vip.filter(|_| !port_occupied) else {
            self.stop(state).await;
            return;
        };
        if self.bound_vip == Some(vip)
            && self.task.as_ref().is_some_and(|task| !task.0.is_finished())
        {
            return;
        }

        // 仅当本次确实释放了同地址上的本进程旧监听（或前任刚释放同地址端口）时，
        // 才允许针对瞬时 AddrInUse 做短退避；旧 VIP 不同或无旧任务时不得放宽重试。
        let released_same_addr = self.bound_vip == Some(vip) && self.task.is_some();
        self.stop_listener().await;
        let retry_after_release = predecessor_released || released_same_addr;
        let addr = SocketAddr::new(vip, port);
        let mut attempt = 0u8;
        let listener = loop {
            match self
                .transport
                .listen(znet_core::Endpoint::direct(addr))
                .await
            {
                Ok(listener) => break listener,
                Err(znet_core::NetError::Io(ref io_err))
                    if retry_after_release
                        && io_err.kind() == std::io::ErrorKind::AddrInUse
                        && attempt < SPEEDTEST_BIND_RETRIES =>
                {
                    attempt += 1;
                    tokio::time::sleep(SPEEDTEST_BIND_RETRY_DELAY).await;
                }
                Err(err) => {
                    // 外部持续占用不盲目重试：记录一次可查询错误，交给后续轮询。
                    let message = speedtest_bind_error(addr, &err);
                    if self.bind_error.as_deref() != Some(message.as_str()) {
                        eprintln!("znetd: warning: {message}");
                        self.bind_error = Some(message.clone());
                    }
                    state.set_speedtest_listen_error(Some(message));
                    return;
                }
            }
        };
        let validator_state = Arc::clone(state);
        let validator = Arc::new(move |ip| {
            validator_state
                .status()
                .peers
                .iter()
                .any(|peer| peer.vip == Some(ip))
        });
        self.task = Some(ExitServerTask(tokio::spawn(async move {
            if let Err(err) = znet_daemon::speedtest::serve_speedtest(listener, validator).await {
                eprintln!("znetd: warning: speedtest listener at {addr} exited: {err}");
            }
        })));
        self.bound_vip = Some(vip);
        self.bind_error = None;
        state.set_speedtest_listen_error(None);
    }
}

#[derive(Default)]
struct ExitServerManager {
    remote: DiscoveryState,
    runtime: Option<Arc<Runtime>>,
    router: SharedRouter,
    direct_name: Option<String>,
    dns: Vec<SocketAddr>,
    tasks: HashMap<u16, (Arc<ExitListener>, ExitServerTask)>,
    /// 真实在跑的出口，Discovery 每次响应都读这里；由 `apply` 按运行状态刷新。
    active: Arc<RwLock<Vec<AdvertisedExit>>>,
}

impl ExitServerManager {
    async fn stop(&mut self, state: &DaemonState) {
        self.remove_stale(&HashMap::new()).await;
        self.active.write().unwrap().clear();
        state.set_shared_exit_status(Vec::new(), false, None);
        self.runtime = None;
        self.direct_name = None;
        *self.router.write().unwrap() = Arc::new(ExitRouter::default());
    }

    async fn remove_stale(&mut self, desired: &HashMap<u16, Arc<ExitListener>>) {
        let stale: Vec<_> = self
            .tasks
            .iter()
            .filter_map(|(port, (key, task))| {
                (desired.get(port) != Some(key) || task.0.is_finished()).then_some(*port)
            })
            .collect();
        for port in stale {
            self.abort(port).await;
        }
    }

    async fn abort(&mut self, port: u16) -> Option<IpAddr> {
        let (listener, mut task) = self.tasks.remove(&port)?;
        let vip = listener.vip();
        task.0.abort();
        let _ = (&mut task.0).await;
        Some(vip)
    }

    /// 让出指定端口并等待监听任务真正结束；仅当实际停止了该端口任务时返回其原绑定 VIP。
    async fn release_port(&mut self, port: u16) -> Option<IpAddr> {
        self.abort(port).await
    }

    async fn reconcile(
        &mut self,
        state: &DaemonState,
        provider: &Arc<dyn EasyTierProvider>,
        live_vip: Option<ipnet::IpNet>,
    ) {
        let Some(runtime) = state.runtime() else {
            self.stop(state).await;
            return;
        };
        let network = &runtime.config().network;
        let dns = runtime.direct_dns();
        if self
            .runtime
            .as_ref()
            .is_none_or(|old| !Arc::ptr_eq(old, &runtime))
            || self.dns != dns
        {
            let mut router = runtime.router().clone();
            self.direct_name = network.enable_exit_node.then(|| {
                if runtime.config().outbounds.iter().any(|outbound| {
                    outbound.name() == "direct"
                        && matches!(outbound, znet_daemon::config::OutboundConfig::Direct { .. })
                }) {
                    return "direct".to_owned();
                }
                let mut name = "__builtin-direct".to_owned();
                let names = router.names();
                while names.contains(&name) {
                    name.push('_');
                }
                Arc::make_mut(&mut router).insert(&name, runtime.direct_line());
                name
            });
            let outbounds = match runtime.all_outbounds() {
                Ok(outbounds) => outbounds,
                Err(err) => {
                    logging::warn(
                        "exit",
                        format!("could not load shared exit outbounds: {err}"),
                    );
                    return;
                }
            };
            *self.router.write().unwrap() = Arc::new(ExitRouter::new(
                router,
                outbounds,
                &runtime.config().urltest,
            ));
            self.runtime = Some(runtime.clone());
            self.dns = dns;
        }
        let Some(vip) = live_vip.map(|net| net.addr()).or_else(|| {
            (!provider.requires_physical_underlay() && !network.dhcp)
                .then(|| network.virtual_ipv4.addr())
        }) else {
            self.remove_stale(&HashMap::new()).await;
            self.active.write().unwrap().clear();
            state.set_shared_exit_status(Vec::new(), false, None);
            return;
        };
        let desired = exit_listeners(
            &runtime,
            vip,
            self.direct_name.as_deref(),
            Arc::clone(&self.active),
            self.remote.clone(),
        );
        let (listener_transport, overlay): (Arc<dyn Transport>, _) = match provider.data_plane() {
            Some(plane) => (Arc::new(OverlayTransport::new(plane)), true),
            None => (Arc::new(OsTransport::new()), false),
        };
        self.apply(state, desired, listener_transport, overlay)
            .await;
    }

    async fn apply(
        &mut self,
        state: &DaemonState,
        desired: HashMap<u16, Arc<ExitListener>>,
        transport: Arc<dyn Transport>,
        overlay: bool,
    ) {
        self.remove_stale(&desired).await;
        // Discovery 排在路由出口之后：目录必须反映真实绑定结果，绑定失败或任务已退出的
        // 出口不能出现在对外广告里。
        let mut discovery = None;
        let mut routed = HashMap::new();
        for (port, key) in desired {
            match key.as_ref() {
                ExitListener::Routed { .. } => {
                    routed.insert(port, key);
                }
                ExitListener::Discovery { .. } => discovery = Some(key),
            }
        }

        let mut statuses = Vec::new();
        let mut active = Vec::new();
        for (port, key) in &routed {
            let vip = key.vip();
            let local = exit_endpoint(overlay, vip, *port);
            let mut error = None;
            if !self.tasks.contains_key(port) {
                match transport.listen(local).await {
                    Ok(listener) => {
                        let router = self.router.clone();
                        let registry = state.registry().clone();
                        let udp = UdpRelay {
                            transport: transport.clone(),
                            bind: exit_endpoint(overlay, vip, 0),
                        };
                        let task_key = key.clone();
                        let task = ExitServerTask(tokio::spawn(async move {
                            if let Err(err) = task_key.serve(listener, router, udp, registry).await
                            {
                                logging::warn(
                                    "exit",
                                    format!("shared exit listener {local} stopped: {err}"),
                                );
                            }
                        }));
                        self.tasks.insert(*port, (key.clone(), task));
                    }
                    Err(err) => {
                        logging::warn(
                            "exit",
                            format!("shared exit listener {local} unavailable: {err}"),
                        );
                        error = Some(err.to_string());
                    }
                }
            }
            let running = self
                .tasks
                .get(port)
                .is_some_and(|(_, task)| !task.0.is_finished());
            let ExitListener::Routed { advertised, .. } = key.as_ref() else {
                continue;
            };
            if running {
                active.push(advertised.clone());
            }
            statuses.push(SharedExitRuntimeStatus {
                id: advertised.exit.id.clone(),
                port: *port,
                listen_addr: SocketAddr::new(vip, *port).to_string(),
                running,
                error,
            });
        }
        active.sort_by_key(|entry| entry.exit.port);
        statuses.sort_by_key(|status| status.port);
        let advertise_any = !active.is_empty();
        *self.active.write().unwrap() = active;

        // 活跃列表为空时 Discovery 不占端口；配置意图（集合/ACL）变化则重启以生效。
        let wanted = discovery.filter(|_| advertise_any || state.remote_control_running());
        let running_key = self
            .tasks
            .get(&DEFAULT_EXIT_DISCOVERY_PORT)
            .filter(|(_, task)| !task.0.is_finished())
            .map(|(key, _)| key);
        if running_key != wanted.as_ref() {
            self.abort(DEFAULT_EXIT_DISCOVERY_PORT).await;
        }
        let mut discovery_running = false;
        let mut discovery_error = None;
        if let Some(key) = wanted {
            if !self.tasks.contains_key(&DEFAULT_EXIT_DISCOVERY_PORT) {
                let local = exit_endpoint(overlay, key.vip(), DEFAULT_EXIT_DISCOVERY_PORT);
                match transport.listen(local).await {
                    Ok(listener) => {
                        let router = self.router.clone();
                        let registry = state.registry().clone();
                        let udp = UdpRelay {
                            transport: transport.clone(),
                            bind: exit_endpoint(overlay, key.vip(), 0),
                        };
                        let task_key = key.clone();
                        let task = ExitServerTask(tokio::spawn(async move {
                            if let Err(err) = task_key.serve(listener, router, udp, registry).await
                            {
                                logging::warn(
                                    "exit",
                                    format!("exit discovery listener {local} stopped: {err}"),
                                );
                            }
                        }));
                        self.tasks.insert(DEFAULT_EXIT_DISCOVERY_PORT, (key, task));
                    }
                    Err(err) => {
                        logging::warn(
                            "exit",
                            format!("exit discovery listener {local} unavailable: {err}"),
                        );
                        discovery_error = Some(err.to_string());
                    }
                }
            }
            discovery_running = self
                .tasks
                .get(&DEFAULT_EXIT_DISCOVERY_PORT)
                .is_some_and(|(_, task)| !task.0.is_finished());
        }
        state.set_shared_exit_status(statuses, discovery_running, discovery_error);
    }
}

/// 端口交接：测速与共享出口共用同一端口时，先停掉前任并等待其监听任务结束，
/// 再让后任绑定，避免用盲目重试掩盖交接顺序问题。
async fn reconcile_speedtest_and_exits(
    state: &Arc<DaemonState>,
    speedtest: &mut SpeedtestServerManager,
    exit_servers: &mut ExitServerManager,
    provider: &Arc<dyn EasyTierProvider>,
    speedtest_vip: Option<ipnet::IpNet>,
    live_vip: Option<ipnet::IpNet>,
) {
    let contended = speedtest_port_contended(state, speedtest.port);
    let handoff = contended != speedtest.port_occupied;
    let mut released_vip = None;
    if handoff {
        if contended {
            // 共享出口要占用测速端口：测速先让位并清空旧错误。
            speedtest.stop(state).await;
        } else {
            // 共享出口让出测速端口：仅当出口确实停止了该端口监听任务时才标记交接释放。
            released_vip = exit_servers.release_port(speedtest.port).await;
        }
    }
    if released_vip.is_some() && released_vip == speedtest_vip.map(|net| net.addr()) {
        speedtest
            .reconcile_after_exit_release(state, speedtest_vip)
            .await;
    } else {
        speedtest.reconcile(state, speedtest_vip).await;
    }
    exit_servers.reconcile(state, provider, live_vip).await;
}

/// 共享出口监听地址：overlay 模式走虚拟 IP，否则直连本机 VIP。
fn exit_endpoint(overlay: bool, vip: IpAddr, port: u16) -> znet_core::Endpoint {
    if overlay {
        znet_core::Endpoint::overlay(vip, port)
    } else {
        znet_core::Endpoint::direct(SocketAddr::new(vip, port))
    }
}

fn exit_listeners(
    runtime: &Runtime,
    vip: IpAddr,
    direct_name: Option<&str>,
    active: Arc<RwLock<Vec<AdvertisedExit>>>,
    remote: DiscoveryState,
) -> HashMap<u16, Arc<ExitListener>> {
    let global_acl = match runtime.config().sharing.acl.to_exit_acl() {
        Ok(acl) => Some(acl),
        Err(err) => {
            logging::warn(
                "exit",
                format!("invalid sharing.acl, denying all shared exit peers: {err}"),
            );
            None
        }
    };
    let mut exits = Vec::new();
    let mut listeners = HashMap::new();
    if let Some(direct_name) = direct_name {
        let acl = shared_exit_acl(global_acl.as_ref(), &[]);
        let advertised = AdvertisedExit {
            exit: DiscoveredPeerExit {
                id: "default".into(),
                name: "默认直连出口".into(),
                outbound: "direct".into(),
                port: DEFAULT_PEER_EXIT_PORT,
                auth_required: acl.credential().is_some(),
                udp: true,
            },
            router_outbound: direct_name.into(),
            acl,
        };
        exits.push(advertised.clone());
        listeners.insert(
            DEFAULT_PEER_EXIT_PORT,
            Arc::new(ExitListener::Routed { vip, advertised }),
        );
    }
    for exit in runtime
        .config()
        .daemon
        .shared_exits
        .iter()
        .filter(|exit| exit.enabled)
    {
        let acl = shared_exit_acl(global_acl.as_ref(), &exit.allowed_peers);
        let advertised = AdvertisedExit {
            exit: DiscoveredPeerExit {
                id: exit.id.clone(),
                name: exit.name.clone(),
                outbound: exit.outbound.clone(),
                port: exit.port,
                auth_required: acl.credential().is_some(),
                udp: runtime.router().supports_udp(Some(&exit.outbound)),
            },
            router_outbound: exit.outbound.clone(),
            acl,
        };
        exits.push(advertised.clone());
        listeners.insert(
            exit.port,
            Arc::new(ExitListener::Routed { vip, advertised }),
        );
    }
    if !exits.is_empty() || remote.read().unwrap().is_some() {
        exits.sort_by_key(|entry| entry.exit.port);
        listeners.insert(
            DEFAULT_EXIT_DISCOVERY_PORT,
            Arc::new(ExitListener::Discovery {
                remote,
                vip,
                hostname: runtime.config().network.instance_name.clone(),
                configured: exits,
                active,
            }),
        );
    }
    listeners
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

type OverlaySnapshot = (
    Vec<PeerInfo>,
    Vec<SubnetRoute>,
    znet_core::NetResult<Option<znet_overlay::LocalNodeInfo>>,
);

/// 拉一次实时对端、子网路由与本机 VIP（`easytier-cli` 是阻塞调用，必须挪出 async 上下文）。
async fn refresh_overlay_snapshot(
    provider: &Arc<dyn EasyTierProvider>,
) -> Result<OverlaySnapshot, String> {
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || -> Result<OverlaySnapshot, String> {
        let peers = provider.topology_peers().map_err(|err| err.to_string())?;
        let routes = provider.subnet_routes().map_err(|err| err.to_string())?;
        Ok((peers, routes, provider.local_node()))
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
        // The owner pipe and the control shutdown request both set Stopping.
        // Keep serving until the response has had a chance to flush.
        _ = async {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if state.phase() == Phase::Stopping { break; }
            }
        } => {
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
    use znet_proxy::exit::ExitAcl;

    #[tokio::test]
    async fn speedtest_manager_rebinds_restarts_and_yields_to_shared_exit() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let state_with_exit = |enabled| {
            let mut config =
                ZnetConfig::parse(include_str!("../../../examples/znet.example.toml")).unwrap();
            config.daemon.shared_exits[0].port = DEFAULT_SPEEDTEST_PORT;
            config.daemon.shared_exits[0].enabled = enabled;
            let runtime = Runtime::build(config, Arc::clone(&transport)).unwrap();
            Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)))
        };
        let state = state_with_exit(false);
        let conflict = state_with_exit(true);
        let vip = "127.0.0.1/32".parse::<ipnet::IpNet>().unwrap();
        let addr = SocketAddr::new(vip.addr(), DEFAULT_SPEEDTEST_PORT);
        let endpoint = znet_core::Endpoint::direct(addr);
        let mut manager = SpeedtestServerManager::new(Arc::clone(&transport));

        manager.reconcile(&conflict, Some(vip)).await;
        assert!(manager.task.is_none());
        manager.reconcile(&state, Some(vip)).await;
        assert_eq!(manager.bound_vip, Some(vip.addr()));
        let initial = manager.task.as_ref().unwrap().0.id();
        manager.reconcile(&state, Some(vip)).await;
        assert_eq!(manager.task.as_ref().unwrap().0.id(), initial);

        let task = &manager.task.as_ref().unwrap().0;
        task.abort();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        manager.reconcile(&state, Some(vip)).await;
        assert_ne!(manager.task.as_ref().unwrap().0.id(), initial);

        let next_vip = "::1/128".parse::<ipnet::IpNet>().unwrap();
        manager.reconcile(&state, Some(next_vip)).await;
        assert_eq!(manager.bound_vip, Some(next_vip.addr()));
        assert!(transport.dial(endpoint).await.is_err());

        manager.reconcile(&state, None).await;
        assert!(manager.task.is_none());
        manager.reconcile(&state, Some(vip)).await;
        assert!(transport.dial(endpoint).await.is_ok());
        manager.reconcile(&conflict, Some(vip)).await;
        assert!(manager.task.is_none());
        let shared = transport.listen(endpoint).await.unwrap();
        drop(shared);
        manager.reconcile(&state, Some(vip)).await;
        manager.stop(&state).await;
        assert!(transport.dial(endpoint).await.is_err());
    }

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn socket_phase_error(phase: &str, addr: SocketAddr, err: &std::io::Error) -> String {
        format!(
            "phase={phase} addr={addr} os_error={:?} err={err}",
            err.raw_os_error()
        )
    }

    fn bind_phase_error(phase: &str, addr: SocketAddr, err: &znet_core::NetError) -> String {
        let os_error = match err {
            znet_core::NetError::Io(io_err) => io_err.raw_os_error(),
            _ => None,
        };
        format!("phase={phase} addr={addr} os_error={os_error:?} err={err}")
    }

    fn speedtest_test_state(
        transport: &Arc<dyn Transport>,
        speedtest_port: u16,
        shared_exit_enabled: bool,
    ) -> Arc<DaemonState> {
        let mut config = ZnetConfig::parse(
            r#"
[network]
instance_name = "local"
network_name = "mesh"
virtual_ipv4 = "127.0.0.1/32"

[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();
        config.daemon.shared_exits = vec![znet_daemon::config::SharedExitConfig {
            id: "speedtest-conflict".into(),
            name: "Exit".into(),
            outbound: "direct".into(),
            port: speedtest_port,
            enabled: shared_exit_enabled,
            allowed_peers: vec![],
        }];
        let runtime = Runtime::build(config, Arc::clone(transport)).unwrap();
        let state = Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)));
        state.update_overlay_snapshot(
            vec![znet_overlay::PeerInfo::new(1, "local")
                .with_vip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))],
            Vec::new(),
        );
        state
    }

    fn raw_speedtest_frame(op: u8, duration_ms: u16, session_id: u32) -> [u8; 16] {
        let mut frame = [0u8; 16];
        frame[..8].copy_from_slice(b"ZNETSPD1");
        frame[8] = op;
        frame[10..12].copy_from_slice(&duration_ms.to_be_bytes());
        frame[12..].copy_from_slice(&session_id.to_be_bytes());
        frame
    }

    #[tokio::test]
    async fn speedtest_os_transport_lifecycle_rebind_and_exit_handoff() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use tokio::time::timeout;

        let transport: Arc<dyn Transport> = Arc::new(OsTransport::new());
        let vip = "127.0.0.1/32".parse::<ipnet::IpNet>().unwrap();
        // 仅在首次夹具端口获取阶段允许有界重选；一旦进入交接阶段，绝不重试。
        let mut fixture = None;
        for _ in 0..3 {
            let candidate = free_loopback_port();
            let candidate_state = speedtest_test_state(&transport, candidate, false);
            let mut candidate_mgr =
                SpeedtestServerManager::new(Arc::clone(&transport)).with_port(candidate);
            candidate_mgr.reconcile(&candidate_state, Some(vip)).await;
            if candidate_mgr.task.is_some() {
                fixture = Some((candidate, candidate_state, candidate_mgr));
                break;
            }
            candidate_mgr.stop(&candidate_state).await;
        }
        let (port, state, mut manager) =
            fixture.expect("phase=fixture_acquire: failed to bind any loopback port");
        let addr = SocketAddr::new(vip.addr(), port);
        assert_eq!(state.status().speedtest_listen_error, None);

        let mut conn = timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .unwrap_or_else(|_| panic!("phase=connect addr={addr} timed out"))
            .unwrap_or_else(|err| panic!("{}", socket_phase_error("connect", addr, &err)));
        conn.write_all(&raw_speedtest_frame(1, 1000, 7))
            .await
            .unwrap();
        let mut status = [0u8; 2];
        conn.read_exact(&mut status).await.unwrap();
        assert_eq!(status, [0, 0], "phase=handshake addr={addr}");
        let seq = [0x5au8; 8];
        conn.write_all(&seq).await.unwrap();
        let mut echo = [0u8; 8];
        conn.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, seq, "phase=ping addr={addr}");
        drop(conn);

        // 长下行连接：stop() 返回后必须有界观察连接关闭。
        let mut download = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|err| panic!("{}", socket_phase_error("connect_download", addr, &err)));
        download
            .write_all(&raw_speedtest_frame(3, 15000, 8))
            .await
            .unwrap();
        let mut status = [0u8; 2];
        download.read_exact(&mut status).await.unwrap();
        assert_eq!(status, [0, 0], "phase=download_handshake addr={addr}");
        download.write_all(&[1]).await.unwrap();
        let mut chunk = [0u8; 1024];
        let first = timeout(Duration::from_secs(5), download.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(first > 0, "phase=download_stream addr={addr}");

        manager.stop(&state).await;
        let closed = timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 4096];
            loop {
                match download.read(&mut buf).await {
                    Ok(0) | Err(_) => break true,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "phase=stop_close addr={addr}: connection still open after stop()"
        );

        // 端口已释放：可用真实 OsTransport::listen 同址重绑。
        let rebound = timeout(
            Duration::from_secs(5),
            transport.listen(znet_core::Endpoint::direct(addr)),
        )
        .await
        .unwrap_or_else(|_| panic!("phase=rebind addr={addr} timed out"))
        .unwrap_or_else(|err| panic!("{}", bind_phase_error("rebind", addr, &err)));
        drop(rebound);

        // 直接调用生产入口 reconcile_speedtest_and_exits 验证完整交接链：
        // 1) 测速启动 -> 2) 共享出口启用（测速让位 + 出口接管）-> 3) 共享出口禁用（出口释放 + 测速恢复）。
        let provider: Arc<dyn EasyTierProvider> =
            Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let mut exit_servers = ExitServerManager::default();
        reconcile_speedtest_and_exits(
            &state,
            &mut manager,
            &mut exit_servers,
            &provider,
            Some(vip),
            Some(vip),
        )
        .await;
        assert!(
            manager.task.is_some(),
            "phase=handoff_initial_speedtest addr={addr}: {}",
            state.status().speedtest_listen_error.unwrap_or_default()
        );

        let conflict_state = speedtest_test_state(&transport, port, true);
        reconcile_speedtest_and_exits(
            &conflict_state,
            &mut manager,
            &mut exit_servers,
            &provider,
            Some(vip),
            Some(vip),
        )
        .await;
        assert!(
            manager.task.is_none(),
            "phase=handoff_speedtest_yield addr={addr}: speedtest must yield when shared exit enabled"
        );
        let entry = conflict_state
            .status()
            .shared_exit_status
            .into_iter()
            .find(|entry| entry.port == port)
            .expect("shared exit status should be published");
        assert!(
            entry.running,
            "phase=handoff_exit_takeover addr={addr}: {:?}",
            entry.error
        );
        // 确认真实连接当前由共享出口接管：发送测速握手帧后，共享出口（SOCKS5/ACL）会在超时前关闭或重置连接，不会返回测速 [0, 0]。
        let mut probe_exit = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|err| panic!("{}", socket_phase_error("connect_exit", addr, &err)));
        probe_exit
            .write_all(&raw_speedtest_frame(1, 1000, 10))
            .await
            .unwrap();
        let mut resp = [0u8; 2];
        let exit_reply = timeout(Duration::from_secs(2), probe_exit.read(&mut resp))
            .await
            .unwrap_or_else(|_| {
                panic!("phase=handoff_exit_verify addr={addr}: timed out waiting for shared exit to close/reject probe")
            });
        assert!(
            matches!(exit_reply, Ok(0) | Err(_)),
            "phase=handoff_exit_verify addr={addr}: expected shared exit to close/reset speedtest probe, got {exit_reply:?} ({resp:?})"
        );
        let _ = probe_exit.shutdown().await;
        assert!(
            exit_servers
                .tasks
                .get(&port)
                .is_some_and(|(_, task)| !task.0.is_finished()),
            "phase=handoff_exit_alive addr={addr}: shared exit task exited prematurely"
        );

        // 共享出口禁用：reconcile_speedtest_and_exits 先释放出口端口再恢复测速监听。
        reconcile_speedtest_and_exits(
            &state,
            &mut manager,
            &mut exit_servers,
            &provider,
            Some(vip),
            Some(vip),
        )
        .await;
        assert!(
            state
                .status()
                .shared_exit_status
                .iter()
                .all(|e| e.port != port || !e.running),
            "phase=handoff_exit_released addr={addr}: shared exit should stop"
        );
        assert!(
            manager.task.is_some(),
            "phase=handoff_speedtest_resume addr={addr}: {}",
            state.status().speedtest_listen_error.unwrap_or_default()
        );
        let mut resumed = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|err| panic!("{}", socket_phase_error("reconnect", addr, &err)));
        resumed
            .write_all(&raw_speedtest_frame(1, 1000, 9))
            .await
            .unwrap();
        let mut status = [0u8; 2];
        resumed.read_exact(&mut status).await.unwrap();
        assert_eq!(
            status,
            [0, 0],
            "phase=handoff_speedtest_handshake addr={addr}"
        );
        let _ = resumed.shutdown().await;

        manager.stop(&state).await;
        exit_servers.stop(&state).await;
    }

    #[tokio::test]
    async fn speedtest_os_transport_reports_and_clears_bind_error() {
        // 直接让内核在端口 0 上绑定 blocker，彻底消除先探测再 drop 再 bind 的竞态窗口。
        let blocker = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = blocker.local_addr().unwrap().port();
        let transport: Arc<dyn Transport> = Arc::new(OsTransport::new());
        let vip = "127.0.0.1/32".parse::<ipnet::IpNet>().unwrap();
        let addr = SocketAddr::new(vip.addr(), port);
        let state = speedtest_test_state(&transport, port, false);
        let mut manager = SpeedtestServerManager::new(Arc::clone(&transport)).with_port(port);

        manager.reconcile(&state, Some(vip)).await;
        assert!(
            manager.task.is_none(),
            "phase=bind_conflict addr={addr}: listener should not bind over blocker"
        );
        let error = state
            .status()
            .speedtest_listen_error
            .expect("bind failure should be visible in runtime status");
        assert!(
            error.contains(&addr.to_string()),
            "phase=bind_error addr={addr}: error should name addr, got {error}"
        );
        assert!(
            error.contains("os error"),
            "phase=bind_error addr={addr}: error should include OS error code, got {error}"
        );

        // 停用 overlay / stop() 时必须清除残留的绑定错误。
        manager.stop(&state).await;
        assert_eq!(
            state.status().speedtest_listen_error,
            None,
            "stop() must clear stale speedtest_listen_error"
        );

        // 再次 reconcile 遇到外部占用仍记录错误，释放 blocker 后绑定成功并清空错误。
        manager.reconcile(&state, Some(vip)).await;
        assert_eq!(
            state.status().speedtest_listen_error.as_deref(),
            Some(error.as_str())
        );

        drop(blocker);
        manager.reconcile(&state, Some(vip)).await;
        assert!(
            manager.task.is_some(),
            "phase=bind_after_release addr={addr}: {}",
            state.status().speedtest_listen_error.unwrap_or_default()
        );
        assert_eq!(state.status().speedtest_listen_error, None);
        manager.stop(&state).await;
    }

    #[tokio::test]
    async fn speedtest_retry_gating_rejects_unreleased_or_different_vip() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct CountingAddrInUseTransport {
            inner: znet_transport::MockTransport,
            blocked_ip: IpAddr,
            blocked_listen_calls: Arc<AtomicUsize>,
        }
        impl Transport for CountingAddrInUseTransport {
            fn name(&self) -> &'static str {
                "counting-mock"
            }
            fn dial(
                &self,
                dst: znet_core::Endpoint,
            ) -> znet_transport::BoxFuture<'_, znet_core::NetResult<znet_transport::BoxStreamConn>>
            {
                self.inner.dial(dst)
            }
            fn listen(
                &self,
                local: znet_core::Endpoint,
            ) -> znet_transport::BoxFuture<
                '_,
                znet_core::NetResult<znet_transport::BoxStreamAcceptor>,
            > {
                if let znet_core::Endpoint::Direct { addr } = local {
                    if addr.ip() == self.blocked_ip {
                        self.blocked_listen_calls.fetch_add(1, Ordering::SeqCst);
                        return Box::pin(async {
                            Err(znet_core::NetError::Io(std::io::Error::new(
                                std::io::ErrorKind::AddrInUse,
                                "simulated external port occupant",
                            )))
                        });
                    }
                }
                self.inner.listen(local)
            }
            fn bind_udp(
                &self,
                local: znet_core::Endpoint,
            ) -> znet_transport::BoxFuture<
                '_,
                znet_core::NetResult<Box<dyn znet_transport::Datagram>>,
            > {
                self.inner.bind_udp(local)
            }
        }

        let blocked_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let calls = Arc::new(AtomicUsize::new(0));
        let transport: Arc<dyn Transport> = Arc::new(CountingAddrInUseTransport {
            inner: znet_transport::MockTransport::new(),
            blocked_ip,
            blocked_listen_calls: Arc::clone(&calls),
        });
        let vip_v4 = "127.0.0.1/32".parse::<ipnet::IpNet>().unwrap();
        let vip_v6 = "::1/128".parse::<ipnet::IpNet>().unwrap();
        let state = speedtest_test_state(&transport, DEFAULT_SPEEDTEST_PORT, false);
        let conflict = speedtest_test_state(&transport, DEFAULT_SPEEDTEST_PORT, true);
        let provider: Arc<dyn EasyTierProvider> =
            Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let mut exit_servers = ExitServerManager::default();
        let mut manager = SpeedtestServerManager::new(Arc::clone(&transport));

        // 1) 配置先切到冲突再切回非冲突，但 exit_servers 实际没有任何该端口任务 -> 不得放宽重试（仅调用 1 次）。
        manager.reconcile(&conflict, Some(vip_v4)).await;
        reconcile_speedtest_and_exits(
            &state,
            &mut manager,
            &mut exit_servers,
            &provider,
            Some(vip_v4),
            Some(vip_v4),
        )
        .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "without an actually released exit task, AddrInUse must not retry"
        );

        // 2) 先在 ::1 成功监听，再切到不同的 VIP 127.0.0.1（被外部占用）-> 旧 VIP 不同，不得放宽重试（再调用 1 次）。
        manager.reconcile(&state, Some(vip_v6)).await;
        assert_eq!(manager.bound_vip, Some(vip_v6.addr()));
        manager.reconcile(&state, Some(vip_v4)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "changing VIP must not trigger same-address AddrInUse retries"
        );
        manager.stop(&state).await;
    }

    #[test]
    fn shared_exit_catalog_reports_configured_capabilities() {
        let mut config =
            ZnetConfig::parse(include_str!("../../../examples/znet.example.toml")).unwrap();
        config.urltest[0].nodes = vec!["openclash".into(), "anytls-hk".into()];
        for outbound in &mut config.outbounds {
            if let znet_daemon::config::OutboundConfig::AnyTls { udp, .. } = outbound {
                *udp = false;
            }
        }
        for (id, outbound, port) in [
            ("http", "openclash", 10810),
            ("anytls", "anytls-hk", 10811),
            ("urltest", "auto-oversea", 10812),
        ] {
            let mut exit = config.daemon.shared_exits[1].clone();
            exit.id = id.into();
            exit.outbound = outbound.into();
            exit.port = port;
            config.daemon.shared_exits.push(exit);
        }
        let vip = config.network.virtual_ipv4.addr();
        let runtime =
            Runtime::build(config, Arc::new(znet_transport::MockTransport::new())).unwrap();
        assert_eq!(
            runtime.router().resolve_node("auto-oversea").as_deref(),
            Some("openclash")
        );
        let listeners = exit_listeners(
            &runtime,
            vip,
            Some("direct"),
            Arc::new(RwLock::new(Vec::new())),
            Default::default(),
        );
        let ExitListener::Discovery { configured, .. } =
            listeners[&DEFAULT_EXIT_DISCOVERY_PORT].as_ref()
        else {
            panic!("expected a discovery listener");
        };
        let capabilities: Vec<_> = configured
            .iter()
            .map(|entry| {
                (
                    entry.exit.id.as_str(),
                    entry.exit.auth_required,
                    entry.exit.udp,
                )
            })
            .collect();
        assert_eq!(
            capabilities,
            [
                ("default", true, true),
                ("direct", true, true),
                ("atrust", true, true),
                ("http", true, false),
                ("anytls", true, false),
                ("urltest", true, false),
            ]
        );
    }

    #[test]
    fn default_shared_exit_keeps_display_name_distinct_from_router_outbound() {
        let config =
            ZnetConfig::parse(include_str!("../../../examples/znet.example.toml")).unwrap();
        let runtime =
            Runtime::build(config, Arc::new(znet_transport::MockTransport::new())).unwrap();
        let vip = runtime.config().network.virtual_ipv4.addr();
        let listeners = exit_listeners(
            &runtime,
            vip,
            Some("__builtin-direct"),
            Arc::new(RwLock::new(Vec::new())),
            Default::default(),
        );
        let ExitListener::Routed { advertised, .. } = listeners[&DEFAULT_PEER_EXIT_PORT].as_ref()
        else {
            panic!("expected a routed listener");
        };
        assert_eq!(advertised.exit.outbound, "direct");
        assert_eq!(advertised.router_outbound, "__builtin-direct");
    }

    fn advertised_ports(manager: &ExitServerManager) -> Vec<u16> {
        manager
            .active
            .read()
            .unwrap()
            .iter()
            .map(|entry| entry.exit.port)
            .collect()
    }

    #[cfg(any(target_os = "macos", windows))]
    #[tokio::test]
    async fn desktop_exits_wait_for_a_live_vip_and_withdraw_when_it_disappears() {
        let provider: Arc<dyn EasyTierProvider> =
            Arc::new(SubprocessEasyTierProvider::new("unused"));
        let transport: Arc<dyn Transport> = Arc::new(OsTransport::new());
        let port = free_loopback_port();
        let state = speedtest_test_state(&transport, port, true);
        let vip = "127.0.0.1/32".parse::<ipnet::IpNet>().unwrap();
        let overlay = Arc::new(OverlayOsTransport::new());
        let mut exits = ExitServerManager::default();
        state.set_overlay_status(true, None);
        // A configured address found on loopback must not pass the TUN check.
        assert!(!refresh_overlay_transport(
            &state,
            &provider,
            &overlay,
            Some(vip)
        ));
        assert!(state.overlay_transport().is_none());
        // Inject the post-check address at the listener boundary. A real local
        // socket verifies publication, withdrawal, and re-binding.
        for live in [None, Some(vip), None, Some(vip), None] {
            exits.reconcile(&state, &provider, live).await;
            let addr = (std::net::Ipv4Addr::LOCALHOST, port);
            if live.is_some() {
                assert_eq!(advertised_ports(&exits), vec![port]);
                assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
            } else {
                assert!(exits.tasks.is_empty());
                assert!(advertised_ports(&exits).is_empty());
                assert!(state.status().shared_exit_status.is_empty());
                assert!(std::net::TcpListener::bind(addr).is_ok());
            }
        }
    }

    #[tokio::test]
    async fn shared_exit_reconciliation_preserves_unaffected_listeners() {
        use znet_daemon::config::SharedExitConfig;
        use znet_transport::MockTransport;

        let first_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let blocked_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let first = first_socket.local_addr().unwrap().port();
        let second = blocked_socket.local_addr().unwrap().port();
        drop(first_socket);
        let mut config = ZnetConfig::parse(
            r#"
[network]
instance_name = "local"
network_name = "mesh"
virtual_ipv4 = "127.0.0.1/32"

[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();
        config.daemon.shared_exits = [first, second]
            .into_iter()
            .map(|port| SharedExitConfig {
                id: format!("exit-{port}"),
                name: format!("Exit {port}"),
                outbound: "direct".into(),
                port,
                enabled: true,
                allowed_peers: vec![],
            })
            .collect();
        let provider: Arc<dyn EasyTierProvider> =
            Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let state_for = |config: &ZnetConfig| {
            let runtime = Runtime::build(config.clone(), transport.clone()).unwrap();
            DaemonState::new().with_runtime(Arc::new(runtime))
        };
        let mut manager = ExitServerManager::default();
        let state = state_for(&config);
        manager.reconcile(&state, &provider, None).await;
        let first_id = manager.tasks[&first].1 .0.id();
        let discovery_id = manager.tasks[&DEFAULT_EXIT_DISCOVERY_PORT].1 .0.id();
        // Discovery 目录只包含真实绑定成功的出口：`second` 的端口被占用，不能对外广告。
        assert_eq!(advertised_ports(&manager), vec![first]);
        state
            .runtime()
            .unwrap()
            .update_physical_dns(vec![SocketAddr::from(([192, 0, 2, 53], 53))]);
        let previous_router = manager.router.read().unwrap().clone();
        manager.reconcile(&state, &provider, None).await;
        assert!(!Arc::ptr_eq(
            &previous_router,
            &manager.router.read().unwrap()
        ));
        assert_eq!(manager.tasks[&first].1 .0.id(), first_id);
        assert_eq!(
            manager.tasks[&DEFAULT_EXIT_DISCOVERY_PORT].1 .0.id(),
            discovery_id
        );
        assert!(!manager.tasks.contains_key(&second));
        assert_eq!(advertised_ports(&manager), vec![first]);
        let status = state.status();
        assert!(status.discovery_running);
        assert!(status.discovery_error.is_none());
        assert_eq!(status.shared_exit_status.len(), 2);
        for (port, running) in [(first, true), (second, false)] {
            let entry = status
                .shared_exit_status
                .iter()
                .find(|entry| entry.port == port)
                .unwrap();
            assert_eq!(entry.id, format!("exit-{port}"));
            assert_eq!(entry.listen_addr, format!("127.0.0.1:{port}"));
            assert_eq!(entry.running, running);
            assert_eq!(entry.error.is_none(), running);
        }

        drop(blocked_socket);
        let previous_router = manager.router.read().unwrap().clone();
        config.daemon.mtu += 1;
        let state = state_for(&config);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                manager.reconcile(&state, &provider, None).await;
                if manager.tasks.contains_key(&second) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!Arc::ptr_eq(
            &previous_router,
            &manager.router.read().unwrap()
        ));
        assert_eq!(manager.tasks[&first].1 .0.id(), first_id);
        assert_eq!(
            manager.tasks[&DEFAULT_EXIT_DISCOVERY_PORT].1 .0.id(),
            discovery_id
        );
        let second_id = manager.tasks[&second].1 .0.id();
        let mut active_ports = [first, second];
        active_ports.sort();
        assert_eq!(advertised_ports(&manager), active_ports.to_vec());
        assert!(state
            .status()
            .shared_exit_status
            .iter()
            .all(|entry| entry.running && entry.error.is_none()));

        config.daemon.shared_exits[0].allowed_peers = vec!["10.144.0.3".parse().unwrap()];
        let updated = state_for(&config);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                manager.reconcile(&updated, &provider, None).await;
                if manager.tasks.contains_key(&first)
                    && manager.tasks.contains_key(&DEFAULT_EXIT_DISCOVERY_PORT)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("updated listeners should rebind");
        assert_ne!(manager.tasks[&first].1 .0.id(), first_id);
        assert_eq!(manager.tasks[&second].1 .0.id(), second_id);
        let updated_discovery_id = manager.tasks[&DEFAULT_EXIT_DISCOVERY_PORT].1 .0.id();
        assert_ne!(updated_discovery_id, discovery_id);

        config.daemon.shared_exits.remove(0);
        manager
            .reconcile(&state_for(&config), &provider, None)
            .await;
        assert!(!manager.tasks.contains_key(&first));
        tokio::time::timeout(Duration::from_secs(2), async {
            while std::net::TcpListener::bind(("127.0.0.1", first)).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            while !manager.tasks.contains_key(&DEFAULT_EXIT_DISCOVERY_PORT) {
                manager
                    .reconcile(&state_for(&config), &provider, None)
                    .await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("removed port should be released and discovery should rebind");
        assert_eq!(manager.tasks[&second].1 .0.id(), second_id);
        assert_ne!(
            manager.tasks[&DEFAULT_EXIT_DISCOVERY_PORT].1 .0.id(),
            updated_discovery_id
        );
        manager.stop(&state).await;
        let status = state.status();
        assert!(status.shared_exit_status.is_empty());
        assert!(!status.discovery_running);
        assert!(status.discovery_error.is_none());
        assert!(manager.active.read().unwrap().is_empty());
        assert!(!manager.tasks.contains_key(&DEFAULT_EXIT_DISCOVERY_PORT));
    }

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
    fn privileged_provider_uses_only_the_executable_sibling() {
        let mut args = parse_args(["--service", "--config", "test.toml"])
            .unwrap()
            .unwrap();
        assert_eq!(ExecutionMode::detect(&args), ExecutionMode::Privileged);
        args.dry_run = true;
        assert_eq!(ExecutionMode::detect(&args), ExecutionMode::DryRun);
        let mut config =
            ZnetConfig::parse(include_str!("../../../examples/znet.example.toml")).unwrap();
        let custom = PathBuf::from("custom/core");
        config.daemon.easytier_bin = Some(custom.clone());
        for mode in [ExecutionMode::User, ExecutionMode::DryRun] {
            assert_eq!(mode.easytier_bin(&config).unwrap(), custom);
        }
        let sibling = std::env::current_exe()
            .unwrap()
            .with_file_name(if cfg!(windows) {
                "easytier-core.exe"
            } else {
                "easytier-core"
            });
        assert_eq!(
            ExecutionMode::Privileged.easytier_bin(&config).unwrap(),
            sibling
        );
        config.daemon.easytier_bin = None;
        assert_eq!(
            ExecutionMode::Privileged.easytier_bin(&config).unwrap(),
            sibling
        );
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
        let test_bin = std::env::current_exe().unwrap();
        let quoted = test_bin.to_str().unwrap().replace('\'', "'\\''");
        std::fs::write(&path, format!("#!/bin/sh\nexport ZNET_TEST_RPC={port}\nexec '{quoted}' --exact tests::fake_rpc_child\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let provider = Arc::new(SubprocessEasyTierProvider::new(&path));
        let config = znet_daemon::config::NetworkConfig {
            listeners: vec!["tcp://127.0.0.1:11010".into()],
            rpc_portal: format!("127.0.0.1:{port}"),
            ..znet_daemon::config::NetworkConfig::default()
        };
        let cfg = config.to_easytier().unwrap();
        assert!(provider
            .start(&cfg)
            .unwrap_err()
            .to_string()
            .contains("already in use"));
        drop(listener);
        provider.start(&cfg).unwrap();
        assert!(provider.is_running());
        let session = OverlaySession(Arc::clone(&provider) as Arc<dyn EasyTierProvider>);
        drop(session);
        assert!(!provider.is_running());
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn fake_rpc_child() {
        if let Ok(port) = std::env::var("ZNET_TEST_RPC") {
            let _socket = std::net::TcpListener::bind(format!("127.0.0.1:{port}")).unwrap();
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    #[tokio::test]
    async fn overlay_supervisor_restarts_with_updated_symmetric_hole_punching_policy() {
        let config = ZnetConfig::parse(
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
        let runtime =
            Runtime::build(config, Arc::new(znet_transport::MockTransport::new())).unwrap();
        let state = Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)));
        let provider = Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let notify = Arc::new(Notify::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = spawn_overlay_supervisor(
            state.clone(),
            Some(provider.clone()),
            notify.clone(),
            stop.clone(),
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !state.status().overlay_running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let initial = provider.started_config().unwrap();
        assert!(initial.disable_sym_hole_punching);
        assert!(!initial.no_tun);

        let response = znet_daemon::api::handle(
            &state,
            &znet_daemon::api::Request::SetSymHolePunching { enabled: true },
        );
        assert!(response.ok, "{response:?}");
        notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while provider.started_config().unwrap().disable_sym_hole_punching {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(provider.start_calls(), 2);
        assert_eq!(provider.stop_calls(), 1);

        stop.store(true, std::sync::atomic::Ordering::Release);
        notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn discovery_can_run_without_shared_exits() {
        let state = overlay_test_state();
        let mut manager = ExitServerManager::default();
        let vip = IpAddr::from([127, 0, 0, 1]);
        let runtime = state.runtime().unwrap();
        let transport = Arc::new(znet_transport::MockTransport::new());
        let desired = || {
            exit_listeners(
                &runtime,
                vip,
                None,
                manager.active.clone(),
                manager.remote.clone(),
            )
        };
        assert!(desired().is_empty());
        state.set_remote_control_status(true, None);
        *manager.remote.write().unwrap() =
            Some(znet_daemon::exit_server::RemoteControlDiscoveryInfo {
                port: 10798,
                allowed_peers: vec![vip.into()],
            });
        let listeners = desired();
        assert_eq!(listeners.len(), 1);
        manager
            .apply(&state, listeners.clone(), transport.clone(), false)
            .await;
        assert!(manager.tasks.contains_key(&DEFAULT_EXIT_DISCOVERY_PORT));
        state.set_remote_control_status(false, None);
        manager.apply(&state, listeners, transport, false).await;
        assert!(manager.tasks.is_empty());
    }
    #[tokio::test]
    async fn remote_manager_rebinds_on_interface_key_and_acl_changes() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let state = overlay_test_state();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let addr = tokio::net::TcpListener::bind((ip, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let binding = |n| Some((addr, std::num::NonZeroU32::new(n).unwrap()));
        let mut manager = RemoteControlManager::default();
        let configure = |key: &str, peer: IpAddr| {
            state
                .update_config(None, |c| {
                    let remote = &mut c.daemon.remote_control;
                    remote.enabled = true;
                    remote.port = addr.port();
                    remote.allowed_peers = vec![peer.into()];
                    remote.secret = key.repeat(32);
                    Ok(())
                })
                .unwrap();
            state.runtime().unwrap().config().daemon.clone()
        };
        let hello = || async {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut line = String::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                BufReader::new(stream).read_line(&mut line),
            )
            .await
            .unwrap()
            .unwrap();
            line
        };
        let daemon = configure("ab", ip);
        manager.apply(&state, &daemon, binding(1)).await;
        assert!(!state.remote_control_running());
        state.set_overlay_status(true, None);
        state.update_overlay_snapshot(
            vec![znet_overlay::PeerInfo::new(2, "peer").with_vip(ip)],
            vec![],
        );
        manager.apply(&state, &daemon, binding(1)).await;
        assert!(state.remote_control_running());
        let id = manager.active.as_ref().unwrap().3.id();
        assert!(
            znet_daemon::api::decode_control_challenge(&"ab".repeat(32), &hello().await).is_ok()
        );
        manager.apply(&state, &daemon, binding(2)).await;
        assert_ne!(id, manager.active.as_ref().unwrap().3.id());
        let daemon = configure("cd", ip);
        manager.apply(&state, &daemon, binding(2)).await;
        let challenge = hello().await;
        assert!(znet_daemon::api::decode_control_challenge(&"ab".repeat(32), &challenge).is_err());
        assert!(znet_daemon::api::decode_control_challenge(&"cd".repeat(32), &challenge).is_ok());
        let daemon = configure("cd", IpAddr::from([10, 0, 0, 3]));
        manager.apply(&state, &daemon, binding(2)).await;
        assert!(hello().await.is_empty());
        manager.apply(&state, &daemon, None).await;
        assert!(!state.remote_control_running());
        assert!(manager.discovery.read().unwrap().is_none());
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
    fn overlay_test_state() -> Arc<DaemonState> {
        let config = ZnetConfig::parse(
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
        let runtime =
            Runtime::build(config, Arc::new(znet_transport::MockTransport::new())).unwrap();
        Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)))
    }

    #[tokio::test]
    async fn overlay_hot_restart_retries_stop_before_retrying_start() {
        let state = overlay_test_state();
        let provider = Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let handle = spawn_overlay_supervisor(
            state.clone(),
            Some(provider.clone()),
            Arc::default(),
            Arc::default(),
        );
        tokio::time::timeout(Duration::from_secs(6), async {
            while !state.status().overlay_running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            provider.fail_next_stop("stop blocked");
            provider.fail_next_start("start failed");
            state.set_network_config("mesh", None, vec![], vec![]);
            while state.status().overlay_error.as_deref() != Some("stop blocked") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(provider.start_calls(), 1);
            assert!(provider.status().unwrap().running);
            while state.status().overlay_error.as_deref() != Some("start failed") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(provider.stop_calls(), 2);
            assert_eq!(provider.start_calls(), 2);
            assert!(!provider.status().unwrap().running);
            while !state.status().overlay_running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(provider.start_calls(), 3);
            state.set_phase(Phase::Stopping);
            handle.await.unwrap();
        })
        .await
        .unwrap();
    }

    async fn check_overlay_start_retry(change_config: bool) {
        let state = overlay_test_state();
        let provider =
            Arc::new(znet_overlay::mock::MockEasyTierProvider::new().failing_start("once"));
        let notify = Arc::new(Notify::new());
        let handle = spawn_overlay_supervisor(
            state.clone(),
            Some(provider.clone()),
            notify.clone(),
            Arc::default(),
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while state.status().overlay_error.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(provider.start_calls(), 1);
        notify.notify_one(); // a plain reprobe must not skip backoff
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(provider.start_calls(), 1);
        if change_config {
            let response = znet_daemon::api::handle(
                &state,
                &znet_daemon::api::Request::SetSymHolePunching { enabled: true },
            );
            assert!(response.ok);
        }
        let wait = if change_config { 600 } else { 2000 };
        tokio::time::timeout(Duration::from_millis(wait), async {
            while !state.status().overlay_running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(provider.start_calls(), 2);
        assert_eq!(
            provider.started_config().unwrap().disable_sym_hole_punching,
            !change_config
        );
        state.set_phase(Phase::Stopping);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn rapid_exits_back_off_even_after_successful_start() {
        let state = overlay_test_state();
        let provider = Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let notify = Arc::new(Notify::new());
        let task = spawn_overlay_supervisor(
            state.clone(),
            Some(provider.clone()),
            notify.clone(),
            Arc::default(),
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            for n in 1..=2 {
                while !state.status().overlay_running {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                provider.stop().unwrap();
                notify.notify_one();
                while state.status().overlay_running {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                notify.notify_one();
                tokio::time::sleep(Duration::from_millis(if n == 1 { 150 } else { 1250 })).await;
                assert_eq!(provider.start_calls(), n);
            }
            state.set_phase(Phase::Stopping);
            notify.notify_one();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn overlay_supervisor_retries_failed_start() {
        check_overlay_start_retry(false).await;
    }

    #[tokio::test]
    async fn overlay_config_change_interrupts_backoff() {
        check_overlay_start_retry(true).await;
    }

    #[tokio::test]
    async fn overlay_supervisor_survives_initial_stopped_phase() {
        let provider: Arc<dyn EasyTierProvider> =
            Arc::new(znet_overlay::mock::MockEasyTierProvider::new());
        let state = Arc::new(DaemonState::new());
        assert_eq!(state.phase(), Phase::Stopped);
        let notify = Arc::new(Notify::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = spawn_overlay_supervisor(
            Arc::clone(&state),
            Some(Arc::clone(&provider)),
            Arc::clone(&notify),
            Arc::clone(&stop),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !handle.is_finished(),
            "supervisor must not exit while DaemonState is in initial Stopped phase"
        );
        stop.store(true, std::sync::atomic::Ordering::Release);
        notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("supervisor should exit when stop is signalled")
            .unwrap();
    }

    #[test]
    fn overlay_config_clamps_mtu_for_udp_encapsulation_headroom() {
        let mut network = znet_daemon::config::NetworkConfig {
            mtu: 1380,
            ..Default::default()
        };
        let clamped = overlay_config(&network, 1380).unwrap();
        assert_eq!(clamped.mtu, 1280);

        let wider = overlay_config(&network, 1500).unwrap();
        assert_eq!(wider.mtu, 1380);

        network.mtu = 1200;
        let smaller = overlay_config(&network, 1380).unwrap();
        assert_eq!(smaller.mtu, 1200);
    }
}
