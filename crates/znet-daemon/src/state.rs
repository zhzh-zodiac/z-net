//! 守护进程状态。
//!
//! 一份 `DaemonState` 就是「CLI / UI 能看到的一切」：阶段、TUN、组网对端与路由、
//! 默认出口、场景开关、连接计数。
//!
//! 设计要点：
//!
//! - **单一写锁**：所有字段在一个 `Mutex` 里，快照与变更是同一把锁，不会出现
//!   「status 里 exit 已改、scenes 还是旧值」的撕裂读；
//! - **变更即收敛**：场景开关 / 切出口会推进 `epoch` 并清零连接计数——对应架构里
//!   「切换时主动中断受影响的存量长连接」（`ARCHITECTURE.md` §2.3）；
//! - **可判定错误**：未知出口名 / 未知场景 ID 返回 `NetError::Config`，
//!   由控制 API 原样转成错误响应，不静默接受。

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_core::{NetError, NetResult, Outbound, SceneRuleGroup};
use znet_overlay::{OverlayRoutes, PeerInfo, SubnetRoute};

use crate::conns::{ConnectionRecord, ConnectionRegistry, ConnectionSnapshot, DnsCachePurge};

/// 宿主机设置只能从 daemon 启动配置继承，不能由控制面 Reload 重新指定。
#[derive(Debug, PartialEq, Eq)]
struct HostSettings {
    remote_control: crate::config::RemoteControlConfig,
    easytier_bin: Option<PathBuf>,
    socket: Option<PathBuf>,
    easytier_socks5_port: Option<u16>,
    db_path: String,
    web_listen: Option<String>,
    raw_toml: Option<String>,
}

impl HostSettings {
    fn from_config(config: &crate::config::ZnetConfig) -> Self {
        Self {
            remote_control: config.daemon.remote_control.clone(),
            easytier_bin: config.daemon.easytier_bin.clone(),
            socket: config.daemon.socket.clone(),
            easytier_socks5_port: config.daemon.easytier_socks5_port,
            db_path: config.metrics.db_path.clone(),
            web_listen: config.metrics.web_listen.clone(),
            raw_toml: config.network.raw_toml.clone(),
        }
    }

    fn apply(self, config: &mut crate::config::ZnetConfig) {
        config.daemon.remote_control = self.remote_control;
        config.daemon.easytier_bin = self.easytier_bin;
        config.daemon.socket = self.socket;
        config.daemon.easytier_socks5_port = self.easytier_socks5_port;
        config.metrics.db_path = self.db_path;
        config.metrics.web_listen = self.web_listen;
        config.network.raw_toml = self.raw_toml;
    }
}

fn default_true() -> bool {
    true
}

/// 守护进程阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// 未启动。
    Stopped,
    /// 正在拉起 TUN / EasyTier。
    Starting,
    /// 正常运行。
    Running,
    /// 正在退出并还原系统状态。
    Stopping,
    /// 运行中但能力受限（例如 EasyTier 未接入真实数据面）。
    Degraded,
    /// 用户主动暂停接管：系统路由 / DNS 已还原，daemon 与 UI 仍在运行。
    Paused,
    Restoring,
    RestoreFailed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Stopped => "stopped",
            Phase::Starting => "starting",
            Phase::Running => "running",
            Phase::Stopping => "stopping",
            Phase::Degraded => "degraded",
            Phase::Paused => "paused",
            Phase::Restoring => "restoring",
            Phase::RestoreFailed => "restore-failed",
        }
    }
}

/// 一条路由的展示项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub cidr: String,
    /// `virtual` / `home-subnet` / `exit-node`。
    pub kind: String,
    pub via_peer: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_vip: Option<String>,
}

impl RouteEntry {
    fn from_route(route: &SubnetRoute) -> Self {
        Self {
            cidr: route.cidr.to_string(),
            kind: route.kind.as_str().to_owned(),
            via_peer: route.via_peer,
            via_vip: route.via_vip.map(|ip| ip.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedExitRuntimeStatus {
    pub id: String,
    pub port: u16,
    pub listen_addr: String,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharingAclStatus {
    #[serde(default)]
    pub allow_any: bool,
    #[serde(default = "default_true")]
    pub allow_loopback: bool,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default)]
    pub auth_required: bool,
}

impl Default for SharingAclStatus {
    fn default() -> Self {
        Self::from(&crate::config::ExitAclConfig::default())
    }
}

impl From<&crate::config::ExitAclConfig> for SharingAclStatus {
    fn from(acl: &crate::config::ExitAclConfig) -> Self {
        Self {
            allow_any: acl.allow_any,
            allow_loopback: acl.allow_loopback,
            peers: acl.peers.clone(),
            username: acl.username.clone(),
            auth_required: acl.username.is_some() && acl.password.is_some(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteControlStatus {
    pub enabled: bool,
    pub running: bool,
    pub port: u16,
    pub allowed_peers: Vec<IpNet>,
    pub max_sharing_peers: Vec<IpNet>,
    pub has_secret: bool,
    pub error: Option<String>,
}

/// 自动直连当前实际使用的物理网口，仅供本机展示，不写入线路配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectInterfaceInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
}

/// `status` 报告。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    #[serde(default)]
    pub auto_takeover: bool,
    #[serde(default)]
    pub takeover_requested: bool,
    #[serde(default)]
    pub overlay_snapshot_fresh: bool,
    // Added to the local socket response explicitly, never forwarded remotely.
    #[serde(skip)]
    pub(crate) mesh_session: Option<String>,
    #[serde(skip)]
    pub(crate) local_peer_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_control: Option<RemoteControlStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<crate::diagnostics::DiagnosticsSummary>,
    pub phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<String>,
    /// EasyTier 真实数据面是否已接入（Wave 1 恒为 `false`）。
    pub overlay_wired: bool,
    /// 平台实现形态（`macos-utun`）。
    pub platform: String,
    /// 本平台是否已能创建真实 TUN。
    pub tun_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_interface: Option<DirectInterfaceInfo>,
    /// Configured policies in display order, independent of probe history.
    #[serde(default)]
    pub urltest_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<PeerInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenes: Vec<SceneRuleGroup>,
    #[serde(default)]
    pub scene_groups: Vec<serde_json::Value>,
    /// 当前活跃连接数（切换场景 / 出口时清零）。
    pub connections: usize,
    /// 配置世代：每次「需要收敛存量连接」的变更 +1。
    pub epoch: u64,
    /// 当前是否真正处于单 TUN 接管状态（暂停后为 `false`）。
    #[serde(default)]
    pub takeover: bool,
    /// 当前本机节点名（EasyTier `instance_name` / `hostname`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_name: Option<String>,
    /// 当前组网名；未加入任何组网时为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    /// 配置里的静态对端（`tcp://router.lan:11020`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers_config: Vec<String>,
    /// 本机向组网发布的子网。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnets_config: Vec<String>,
    /// EasyTier 子进程是否正在运行。
    #[serde(default)]
    pub overlay_running: bool,
    #[serde(default = "default_true")]
    pub overlay_enabled: bool,
    #[serde(default = "default_true")]
    pub disable_sym_hole_punching: bool,
    #[serde(default)]
    pub latency_first: bool,
    #[serde(default)]
    pub enable_kcp_proxy: bool,
    #[serde(default)]
    pub enable_exit_node: bool,
    #[serde(default)]
    pub shared_exits: Vec<crate::config::SharedExitConfig>,
    #[serde(default)]
    pub shared_exit_status: Vec<SharedExitRuntimeStatus>,
    #[serde(default)]
    pub discovery_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_error: Option<String>,
    /// 最近一次测速监听绑定失败原因（含 addr 与 OS 错误码），成功绑定时清空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speedtest_listen_error: Option<String>,
    #[serde(default)]
    pub sharing_acl: SharingAclStatus,
    /// 最近一次启动覆盖网失败的原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_error: Option<String>,
    /// 最近一次开启单 TUN 接管失败的原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_error: Option<String>,
    /// The failure that left system changes pending restoration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_error: Option<String>,
    #[serde(default)]
    pub restore_retry_pending: bool,
    /// 诊断日志开关状态。
    #[serde(default)]
    pub debug_logging: bool,
    /// 诊断日志文件路径（若已配置）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    /// 当前运行中的 `znetd` 二进制指纹（`<size>:<mtime_secs>`），供 UI 跨平台检测旧版后台服务。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_fingerprint: Option<String>,
}

/// 场景开关结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneToggleOutcome {
    pub id_hash: u64,
    pub enabled: bool,
    /// 是否真的发生了状态变化（`false` 表示无需收敛连接）。
    pub changed: bool,
    /// 变更后推进到的配置世代。
    pub epoch: u64,
    /// 因本次开关被主动断开的存量连接数。
    pub connections_cancelled: usize,
}

/// `reload` 结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadOutcome {
    pub epoch: u64,
    pub outbounds: Vec<String>,
    pub scenes: usize,
    pub connections_cancelled: usize,
    pub dns_cleared: bool,
    /// 运行期是否已重建（`--dry-run` 未挂 Runtime 时为 `false`）。
    pub runtime_rebuilt: bool,
}

struct MeshSource {
    provider: std::sync::Weak<dyn znet_overlay::EasyTierProvider>,
    local_peer_id: Option<u64>,
}

struct Inner {
    phase: Phase,
    tun: Option<String>,
    virtual_ipv4: Option<IpNet>,
    peers: Vec<PeerInfo>,
    routes: Vec<SubnetRoute>,
    outbounds: Vec<Outbound>,
    exit: Option<String>,
    direct_interface: Option<DirectInterfaceInfo>,
    scenes: Vec<SceneRuleGroup>,
    epoch: u64,
    tun_available: bool,
    /// 用户是否希望接管（默认 `true`）；暂停 / 恢复只改这个开关。
    takeover_desired: bool,
    /// `SetTakeover` 轻量持久化覆盖值（不改内存 Runtime config，避免触发全量重建或误收敛）。
    auto_takeover_override: Option<bool>,
    /// 数据面是否已真正接管系统路由 / DNS。
    takeover_active: bool,
    /// 组网名 / 本机节点名 / 静态对端 / 发布子网（`status` 与后台 supervisor 都读这份）。
    instance_name: Option<String>,
    network_name: Option<String>,
    peers_config: Vec<String>,
    subnets_config: Vec<String>,
    /// EasyTier 子进程状态（由后台 supervisor 维护）。
    remote_control_running: bool,
    remote_control_error: Option<String>,
    peers_at: Option<std::time::Instant>,
    overlay_running: bool,
    overlay_error: Option<String>,
    shared_exit_status: Vec<SharedExitRuntimeStatus>,
    discovery_running: bool,
    discovery_error: Option<String>,
    speedtest_listen_error: Option<String>,
    takeover_error: Option<String>,
    restore_error: Option<String>,
    restore_retry_pending: bool,
    /// 组网配置世代：`net join` 每次推进它，触发 supervisor 热重启 EasyTier。
    overlay_generation: u64,
    overlay_session: u64,
    mesh: Option<MeshSource>,
}

pub(crate) struct NetworkResetGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for NetworkResetGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub type RestoreAction = Box<dyn FnMut() -> Result<(), String> + Send>;

pub fn retry_pending_restore(pending: &Mutex<Option<RestoreAction>>) -> Result<(), String> {
    let mut pending = pending.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(restore) = pending.as_mut() {
        restore()?;
        *pending = None;
    }
    Ok(())
}

struct UpdaterStreamBridge {
    inner: tokio::io::DuplexStream,
    pumps: [tokio::task::JoinHandle<()>; 2],
}

impl Drop for UpdaterStreamBridge {
    fn drop(&mut self) {
        for handle in &self.pumps {
            handle.abort();
        }
    }
}

impl tokio::io::AsyncRead for UpdaterStreamBridge {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for UpdaterStreamBridge {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct UpdaterProxyDialer(Arc<Mutex<Option<Arc<crate::runtime::Runtime>>>>);

impl znet_updater::http::Dialer for UpdaterProxyDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = znet_updater::http::DialOutcome> + Send + 'a>,
    > {
        use znet_updater::http::DialOutcome;
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Some(runtime) = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
                return DialOutcome::Unavailable;
            };
            if !runtime.has_proxy_exit() {
                return DialOutcome::Unavailable;
            }
            let conn = match runtime.dial_proxy(host, port).await {
                Ok(conn) => conn,
                Err(err) => return DialOutcome::Failed(err.to_string()),
            };
            let Some((mut read, mut write)) = conn.split_conn() else {
                return DialOutcome::Failed("proxy stream does not support split_conn".to_owned());
            };
            let (inner, bridge) = tokio::io::duplex(64 * 1024);
            let (mut rx, mut tx) = tokio::io::split(bridge);
            let download = tokio::spawn(async move {
                let mut buffer = vec![0; 16 * 1024];
                loop {
                    match read.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = tx.shutdown().await;
            });
            let upload = tokio::spawn(async move {
                let mut buffer = vec![0; 16 * 1024];
                loop {
                    match rx.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if write.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = write.shutdown().await;
            });
            DialOutcome::Connected(Box::new(UpdaterStreamBridge {
                inner,
                pumps: [download, upload],
            }) as znet_updater::http::BoxStream)
        })
    }
}

/// 无状态强制网络还原回调（由真实模式 `znetd` 注入；`--dry-run` 与单测缺省为 `None`）。
pub type NetworkResetHook = Arc<dyn Fn() -> znet_platform::NetworkResetReport + Send + Sync>;

/// 守护进程共享状态。
pub struct DaemonState {
    pub instance_id: String,
    pub launch_mode: &'static str,
    pub updater: znet_updater::Manager,
    pub diagnostics: Arc<crate::diagnostics::DiagnosticsAggregator>,
    inner: Mutex<Inner>,
    published_epoch: AtomicU64,
    registry: Arc<ConnectionRegistry>,
    metrics: Mutex<Arc<crate::metrics::MetricsEngine>>,
    /// 运行期装配（规则引擎 / 线路 / URLTest / 共享）；`--dry-run` 也会挂一个。
    runtime: Arc<Mutex<Option<Arc<crate::runtime::Runtime>>>>,
    overlay_transport: crate::runtime::OverlaySlot,
    remote_control_notify: Arc<tokio::sync::Notify>,
    overlay_changed: tokio::sync::Notify,
    pub links_changed: tokio::sync::Notify,
    pub link_revision: AtomicU64,
    speedtest_lock: Arc<tokio::sync::Semaphore>,
    mesh_lock: Arc<tokio::sync::Semaphore>,
    pub(crate) control_socket: PathBuf,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) mutation: Mutex<()>,
    pub(crate) sync: crate::sync::Control,
    network_reset_hook: Mutex<Option<NetworkResetHook>>,
    /// Held from the start of takeover until all healing and rollback have finished.
    pub takeover_lifecycle: Arc<tokio::sync::Mutex<()>>,
    /// Active rollback action, kept until it completes successfully.
    pub pending_restore: Arc<Mutex<Option<RestoreAction>>>,
    pub(crate) takeover_intent: Mutex<()>,
    pub(crate) handoff: crate::handoff::Window,
    reset_in_progress: std::sync::atomic::AtomicBool,
}

impl Default for DaemonState {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonState {
    /// 空状态：`Stopped`、无线路、无场景、无路由。
    pub fn new() -> Self {
        let registry = Arc::new(ConnectionRegistry::new());
        let metrics = Arc::new(crate::metrics::MetricsEngine::new(
            crate::metrics::MetricsConfig::default(),
            None,
        ));
        registry.set_metrics(Arc::clone(&metrics));
        let runtime: Arc<Mutex<Option<Arc<crate::runtime::Runtime>>>> = Arc::new(Mutex::new(None));
        let updater_client = znet_updater::http::Client::default()
            .with_fallback_dialer(Arc::new(UpdaterProxyDialer(Arc::clone(&runtime))));
        let updater = znet_updater::Manager::new(znet_updater::manager::default_staging())
            .with_client(updater_client);
        Self {
            diagnostics: Arc::new(crate::diagnostics::DiagnosticsAggregator::with_audit_sink(
                Arc::new(|line| {
                    crate::logging::audit("diag", line);
                }),
            )),
            published_epoch: AtomicU64::new(0),
            instance_id: crate::private_state::new_id().expect("daemon instance id"),
            launch_mode: "embedded",
            inner: Mutex::new(Inner {
                phase: Phase::Stopped,
                tun: None,
                virtual_ipv4: None,
                peers: Vec::new(),
                routes: Vec::new(),
                outbounds: Vec::new(),
                exit: None,
                direct_interface: None,
                scenes: Vec::new(),
                epoch: 0,
                tun_available: znet_platform::tun_available(),
                takeover_desired: true,
                auto_takeover_override: None,
                takeover_active: false,
                instance_name: None,
                network_name: None,
                peers_config: Vec::new(),
                subnets_config: Vec::new(),
                remote_control_running: false,
                remote_control_error: None,
                peers_at: None,
                overlay_running: false,
                overlay_error: None,
                shared_exit_status: Vec::new(),
                discovery_running: false,
                discovery_error: None,
                speedtest_listen_error: None,
                takeover_error: None,
                restore_error: None,
                restore_retry_pending: false,
                overlay_generation: 0,
                overlay_session: 0,
                mesh: None,
            }),
            registry,
            metrics: Mutex::new(metrics),
            runtime,
            overlay_transport: Default::default(),
            remote_control_notify: Default::default(),
            overlay_changed: Default::default(),
            links_changed: Default::default(),
            link_revision: AtomicU64::new(0),
            speedtest_lock: Arc::new(tokio::sync::Semaphore::new(1)),
            mesh_lock: Arc::new(tokio::sync::Semaphore::new(1)),
            updater,
            control_socket: crate::default_socket_path(),
            config_path: None,
            mutation: Mutex::new(()),
            sync: Default::default(),
            network_reset_hook: Mutex::new(None),
            takeover_lifecycle: Arc::default(),
            pending_restore: Arc::default(),
            takeover_intent: Mutex::new(()),
            handoff: Default::default(),
            reset_in_progress: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 替换监控引擎（例如挂载带 SQLite 持久化的 `MetricsEngine`）并同步绑定到连接注册表。
    pub fn set_metrics(&self, metrics: Arc<crate::metrics::MetricsEngine>) {
        self.registry.set_metrics(Arc::clone(&metrics));
        *self.metrics.lock().unwrap() = metrics;
    }

    /// 获取监控引擎句柄。
    pub fn metrics(&self) -> Arc<crate::metrics::MetricsEngine> {
        Arc::clone(&self.metrics.lock().unwrap())
    }

    /// 读取当前各维度活跃连接计数。
    pub fn active_dim_counts(&self) -> crate::metrics::engine::ActiveDimCounts {
        self.active_dim_counts_filtered(None, None)
    }

    pub fn active_dim_counts_filtered(
        &self,
        outbound: Option<&str>,
        origin: Option<crate::metrics::TrafficOrigin>,
    ) -> crate::metrics::engine::ActiveDimCounts {
        self.registry.active_dim_counts_filtered(outbound, origin)
    }

    /// 读取最近已关闭连接记录。
    pub fn closed_connections(&self, limit: usize) -> Vec<crate::metrics::ClosedConnectionRecord> {
        self.metrics().closed_connections(limit)
    }

    /// 触发一次活跃连接速率采样并同步到监控引擎。
    pub fn sample_active_connections(&self, now_ts: u64) {
        self.registry.sample_active_to_metrics(now_ts);
    }

    /// 当前代理 TUN 网卡名（若已启动）。
    pub fn tun_device_name(&self) -> Option<String> {
        self.inner.lock().unwrap().tun.clone()
    }

    /// 注入系统级强制网络还原回调（仅真实模式启用）。
    pub fn set_network_reset_hook(&self, hook: NetworkResetHook) {
        *self.network_reset_hook.lock().unwrap() = Some(hook);
    }

    /// 获取系统级强制网络还原回调的克隆（供异步任务放到阻塞线程池执行）。
    pub fn clone_network_reset_hook(&self) -> Option<NetworkResetHook> {
        self.network_reset_hook.lock().unwrap().clone()
    }

    /// 执行系统级强制网络还原；未注入（如 `--dry-run`）时返回 `None`。
    pub fn run_network_reset(&self) -> Option<znet_platform::NetworkResetReport> {
        let hook = self.clone_network_reset_hook()?;
        Some(hook())
    }

    pub fn with_control_socket(mut self, path: PathBuf) -> Self {
        self.control_socket = path;
        self
    }
    pub fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    /// 挂上运行期装配。
    pub fn with_runtime(self, runtime: Arc<crate::runtime::Runtime>) -> Self {
        *self.runtime.lock().unwrap() = Some(runtime);
        self
    }

    /// 当前运行期（未挂载时为 `None`）。
    pub fn runtime(&self) -> Option<Arc<crate::runtime::Runtime>> {
        self.runtime.lock().unwrap().clone()
    }

    pub fn with_overlay_slot(mut self, slot: crate::runtime::OverlaySlot) -> Self {
        self.overlay_transport = slot;
        self
    }

    pub fn set_overlay_transport(&self, transport: Option<Arc<dyn znet_transport::Transport>>) {
        *self.overlay_transport.write().unwrap() = transport;
    }

    pub fn speedtest_lock(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.speedtest_lock)
    }

    pub fn overlay_transport(&self) -> Option<Arc<dyn znet_transport::Transport>> {
        self.overlay_transport.read().unwrap().clone()
    }

    pub fn set_direct_interface(&self, interface: Option<DirectInterfaceInfo>) {
        self.inner.lock().unwrap().direct_interface = interface;
    }

    /// Serialize physical DNS updates with config rebuild and publication.
    pub fn refresh_physical_dns(
        &self,
        fallback: &crate::runtime::Runtime,
        upstreams: Vec<std::net::SocketAddr>,
    ) {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_sync_transport();
        let runtime = self.runtime();
        runtime
            .as_deref()
            .unwrap_or(fallback)
            .update_physical_dns(upstreams);
    }

    /// 热重载配置：校验 -> 重建运行期 -> 收敛存量连接 -> 清 DNS 缓存。
    ///
    /// 重建失败时**旧运行期保持不变**（与 `RuleEngine::reload` 同一语义）。
    pub fn reload_config(&self, config: &crate::config::ZnetConfig) -> NetResult<ReloadOutcome> {
        let _guard = self.mutation.lock().unwrap();
        let mut candidate = config.clone();
        if let Some(runtime) = self.runtime() {
            HostSettings::from_config(runtime.config()).apply(&mut candidate);
        }
        self.apply_config(candidate, false, None)
    }

    fn apply_config(
        &self,
        config: crate::config::ZnetConfig,
        persist: bool,
        scene: Option<&str>,
    ) -> NetResult<ReloadOutcome> {
        self.apply_with_writer(config, scene, |c| {
            if persist {
                self.persist(c)
            } else {
                Ok(())
            }
        })
    }

    pub(crate) fn effective_config(
        &self,
        rt: &crate::runtime::Runtime,
    ) -> crate::config::ZnetConfig {
        let mut cfg = rt.config().clone();
        cfg.source_path = self.config_path.clone();
        if let Some(pref) = self.inner.lock().unwrap().auto_takeover_override {
            cfg.daemon.auto_takeover = pref;
        }
        cfg
    }

    /// The caller owns mutation. The writer runs after a successful, side-effect
    /// free runtime build and before any connection, DNS or epoch change.
    pub(crate) fn apply_with_writer(
        &self,
        config: crate::config::ZnetConfig,
        scene: Option<&str>,
        writer: impl FnOnce(&crate::config::ZnetConfig) -> NetResult<()>,
    ) -> NetResult<ReloadOutcome> {
        self.ensure_writable()?;
        self.apply_validated_change(config, scene, writer)
    }

    // The sole maintenance exception only switches off the two network flags.
    pub(crate) fn reset_during_rollback(&self) -> NetResult<()> {
        let _mutation = self.mutation.lock().unwrap();
        let runtime = self
            .runtime()
            .ok_or_else(|| NetError::Config("未加载配置".into()))?;
        let mut config = self.effective_config(&runtime);
        config.daemon.auto_takeover = false;
        config.network.enabled = false;
        self.apply_validated_change(config, None, |c| self.persist_rollback_reset(c))?;
        self.inner.lock().unwrap().auto_takeover_override = None;
        Ok(())
    }

    fn apply_validated_change(
        &self,
        mut config: crate::config::ZnetConfig,
        scene: Option<&str>,
        writer: impl FnOnce(&crate::config::ZnetConfig) -> NetResult<()>,
    ) -> NetResult<ReloadOutcome> {
        if let Some(path) = &self.config_path {
            config.source_path = Some(path.clone());
        }
        let config = &config;
        config.validate()?;
        let outbounds = config.outbounds()?;
        let scenes = config.scenes();
        let default_exit = config.default_exit();

        let current = self.runtime();
        // 先重建（可能失败），成功后才动任何共享状态。
        let rebuilt = match &current {
            Some(runtime) => Some(Arc::new(runtime.prepare_rebuild(config.clone())?)),
            None => None,
        };

        writer(config)?;

        let network_only = current
            .as_ref()
            .zip(rebuilt.as_ref())
            .is_some_and(|(old, new)| {
                let mut previous = old.config().clone();
                previous.daemon.auto_takeover = config.daemon.auto_takeover;
                let changed = previous.network != config.network;
                previous.network = config.network.clone();
                changed && &previous == config && old.subscriptions() == new.subscriptions()
            });
        let cancelled = match scene {
            None if network_only => 0,
            _ if self.takeover_active()
                && current.as_ref().is_some_and(|old| {
                    crate::desktop_links::gateway_plan_changed(old.config(), config)
                }) =>
            {
                self.registry.converge_all()
            }
            Some(scope) if scope.starts_with("@subscriptions:") => {
                let ids: Vec<_> = scope
                    .trim_start_matches("@subscriptions:")
                    .split(',')
                    .collect();
                let names: std::collections::HashSet<_> = self
                    .registry
                    .snapshot()
                    .into_iter()
                    .filter_map(|c| c.outbound)
                    .filter(|name| ids.iter().any(|id| subscription_matches(name, id)))
                    .collect();
                names
                    .iter()
                    .map(|name| self.registry.converge_outbound(name))
                    .sum()
            }
            Some(id) => {
                let changed = std::collections::HashSet::from([id.to_owned()]);
                self.converge_scene_changes(
                    &changed,
                    rebuilt.as_deref(),
                    &format!("scene-toggle:{id}"),
                )
            }
            None => {
                let scene_changes =
                    current
                        .as_ref()
                        .zip(rebuilt.as_ref())
                        .and_then(|(old, new)| {
                            let mut previous = old.config().clone();
                            previous.daemon.auto_takeover = config.daemon.auto_takeover;
                            previous.scenes = config.scenes.clone();
                            previous.scene_groups = config.scene_groups.clone();
                            if &previous != config || old.subscriptions() != new.subscriptions() {
                                return None;
                            }
                            let changed = Self::scene_changes(old.config(), config);
                            Some(changed)
                        });
                match scene_changes {
                    Some(ids) => {
                        let reason = if ids.len() == 1 {
                            format!("scene-toggle:{}", ids.iter().next().unwrap())
                        } else {
                            "scene-change".to_owned()
                        };
                        self.converge_scene_changes(&ids, rebuilt.as_deref(), &reason)
                    }
                    None => self.registry.converge_all(),
                }
            }
        };
        // 即使没有存量连接被断开（例如刚开启公司内网场景），也要刷新一次系统 DNS 缓存，
        // 清除 OS 侧的公网 NXDOMAIN 负缓存；同时保留内存中的 FakeIpPool 反查表，避免
        // 已有假 IP 映射在 1~3s TTL 过期前失联。
        if cancelled == 0 && !network_only {
            let reason = match scene {
                Some(scope) => format!("scene:{scope}"),
                None => "config-change".to_owned(),
            };
            self.registry.flush_dns(&reason);
        }
        let names: Vec<String> = outbounds.iter().map(|o| o.name().to_owned()).collect();
        let scene_count = scenes.len();
        // 先把新运行期装进去，再发布新 epoch。
        //
        // 反过来做的话，`data_loop` 可能看到 `epoch` 已经是新值、而
        // `state.runtime()` 还是旧运行期，于是拿旧 router / 旧 DNS 去服务新配置
        // 的连接（甚至在这一瞬间重建 relay）。顺序在这里是关键。
        if let Some(runtime) = rebuilt {
            let mut current = self.runtime.lock().unwrap();
            runtime.apply_dns_filter();
            *current = Some(runtime);
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.outbounds = outbounds;
            inner.scenes = scenes;
            inner.exit = default_exit;
            if current.as_ref().is_some_and(|runtime| {
                let prev = &runtime.config().network;
                prev.disable_sym_hole_punching != config.network.disable_sym_hole_punching
                    || prev.latency_first != config.network.latency_first
                    || prev.enable_kcp_proxy != config.network.enable_kcp_proxy
            }) {
                inner.overlay_generation += 1;
            }
            if current
                .as_ref()
                .is_some_and(|r| r.config().network != config.network)
            {
                inner.mesh = None;
                inner.peers_at = None;
            }
            self.advance_epoch(&mut inner);
        }
        if current.as_ref().is_some_and(|r| {
            r.config().dns.upstream_timeout_millis != config.dns.upstream_timeout_millis
                || !crate::desktop_links::configured(r.config())
                    .eq(crate::desktop_links::configured(config))
        }) {
            self.links_changed.notify_one();
        }
        if current
            .as_ref()
            .is_some_and(|r| r.config().network != config.network)
        {
            self.overlay_changed.notify_one();
        }
        Ok(ReloadOutcome {
            epoch: self.epoch(),
            outbounds: names,
            scenes: scene_count,
            connections_cancelled: cancelled,
            dns_cleared: current.is_some(),
            runtime_rebuilt: current.is_some(),
        })
    }

    fn scene_changes(
        old: &crate::config::ZnetConfig,
        config: &crate::config::ZnetConfig,
    ) -> std::collections::HashSet<String> {
        // Scene edits only converge local routing scopes. Shared exits have their
        // own listener policy and track changes to their selected outbound.
        let mut changed = std::collections::HashSet::new();
        for (before, after) in [(&old.scenes, &config.scenes), (&config.scenes, &old.scenes)] {
            changed.extend(
                before
                    .iter()
                    .enumerate()
                    .filter(|(index, scene)| after.get(*index) != Some(*scene))
                    .map(|(_, scene)| scene.id.clone()),
            );
        }
        for (before, after) in [
            (&old.scene_groups, &config.scene_groups),
            (&config.scene_groups, &old.scene_groups),
        ] {
            for (_, group) in before
                .iter()
                .enumerate()
                .filter(|(index, group)| after.get(*index) != Some(*group))
            {
                changed.extend(
                    group
                        .scenes
                        .iter()
                        .map(|scene| format!("{}/{}", group.id, scene.id)),
                );
            }
        }
        changed
    }

    pub(crate) fn preview_scene_changes(
        &self,
        old: &crate::runtime::Runtime,
        new: &crate::runtime::Runtime,
    ) -> usize {
        let changed = Self::scene_changes(old.config(), new.config());
        self.registry
            .count_affected(Self::affected_scenes(&changed, Some(new)))
    }

    /// 场景/规则变更后的连接收敛：
    /// 1. 保留 `shared-exit:*` 共享出口连接（由共享出口策略独立管理）；
    /// 2. 断开旧连接归属在 `changed` 场景里的连接（处理禁用场景 / 删规则 / 换线路）；
    /// 3. 用新规则表重算存量连接路由，凡是命中场景或目标线路发生变化的连接一并断开
    ///    （处理新增规则 / 开启场景时，原本落在「默认」或低优先级场景的存量连接）。
    fn converge_scene_changes(
        &self,
        changed: &std::collections::HashSet<String>,
        rebuilt: Option<&crate::runtime::Runtime>,
        reason: &str,
    ) -> usize {
        self.registry
            .converge_where(reason, Self::affected_scenes(changed, rebuilt))
    }

    fn affected_scenes<'a>(
        changed: &'a std::collections::HashSet<String>,
        rebuilt: Option<&crate::runtime::Runtime>,
    ) -> impl Fn(&ConnectionRecord) -> bool + 'a {
        use znet_proxy::rules::{FastEval, RuleKind};

        let new_table = rebuilt.map(|runtime| runtime.rules().snapshot());
        let first_changed_process_pos = new_table.as_ref().and_then(|table| {
            table.groups().iter().position(|group| {
                group.enabled
                    && changed.contains(&group.id)
                    && group.rules.iter().any(|rule| {
                        matches!(
                            rule.kind(),
                            RuleKind::ProcessName | RuleKind::ProcessPathRegex
                        )
                    })
            })
        });

        move |record| {
            if record
                .scene
                .as_deref()
                .is_some_and(|scene| scene.starts_with("shared-exit:"))
            {
                return false;
            }
            if record
                .scene
                .as_deref()
                .is_some_and(|scene| changed.contains(scene))
            {
                return true;
            }
            let Some(table) = &new_table else {
                return false;
            };
            let ctx = match_context_from_target(&record.target);
            match table.evaluate_without_process(&ctx) {
                FastEval::Resolved(decision) => decision
                    .and_then(|d| d.group_id)
                    .is_some_and(|id| changed.contains(&id)),
                FastEval::NeedsProcess => {
                    let prev_pos = record.scene.as_deref().and_then(|prev_id| {
                        table
                            .groups()
                            .iter()
                            .position(|group| group.enabled && group.id == prev_id)
                    });
                    if let Some(changed_proc_pos) = first_changed_process_pos {
                        // 只有当变更的进程规则组优先级高于原连接所属组（或原连接走默认出口）
                        // 时，才可能抢占原连接；低优先级变更组无法影响高优先级未变更组的连接。
                        if prev_pos.is_none_or(|p| changed_proc_pos < p) {
                            return true;
                        }
                    }
                    let Some(decision) = table.evaluate(&ctx) else {
                        return false;
                    };
                    let Some(new_id) = decision.group_id.as_deref() else {
                        return false;
                    };
                    if !changed.contains(new_id) {
                        return false;
                    }
                    // 若原连接命中的是未变更场景，且该场景在规则表中优先级高于新命中的
                    // 变更场景（例如高优进程规则先于低优域名规则），则实际路由未变，不应误断。
                    if let Some(prev_pos) = prev_pos {
                        let new_pos = table
                            .groups()
                            .iter()
                            .position(|group| group.enabled && group.id == new_id);
                        if new_pos.is_some_and(|new_pos| prev_pos < new_pos) {
                            return false;
                        }
                    }
                    true
                }
            }
        }
    }

    fn persist(&self, config: &crate::config::ZnetConfig) -> NetResult<()> {
        if self.config_path.is_none() {
            return Ok(());
        }
        self.persist_required(config)
    }

    pub fn persist_required(&self, config: &crate::config::ZnetConfig) -> NetResult<()> {
        self.ensure_writable()?;
        let path = self
            .config_path
            .as_ref()
            .ok_or_else(|| NetError::Config("persistence requires config_path".into()))?;
        let override_value = { self.inner.lock().unwrap().auto_takeover_override };
        if let Some(auto_takeover) = override_value {
            let mut to_save = config.clone();
            to_save.daemon.auto_takeover = auto_takeover;
            to_save.save_atomic(path)
        } else {
            config.save_atomic(path)
        }
    }

    /// 轻量持久化 `daemon.auto_takeover` 开关，不重建 `Runtime` 也不重编译规则表。
    ///
    /// 避免在订阅包含数千条规则时，仅开关系统接管就触发整套 Runtime 重建导致控制面超时。
    pub fn set_takeover_persisted(&self, enabled: bool) -> NetResult<Phase> {
        let _intent = self.takeover_intent.lock().unwrap();
        if self.reset_in_progress() {
            return Err(NetError::Config("network reset is in progress".into()));
        }
        let _mutation = self.mutation.lock().unwrap();
        if enabled {
            self.ensure_writable()?;
        }
        if let (Some(path), Some(runtime)) = (&self.config_path, self.runtime()) {
            // During an upgrade a user may still switch off takeover. Never
            // overwrite a concurrent edit with the old in-memory configuration.
            let lock = crate::config::ConfigFileLock::acquire(path)?;
            let bytes = std::fs::read(path)?;
            let mut config = crate::config::ZnetConfig::load(path)?;
            if enabled && config != self.effective_config(&runtime) {
                return Err(NetError::Config(
                    "磁盘配置已变化，请重新加载后再开启接管".into(),
                ));
            }
            config.daemon.auto_takeover = enabled;
            lock.save_checked(&config, Some(&bytes))?;
        }
        // Once the saved preference is off it must also stop the live cycle,
        // even if cleanup of a previous diagnostic receipt fails.
        let clear_fault = if enabled {
            Ok(())
        } else {
            self.set_service_fault(None)
        };
        let mut inner = self.inner.lock().unwrap();
        inner.auto_takeover_override = Some(enabled);
        self.invalidate_sync_transport();
        Self::set_takeover_intent(&mut inner, enabled);
        inner.takeover_error = None;
        inner.restore_retry_pending = inner.restore_error.is_some();
        clear_fault?;
        Ok(inner.phase)
    }

    pub(crate) fn update_remote_config(
        &self,
        edit: impl FnOnce(&mut crate::config::ZnetConfig) -> NetResult<()>,
    ) -> NetResult<()> {
        let _guard = self.mutation.lock().unwrap();
        if self.config_path.is_none() {
            return Err(NetError::Config("persistence requires config_path".into()));
        }
        let runtime = self
            .runtime()
            .ok_or_else(|| NetError::Config("runtime required".into()))?;
        let mut config = runtime.config().clone();
        edit(&mut config)?;
        let changed = config.daemon.remote_control != runtime.config().daemon.remote_control;
        // apply_config validates and rebuilds before persist_required, then publishes.
        self.apply_config(config, true, None)?;
        if changed {
            self.set_remote_control_status(false, None);
        }
        self.notify_remote_control_changed();
        Ok(())
    }
    pub fn update_config<F>(&self, scene: Option<&str>, edit: F) -> NetResult<ReloadOutcome>
    where
        F: FnOnce(&mut crate::config::ZnetConfig) -> NetResult<()>,
    {
        let _guard = self.mutation.lock().unwrap();
        let runtime = self
            .runtime()
            .ok_or_else(|| NetError::Config("configuration changes require a runtime".into()))?;
        self.ensure_writable()?;
        let mut config = self.effective_config(&runtime);
        let prev_auto_takeover = config.daemon.auto_takeover;
        edit(&mut config)?;
        for exit in &config.daemon.shared_exits {
            if [
                znet_core::DEFAULT_REMOTE_CONTROL_PORT,
                config.daemon.remote_control.port,
            ]
            .contains(&exit.port)
                && !runtime
                    .config()
                    .daemon
                    .shared_exits
                    .iter()
                    .any(|old| old.id == exit.id && old.port == exit.port)
            {
                return Err(NetError::Config("reserved remote control port".into()));
            }
        }
        if config.daemon.auto_takeover != prev_auto_takeover {
            // Publish a new preference only after the new profile has been
            // validated and persisted. Failed edits retain any prior override.
            let outcome = self.apply_with_writer(config, scene, |c| {
                if let Some(path) = &self.config_path {
                    c.save_atomic(path)?;
                }
                Ok(())
            })?;
            self.inner.lock().unwrap().auto_takeover_override = None;
            return Ok(outcome);
        }
        self.apply_config(config, true, scene)
    }

    pub fn add_fake_ip_filter(&self, pattern: &str) -> NetResult<(String, bool)> {
        const MAX_FILTERS: usize = 256;
        use znet_stack::dns::FilterPattern;
        let pattern = pattern.trim().to_ascii_lowercase();
        let parsed = FilterPattern::parse(&pattern)
            .filter(|_| {
                pattern.len() <= 253
                    && pattern.split('.').any(|label| {
                        !label.contains(['*', '?'])
                            && label.bytes().any(|byte| byte.is_ascii_alphanumeric())
                    })
                    && pattern
                        .trim_start_matches(['+', '.'])
                        .trim_end_matches('.')
                        .split('.')
                        .all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && label.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || b"-_*?".contains(&byte)
                                })
                        })
            })
            .ok_or_else(|| NetError::Config("invalid fake-ip filter pattern".into()))?;
        let _guard = self.mutation.lock().unwrap();
        let runtime = self
            .runtime()
            .ok_or_else(|| NetError::Config("configuration changes require a runtime".into()))?;
        let config = runtime.config();
        if config
            .dns
            .fake_ip_filter
            .iter()
            .any(|item| FilterPattern::parse(item).as_ref() == Some(&parsed))
        {
            return Ok((pattern, false));
        }
        if config.dns.fake_ip_filter.len() >= MAX_FILTERS {
            return Err(NetError::Config(
                "fake-ip filter limit reached (256)".into(),
            ));
        }
        self.ensure_writable()?;
        let updated = Arc::new(runtime.with_added_fake_ip_filter(&pattern)?);
        self.persist(updated.config())?;
        {
            let mut current = self.runtime.lock().unwrap();
            updated.dns().extend_filter(std::slice::from_ref(&pattern));
            *current = Some(updated);
        }
        self.registry.flush_dns("fake-ip-filter");
        Ok((pattern, true))
    }

    /// Serialize cache/config changes with the existing control-plane mutation lock.
    /// Restore the old cache if runtime validation or config persistence fails.
    pub fn update_subscriptions<F>(&self, ids: &[String], edit: F) -> NetResult<ReloadOutcome>
    where
        F: FnOnce(&mut crate::config::ZnetConfig) -> NetResult<Vec<znet_sub::SubscriptionCache>>,
    {
        self.update_subscriptions_scoped(crate::api::ControlScope::Local, ids, edit)
    }
    pub(crate) fn update_subscriptions_scoped<F>(
        &self,
        scope: crate::api::ControlScope,
        ids: &[String],
        edit: F,
    ) -> NetResult<ReloadOutcome>
    where
        F: FnOnce(&mut crate::config::ZnetConfig) -> NetResult<Vec<znet_sub::SubscriptionCache>>,
    {
        let _guard = self.mutation.lock().unwrap();
        self.ensure_writable()?;
        let runtime = self
            .runtime()
            .ok_or_else(|| NetError::Config("subscriptions require a runtime".into()))?;
        let mut config = runtime.config().clone();
        if let Some(path) = &self.config_path {
            config.source_path = Some(path.clone());
        }
        if scope == crate::api::ControlScope::Remote {
            let protected = |name: &str| ids.iter().any(|id| subscription_matches(name, id));
            if (self.inner.lock().unwrap().takeover_active
                && config.default_exit().as_deref().is_some_and(protected))
                || config
                    .scenes
                    .iter()
                    .chain(config.scene_groups.iter().flat_map(|g| &g.scenes))
                    .any(|s| protected(&s.outbound))
                || config
                    .subscriptions
                    .iter()
                    .any(|s| ids.contains(&s.id) && s.import_rules)
            {
                return Err(NetError::Config(
                    "subscription protected by local routing policy".into(),
                ));
            }
        }
        let mut caches = edit(&mut config)?;
        if scope == crate::api::ControlScope::Remote {
            for sub in config.subscriptions.iter().filter(|s| ids.contains(&s.id)) {
                if sub.import_rules {
                    return Err(NetError::Config("remote rule import forbidden".into()));
                }
                crate::subscriptions::validate_url(&sub.url, &config.network)?;
            }
        }
        let dir = config.subscription_cache_dir();
        let mut backups = Vec::new();
        let removed: Vec<_> = ids
            .iter()
            .filter(|id| {
                runtime.config().subscriptions.iter().any(|s| s.id == **id)
                    && !config.subscriptions.iter().any(|s| s.id == **id)
            })
            .cloned()
            .collect();
        for cache in &mut caches {
            if !ids.contains(&cache.id) {
                return Err(NetError::Config(
                    "cache outside subscription mutation scope".into(),
                ));
            }
            // 客户端以此区分订阅版本，连续导入可能发生在同一毫秒。
            if let Some(old) = runtime.subscriptions().get(&cache.id) {
                cache.fetched_at_millis = cache
                    .fetched_at_millis
                    .max(old.fetched_at_millis.saturating_add(1));
            }
        }
        let changed: std::collections::HashSet<_> = caches
            .iter()
            .map(|c| c.id.as_str())
            .chain(removed.iter().map(String::as_str))
            .collect();
        for id in changed {
            let path = dir.join(format!("{id}.json"));
            let previous = match std::fs::read(&path) {
                Ok(bytes) => Some(bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            backups.push((path, previous));
        }
        let result = (|| {
            for cache in &caches {
                cache.save_atomic(dir.join(format!("{}.json", cache.id)))?;
            }
            for id in &removed {
                match std::fs::remove_file(dir.join(format!("{id}.json"))) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            for cache in &caches {
                crate::subscriptions::fallback_removed_nodes(&mut config, cache);
            }
            for id in ids {
                let cache = caches
                    .iter()
                    .find(|cache| cache.id == *id)
                    .or_else(|| runtime.subscriptions().get(id));
                crate::subscriptions::sync_scene_group(&mut config, id, cache)?;
            }
            let scene_groups_changed = config.scene_groups != runtime.config().scene_groups;
            let scope = format!("@subscriptions:{}", ids.join(","));
            self.apply_config(
                config.clone(),
                true,
                (!scene_groups_changed).then_some(scope.as_str()),
            )
        })();
        if result.is_err() {
            for (path, bytes) in backups {
                if let Some(bytes) = bytes {
                    if let Ok(cache) = serde_json::from_slice::<znet_sub::SubscriptionCache>(&bytes)
                    {
                        let _ = cache.save_atomic(path);
                    }
                } else {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        result
    }

    /// 注入连接注册表（共享给数据面）。
    pub fn with_registry(self, registry: Arc<ConnectionRegistry>) -> Self {
        Self { registry, ..self }
    }

    /// 注入 DNS 缓存清理钩子（`scene toggle` / `exit set` 收敛连接时调用）。
    pub fn with_dns_purge(self, purge: Arc<dyn DnsCachePurge>) -> Self {
        self.registry.set_purge(purge);
        self
    }

    /// 连接注册表。
    pub fn registry(&self) -> &Arc<ConnectionRegistry> {
        &self.registry
    }

    /// 注册线路表（`exit set` 的合法取值来自这里）。
    pub fn with_outbounds<I>(self, outbounds: I) -> Self
    where
        I: IntoIterator<Item = Outbound>,
    {
        self.inner.lock().unwrap().outbounds = outbounds.into_iter().collect();
        self
    }

    /// 注册场景规则组。
    pub fn with_scenes<I>(self, scenes: I) -> Self
    where
        I: IntoIterator<Item = SceneRuleGroup>,
    {
        self.inner.lock().unwrap().scenes = scenes.into_iter().collect();
        self
    }

    /// 设置阶段。
    pub fn set_phase(&self, phase: Phase) {
        let mut inner = self.inner.lock().unwrap();
        // An in-flight takeover or recovery may finish after Shutdown was accepted.
        if inner.phase != Phase::Stopping || phase == Phase::Stopped {
            inner.phase = phase;
            if phase == Phase::Stopping {
                self.overlay_changed.notify_one();
            }
        }
    }

    /// 当前阶段。
    pub fn phase(&self) -> Phase {
        self.inner.lock().unwrap().phase
    }

    /// 记录 TUN 设备名。
    pub fn set_tun(&self, name: impl Into<String>) {
        self.inner.lock().unwrap().tun = Some(name.into());
    }

    /// TUN 设备名。
    pub fn tun(&self) -> Option<String> {
        self.inner.lock().unwrap().tun.clone()
    }

    /// 清空 TUN 设备名（暂停接管 / 退出时调用）。
    pub fn clear_tun(&self) {
        self.inner.lock().unwrap().tun = None;
    }

    /// 用户是否希望接管系统（默认 `true`）。
    pub fn takeover_desired(&self) -> bool {
        self.inner.lock().unwrap().takeover_desired
    }

    pub(crate) fn takeover_active(&self) -> bool {
        self.inner.lock().unwrap().takeover_active
    }

    pub fn takeover_requested(&self) -> bool {
        !self.reset_in_progress() && self.takeover_desired()
    }

    pub(crate) fn reset_in_progress(&self) -> bool {
        self.reset_in_progress
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn begin_reset(&self) -> Option<NetworkResetGuard<'_>> {
        use std::sync::atomic::Ordering;
        let _intent = self.takeover_intent.lock().unwrap();
        self.reset_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(NetworkResetGuard(&self.reset_in_progress))
    }

    pub fn retain_failed_restore(&self, error: String, restore: RestoreAction) {
        *self.pending_restore.lock().unwrap() = Some(restore);
        self.set_restore_error(Some(error));
    }

    /// UI-owned daemon is about to exit. Keep the persisted preference and its pending override.
    pub fn pause_takeover(&self) {
        let _intent = self.takeover_intent.lock().unwrap();
        self.pause_for_upgrade();
    }
    pub(crate) fn resume_after_cancel(&self) {
        Self::set_takeover_intent(&mut self.inner.lock().unwrap(), true);
    }
    pub(crate) fn pause_for_upgrade(&self) {
        let mut inner = self.inner.lock().unwrap();
        Self::set_takeover_intent(&mut inner, false);
        if self.launch_mode == "dry-run" && inner.phase == Phase::Degraded {
            inner.phase = Phase::Paused;
        }
        inner.restore_retry_pending = inner.restore_error.is_some();
    }

    /// 设置接管开关，返回设置前的值。
    ///
    /// 无真实 TUN 能力时阶段只有 `Degraded` / `Paused` 两种，这里同步切换，
    /// 让 UI 在空跑模式下也能如实反映「暂停 / 恢复」。
    pub fn set_takeover_desired(&self, enabled: bool) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let previous = inner.takeover_desired;
        Self::set_takeover_intent(&mut inner, enabled);
        if inner.auto_takeover_override.is_some() {
            inner.auto_takeover_override = Some(enabled);
        }
        previous
    }

    fn set_takeover_intent(inner: &mut Inner, enabled: bool) {
        inner.takeover_desired = enabled;
        if !inner.tun_available {
            if !enabled && inner.phase == Phase::Degraded {
                inner.phase = Phase::Paused;
            } else if enabled && inner.phase == Phase::Paused {
                inner.phase = Phase::Degraded;
            }
        }
    }

    /// 记录数据面是否已真正接管。
    pub fn set_takeover_active(&self, active: bool) {
        let mut inner = self.inner.lock().unwrap();
        if !active {
            self.set_network_verified(false);
        }
        if inner.takeover_active != active {
            self.diagnostics.advance_takeover();
            inner.takeover_active = active;
        }
    }

    /// 记录最近一次接管失败的原因（成功或重新尝试时传入 `None` 清空）。
    pub fn set_takeover_error(&self, error: Option<String>) {
        self.inner.lock().unwrap().takeover_error = error;
    }

    pub fn restore_error(&self) -> Option<String> {
        self.inner.lock().unwrap().restore_error.clone()
    }

    pub fn request_restore_retry(&self) -> NetResult<()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.restore_error.is_none()
            || inner.takeover_active
            || inner.phase != Phase::RestoreFailed
        {
            return Err(NetError::Config("no failed restoration to retry".into()));
        }
        inner.restore_retry_pending = true;
        Ok(())
    }

    pub fn restore_retry_pending(&self) -> bool {
        self.inner.lock().unwrap().restore_retry_pending
    }

    pub fn set_restore_error(&self, error: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        if !matches!(inner.phase, Phase::Stopping | Phase::Stopped) {
            inner.phase = if error.is_some() {
                Phase::RestoreFailed
            } else {
                Phase::Paused
            };
        }
        // A new session must pass its own route/DNS read-back. Restoration
        // completes outside set_takeover_active(), including on failure.
        self.set_network_verified(false);
        self.set_waiting_network(false);
        if inner.takeover_active {
            self.diagnostics.advance_takeover();
        }
        inner.takeover_active = false;
        inner.restore_error = error;
        inner.restore_retry_pending = false;
    }

    /// 用 EasyTier 的实时状态刷新对端与路由。
    ///
    /// 路由表是**全量替换**而不是增量：EasyTier 的对端会掉线，增量合并会留下
    /// 幽灵路由，把流量导到已经不存在的对端。
    pub fn update_overlay(&self, peers: Vec<PeerInfo>, virtual_ipv4: Option<IpNet>) {
        let mut inner = self.inner.lock().unwrap();
        let table = OverlayRoutes::from_peers(&peers, virtual_ipv4);
        inner.routes = table.sorted();
        // Ignore latency changes and reorderings. A departure, duplicate VIP,
        // change of owner or relay transition invalidates old consent.
        fn identities(
            peers: &[PeerInfo],
        ) -> Vec<(u64, Option<std::net::IpAddr>, &str, Option<u64>)> {
            let mut ids = peers
                .iter()
                .map(|p| (p.peer_id, p.vip, p.cost.as_str(), p.next_hop_peer_id))
                .collect::<Vec<_>>();
            ids.sort_unstable();
            ids
        }
        if Self::expired(&inner) || identities(&inner.peers) != identities(&peers) {
            self.invalidate_sync_transport();
        }
        inner.peers_at = Some(std::time::Instant::now());
        inner.peers = peers;
        inner.virtual_ipv4 = virtual_ipv4;
    }

    /// 直接用一份路由表刷新（测试与外部注入用）。
    pub fn update_routes(&self, routes: Vec<SubnetRoute>) {
        self.inner.lock().unwrap().routes = routes;
    }

    /// 覆盖网路由表（供分流判定）。
    pub fn overlay_routes(&self) -> OverlayRoutes {
        let inner = self.inner.lock().unwrap();
        let mut table = OverlayRoutes::new(inner.virtual_ipv4);
        if Self::expired(&inner) {
            return table;
        }
        for route in &inner.routes {
            table.insert(route.clone());
        }
        table
    }

    /// 记录组网配置（`net join` 与启动期种子都走这里）。
    ///
    /// 推进 `overlay_generation` 是这里的关键副作用：后台 supervisor 只靠这个
    /// 计数器感知「组网配置变了」，随后热重启 EasyTier 子进程。
    pub fn set_network_config(
        &self,
        network_name: impl Into<String>,
        virtual_ipv4: Option<IpNet>,
        peers: Vec<String>,
        subnets: Vec<String>,
    ) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.network_name = Some(network_name.into());
        if virtual_ipv4.is_some() {
            inner.virtual_ipv4 = virtual_ipv4;
        }
        inner.peers_config = peers;
        inner.subnets_config = subnets;
        inner.overlay_generation += 1;
        inner.mesh = None;
        inner.peers_at = None;
        self.overlay_changed.notify_one();
        inner.overlay_generation
    }

    pub async fn overlay_changed(&self) {
        self.overlay_changed.notified().await;
    }

    /// 当前组网配置世代。
    pub fn overlay_generation(&self) -> u64 {
        self.inner.lock().unwrap().overlay_generation
    }

    /// 设置本机节点名（`net join` 变更或无 runtime 单测场景）。
    pub fn set_instance_name(&self, instance_name: impl Into<String>) {
        self.inner.lock().unwrap().instance_name = Some(instance_name.into());
    }

    /// 当前本机节点名。
    pub fn instance_name(&self) -> Option<String> {
        self.runtime()
            .map(|runtime| runtime.config().network.instance_name.clone())
            .or_else(|| self.inner.lock().unwrap().instance_name.clone())
    }

    /// 当前组网名。
    pub fn network_name(&self) -> Option<String> {
        self.inner.lock().unwrap().network_name.clone()
    }

    /// 当前配置里的静态对端。
    pub fn peers_config(&self) -> Vec<String> {
        self.inner.lock().unwrap().peers_config.clone()
    }

    /// 更新实时虚拟 IP（用于 DHCP 模式下同步 EasyTier 动态分配的 VIP）。
    pub fn set_live_virtual_ipv4(&self, virtual_ipv4: IpNet) {
        let mut inner = self.inner.lock().unwrap();
        inner.virtual_ipv4 = Some(virtual_ipv4);
    }

    pub fn physical_event(&self, wake: bool) {
        self.set_network_verified(false);
        self.invalidate_sync_transport();
        self.link_revision.fetch_add(1, Ordering::AcqRel);
        if wake {
            // An unchanged address after sleep is not proof of the same network.
            self.refresh_links(Vec::new(), true);
        } else if let Some(rt) = self.runtime() {
            for (_, id) in crate::desktop_links::configured(rt.config()) {
                if let Ok(path) = rt.links().get(id) {
                    path.resolver.invalidate_all();
                }
            }
        }
        self.links_changed.notify_one();
    }

    pub fn refresh_links(
        &self,
        rows: Vec<crate::desktop_links::Interface>,
        recheck: bool,
    ) -> usize {
        let Some(runtime) = self.runtime() else {
            return 0;
        };
        let config = runtime.config();
        let timeout = match config.dns.upstream_timeout_millis {
            0 => crate::dns_resolver::DEFAULT_TIMEOUT,
            ms => std::time::Duration::from_millis(ms),
        };
        let changed = runtime.links().update(rows, timeout, recheck);
        if changed.is_empty() {
            return 0;
        }
        let names: std::collections::HashSet<_> = crate::desktop_links::configured(config)
            .filter(|(_, id)| changed.contains(*id))
            .map(|(name, _)| name)
            .collect();
        self.registry.close_path("physical-interface", |r| {
            r.outbound.as_deref().is_some_and(|n| names.contains(n))
        })
    }

    pub fn close_automatic_paths(&self) -> usize {
        let rt = self.runtime();
        let mut keep = std::collections::HashSet::new();
        if let Some(runtime) = rt {
            keep.extend(
                crate::desktop_links::configured(runtime.config())
                    .map(|(name, _)| name.to_string()),
            );
            keep.extend(
                runtime
                    .all_outbounds()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|o| o.is_overlay())
                    .map(|o| o.name().to_string()),
            );
        }
        self.registry.close_path("default-interface", |r| {
            r.member
                .as_ref()
                .or(r.outbound.as_ref())
                .is_none_or(|n| !keep.contains(n))
                && r.interface.as_deref() != Some("loopback")
        })
    }

    pub fn overlay_session(&self) -> u64 {
        self.inner.lock().unwrap().overlay_session
    }

    /// Invalidate even when the same VIP or peer name will be reused.
    pub fn invalidate_overlay_session(&self) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.overlay_session = inner.overlay_session.wrapping_add(1);
            inner.peers_at = None;
            inner.mesh = None;
            inner.peers.clear();
            inner.routes.clear();
            inner.overlay_running = false;
        }
        let Some(runtime) = self.runtime() else {
            return;
        };
        let mut names: std::collections::HashSet<_> = runtime
            .all_outbounds()
            .unwrap_or_default()
            .iter()
            .filter(|o| o.is_overlay())
            .map(|o| o.name().to_string())
            .collect();
        for group in &runtime.config().urltest {
            if group.nodes.iter().any(|n| names.contains(n)) {
                names.insert(group.name.clone());
            }
        }
        self.registry.close_path("overlay-session", |r| {
            r.origin == crate::metrics::TrafficOrigin::Shared
                || r.peer.is_some()
                || r.member
                    .as_ref()
                    .or(r.outbound.as_ref())
                    .is_some_and(|n| names.contains(n))
        });
    }

    /// 记录 EasyTier 子进程状态（后台 supervisor 维护）。
    pub fn set_overlay_status(&self, running: bool, error: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        if !running {
            self.invalidate_sync_transport();
            inner.peers.clear();
            inner.routes.clear();
            inner.peers_at = None;
            inner.mesh = None;
        }
        inner.overlay_running = running;
        inner.overlay_error = error;
    }

    /// 用一次实时快照刷新对端与子网路由。
    ///
    /// 与 [`Self::update_overlay`] 的区别：路由来自 EasyTier 自己的路由表（可能包含
    /// 没挂到任何已知对端上的条目），因此先按对端派生，再用实时条目补齐并全量替换。
    pub fn update_overlay_snapshot(&self, peers: Vec<PeerInfo>, routes: Vec<SubnetRoute>) {
        let mut inner = self.inner.lock().unwrap();
        self.publish_overlay_snapshot(&mut inner, peers, routes);
    }

    /// Publish identity, selected routes and the read-only provider as one
    /// snapshot. A late query must never re-bind a new session to an old core.
    pub fn update_supervised_snapshot(
        &self,
        generation: u64,
        session: u64,
        provider: &Arc<dyn znet_overlay::EasyTierProvider>,
        local_peer_id: Option<u64>,
        peers: Vec<PeerInfo>,
        routes: Vec<SubnetRoute>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        if !inner.overlay_running
            || inner.overlay_generation != generation
            || inner.overlay_session != session
        {
            return;
        }
        let previous_id = inner.mesh.as_ref().and_then(|m| m.local_peer_id);
        if previous_id.is_some() && local_peer_id.is_some() && previous_id != local_peer_id {
            inner.overlay_session = inner.overlay_session.wrapping_add(1);
            self.invalidate_sync_transport();
        }
        inner.mesh = Some(MeshSource {
            provider: Arc::downgrade(provider),
            local_peer_id: local_peer_id.or(previous_id),
        });
        self.publish_overlay_snapshot(&mut inner, peers, routes);
    }

    fn mesh_session_key(&self, inner: &Inner) -> String {
        format!("{}:{}", self.instance_id, inner.overlay_session)
    }

    /// No subprocess or await while holding the state lock. Keep the permit in
    /// the worker even if the client disconnects before the subprocess exits.
    pub(crate) async fn mesh_peer_center(&self) -> NetResult<serde_json::Value> {
        let permit = self
            .mesh_lock
            .clone()
            .try_acquire_owned()
            .map_err(|_| NetError::Other("mesh_query_busy".into()))?;
        let (session, provider) = {
            let inner = self.inner.lock().unwrap();
            let provider = inner
                .mesh
                .as_ref()
                .filter(|_| inner.overlay_running)
                .and_then(|m| m.provider.upgrade())
                .ok_or_else(|| NetError::Other("mesh_unavailable".into()))?;
            (self.mesh_session_key(&inner), provider)
        };
        let rows = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            provider.peer_center()
        })
        .await
        .map_err(|_| NetError::Other("mesh_query_failed".into()))??;
        let fetched_at = crate::pipeline::now_millis();
        {
            let inner = self.inner.lock().unwrap();
            if !inner.overlay_running
                || inner.mesh.is_none()
                || session != self.mesh_session_key(&inner)
            {
                return Err(NetError::Other("mesh_session_changed".into()));
            }
        }
        Ok(serde_json::json!({"session":session,"fetched_at":fetched_at,"rows":rows}))
    }

    fn publish_overlay_snapshot(
        &self,
        inner: &mut Inner,
        peers: Vec<PeerInfo>,
        routes: Vec<SubnetRoute>,
    ) {
        let mut table = OverlayRoutes::from_peers(&peers, inner.virtual_ipv4);
        for route in routes {
            table.insert(route);
        }
        inner.routes = table.sorted();
        if Self::expired(inner)
            || inner.peers.iter().any(|old| {
                !peers.iter().any(|p| {
                    old.peer_id == p.peer_id
                        && old.vip == p.vip
                        && old.cost == p.cost
                        && old.next_hop_peer_id == p.next_hop_peer_id
                        && old.mesh_route == p.mesh_route
                })
            })
        {
            self.invalidate_sync_transport();
        }
        inner.peers_at = Some(std::time::Instant::now());
        inner.peers = peers;
    }

    /// 设置默认出口。名称必须在已注册线路表、URLTest 组或订阅组里。
    pub fn set_exit(&self, name: &str) -> NetResult<()> {
        let known_in_runtime = self.runtime().is_some_and(|runtime| {
            runtime.router().kind_of(name).is_some()
                || runtime
                    .config()
                    .all_node_names()
                    .iter()
                    .any(|node| node == name)
        });
        let mut inner = self.inner.lock().unwrap();
        if !known_in_runtime
            && !inner
                .outbounds
                .iter()
                .any(|outbound| outbound.name() == name)
        {
            return Err(NetError::Config(format!(
                "unknown outbound {name:?}; available: {:?}",
                inner
                    .outbounds
                    .iter()
                    .map(Outbound::name)
                    .collect::<Vec<_>>()
            )));
        }
        if inner.exit.as_deref() != Some(name) {
            inner.exit = Some(name.to_owned());
            self.advance_epoch(&mut inner);
            drop(inner);
            // 切出口会影响所有出站：断开全部存量长连接并刷新系统 DNS 缓存。
            if self.registry.converge_all() == 0 {
                self.registry.flush_dns("exit-change");
            }
        }
        Ok(())
    }

    pub fn set_exit_persisted(&self, name: &str) -> NetResult<()> {
        if self.runtime().is_none() {
            return self.set_exit(name);
        }
        if self.exit().as_deref() == Some(name) {
            return Ok(());
        }
        self.update_config(None, |config| {
            if !config.all_node_names().iter().any(|node| node == name) {
                return Err(NetError::Config(format!("unknown outbound {name:?}")));
            }
            config.daemon.default_exit = Some(name.to_owned());
            Ok(())
        })?;
        Ok(())
    }

    /// 当前默认出口名。
    pub fn exit(&self) -> Option<String> {
        self.inner.lock().unwrap().exit.clone()
    }

    /// 切换 / 设置场景开关。`enabled` 为 `None` 表示翻转。
    ///
    /// 场景可以按 **ID 或展示名**（`company-vpn` / `公司内网`）定位，
    /// 因为 CLI 与 UI 都更常拿名字来操作。
    pub fn toggle_scene(&self, id: &str, enabled: Option<bool>) -> NetResult<SceneToggleOutcome> {
        let (scene_id, changed, enabled_now, epoch) = {
            let mut inner = self.inner.lock().unwrap();
            let index = inner
                .scenes
                .iter()
                .position(|scene| scene.id == id)
                .or_else(|| inner.scenes.iter().position(|scene| scene.name == id))
                .ok_or_else(|| NetError::Config(format!("unknown scene {id:?}")))?;
            let scene = &mut inner.scenes[index];
            let changed = match enabled {
                Some(value) => scene.set_enabled(value),
                None => scene.toggle(),
            };
            let scene_id = scene.id.clone();
            let enabled_now = scene.enabled;
            if changed {
                self.advance_epoch(&mut inner);
            }
            (scene_id, changed, enabled_now, inner.epoch)
        };

        let connections_cancelled = if changed {
            // 开关变化 -> 断开会命中该规则组的存量长连接（HTTP/2、WebSocket、QUIC）
            // 并联动刷新系统 DNS 缓存（即使无存量连接也刷新，避免公网 NXDOMAIN 负缓存残留）。
            let cancelled = self.registry.converge_scene(&scene_id);
            if cancelled == 0 {
                self.registry.flush_dns(&format!("scene:{scene_id}"));
            }
            cancelled
        } else {
            0
        };

        Ok(SceneToggleOutcome {
            id_hash: hash_id(&scene_id),
            enabled: enabled_now,
            changed,
            epoch,
            connections_cancelled,
        })
    }

    pub fn toggle_scene_persisted(
        &self,
        id: &str,
        enabled: Option<bool>,
    ) -> NetResult<SceneToggleOutcome> {
        if self.runtime().is_none() {
            return self.toggle_scene(id, enabled);
        }
        let scene = self
            .scenes()
            .into_iter()
            .find(|scene| scene.id == id || scene.name == id)
            .ok_or_else(|| NetError::Config(format!("unknown scene {id:?}")))?;
        let next = enabled.unwrap_or(!scene.enabled);
        if next == scene.enabled {
            return Ok(SceneToggleOutcome {
                id_hash: hash_id(&scene.id),
                enabled: next,
                changed: false,
                epoch: self.epoch(),
                connections_cancelled: 0,
            });
        }
        let outcome = self.update_config(Some(&scene.id), |config| {
            let target = config
                .scenes
                .iter_mut()
                .find(|item| item.id == scene.id)
                .ok_or_else(|| NetError::Config(format!("unknown scene {id:?}")))?;
            target.enabled = next;
            Ok(())
        })?;
        Ok(SceneToggleOutcome {
            id_hash: hash_id(&scene.id),
            enabled: next,
            changed: true,
            epoch: outcome.epoch,
            connections_cancelled: outcome.connections_cancelled,
        })
    }

    /// 场景列表快照。
    pub fn scenes(&self) -> Vec<SceneRuleGroup> {
        self.inner.lock().unwrap().scenes.clone()
    }

    /// 已启用的场景（按配置顺序）。
    pub fn active_scenes(&self) -> Vec<SceneRuleGroup> {
        self.inner
            .lock()
            .unwrap()
            .scenes
            .iter()
            .filter(|scene| scene.is_active())
            .cloned()
            .collect()
    }

    /// 活跃连接数。
    pub fn connections(&self) -> usize {
        self.registry.len()
    }

    /// 活跃连接快照（`conns` 命令）。
    pub fn connections_snapshot(&self) -> Vec<ConnectionSnapshot> {
        self.registry.snapshot()
    }

    /// 登记一条连接（数据面建立连接后调用）。
    ///
    /// 返回 `(ID, 取消句柄)`；数据面把取消句柄与转发 task `select!` 起来，
    /// 场景开关 / 切出口时就会被主动断开。
    pub fn register_connection(
        &self,
        record: ConnectionRecord,
    ) -> (crate::conns::ConnectionId, Arc<crate::conns::Cancellation>) {
        self.registry.register(record)
    }

    /// 配置世代。
    pub fn epoch(&self) -> u64 {
        self.published_epoch.load(Ordering::Acquire)
    }

    fn advance_epoch(&self, inner: &mut Inner) {
        inner.epoch += 1;
        self.published_epoch.store(inner.epoch, Ordering::Release);
    }

    /// 路由清单（已按优先级排序）。
    pub fn route_entries(&self) -> Vec<RouteEntry> {
        let inner = self.inner.lock().unwrap();
        if Self::expired(&inner) {
            return Vec::new();
        }
        inner.routes.iter().map(RouteEntry::from_route).collect()
    }

    /// 对端清单。
    pub fn peers(&self) -> Vec<PeerInfo> {
        let inner = self.inner.lock().unwrap();
        if Self::expired(&inner) {
            Vec::new()
        } else {
            inner.peers.clone()
        }
    }

    pub fn scene_groups(
        &self,
        include_rules: bool,
        include_samples: bool,
    ) -> Vec<serde_json::Value> {
        let Some(runtime) = self.runtime() else {
            return Vec::new();
        };
        runtime
            .config()
            .scene_groups
            .iter()
            .map(|group| {
                let scenes: Vec<_> = group
                    .scenes
                    .iter()
                    .map(|scene| {
                        let mut summary = serde_json::json!({
                            "id": scene.id, "name": scene.name, "enabled": scene.enabled,
                            "outbound": scene.outbound, "rule_count": scene.rules.len(),
                        });
                        if include_rules {
                            summary["rules"] = serde_json::json!(scene.rules);
                        }
                        summary
                    })
                    .collect();
                let mut summary = serde_json::json!({
                    "id": group.id, "name": group.name, "enabled": group.enabled,
                    "source": group.source, "skipped_rule_count": group.skipped_rule_count,
                    "scenes": scenes,
                });
                if let Some(cache) = group
                    .subscription_id()
                    .filter(|_| include_samples)
                    .and_then(|id| runtime.subscriptions().get(id))
                {
                    summary["skipped_samples"] = serde_json::json!(cache.rules.skipped_samples);
                }
                summary
            })
            .collect()
    }

    pub fn set_shared_exit_status(
        &self,
        statuses: Vec<SharedExitRuntimeStatus>,
        discovery_running: bool,
        discovery_error: Option<String>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.shared_exit_status = statuses;
        inner.discovery_running = discovery_running;
        inner.discovery_error = discovery_error;
    }

    /// 记录最近一次测速监听绑定失败原因（成功绑定或停用时传 `None` 清空）。
    pub fn set_speedtest_listen_error(&self, error: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        inner.speedtest_listen_error = error;
    }

    pub fn remote_snapshot_valid(&self) -> bool {
        Self::fresh_snapshot(&self.inner.lock().unwrap())
    }
    fn expired(inner: &Inner) -> bool {
        inner.overlay_running && !Self::fresh_snapshot(inner)
    }
    fn fresh_snapshot(inner: &Inner) -> bool {
        inner.overlay_running
            && inner
                .peers_at
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10))
    }
    // Keep manual configuration of an offline address possible. Do not let
    // an expired snapshot, a DHCP self-address or a duplicate select a peer.
    pub(crate) fn check_peer_exit_address(&self, ip: std::net::IpAddr) -> NetResult<()> {
        let inner = self.inner.lock().unwrap();
        if Self::expired(&inner) {
            return Err(NetError::Config("组网设备信息已过期，请刷新".into()));
        }
        if inner.overlay_running && inner.virtual_ipv4.is_some_and(|local| local.addr() == ip) {
            return Err(NetError::Config("出口目标不能是本机当前虚拟 IP".into()));
        }
        if inner.peers.iter().filter(|p| p.vip == Some(ip)).count() > 1 {
            return Err(NetError::Config(
                "多台设备使用相同虚拟 IP，无法确认出口目标".into(),
            ));
        }
        Ok(())
    }

    /// Read identity, route and provider binding under the same lock. An
    /// intervening snapshot must not turn an unverified route into a grant.
    pub(crate) fn sync_peer_snapshot(&self, ip: std::net::IpAddr) -> Option<(PeerInfo, bool)> {
        let inner = self.inner.lock().unwrap();
        if !Self::fresh_snapshot(&inner) || inner.virtual_ipv4.is_some_and(|v| v.addr() == ip) {
            return None;
        }
        let mut matches = inner.peers.iter().filter(|p| p.vip == Some(ip));
        let peer = matches.next()?;
        if peer.peer_id == 0
            || matches.next().is_some()
            || inner
                .peers
                .iter()
                .filter(|p| p.peer_id == peer.peer_id)
                .count()
                != 1
            || inner.mesh.as_ref().and_then(|m| m.local_peer_id) == Some(peer.peer_id)
        {
            return None;
        }
        Some((peer.clone(), inner.mesh.is_some()))
    }

    pub fn remote_peer_online(&self, ip: std::net::IpAddr) -> bool {
        let inner = self.inner.lock().unwrap();
        Self::fresh_snapshot(&inner)
            && inner.virtual_ipv4.is_none_or(|local| local.addr() != ip)
            && inner.peers.iter().filter(|p| p.vip == Some(ip)).count() == 1
    }
    pub fn remote_control_running(&self) -> bool {
        self.inner.lock().unwrap().remote_control_running
    }

    pub fn remote_control_error(&self) -> Option<String> {
        self.inner.lock().unwrap().remote_control_error.clone()
    }

    pub fn set_remote_control_status(&self, running: bool, error: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        if !running && inner.remote_control_running {
            self.invalidate_sync_transport();
        }
        inner.remote_control_running = running;
        // 外部错误可能带有连接参数，避免将密钥带入本地状态。
        inner.remote_control_error = error.map(|message| {
            if message
                .as_bytes()
                .split(|b| !b.is_ascii_hexdigit())
                .any(|part| part.len() >= 64)
            {
                "[REDACTED]".to_owned()
            } else {
                message
            }
        });
    }

    pub fn remote_control_notify(&self) -> Arc<tokio::sync::Notify> {
        self.remote_control_notify.clone()
    }

    pub fn notify_remote_control_changed(&self) {
        self.remote_control_notify.notify_one();
    }

    fn platform() -> &'static str {
        if cfg!(windows) {
            "windows-wintun"
        } else if cfg!(target_os = "macos") {
            "macos-utun"
        } else if cfg!(target_os = "linux") {
            "linux-headless"
        } else {
            "generic"
        }
    }

    /// 远程视图选取能力、版本及脱敏后的共享出口/ACL 运维字段（绝不含 remote_control 或明文凭据）。
    pub fn remote_status(&self) -> serde_json::Value {
        let local = self.status();
        serde_json::json!({
            "headless": cfg!(target_os = "linux"),
            "platform": Self::platform(),
            "can_remote_apply": cfg!(target_os = "linux"),
            "version": znet_updater::VERSION,
            "phase": local.phase,
            "network_name": local.network_name,
            "virtual_ipv4": local.virtual_ipv4,
            "overlay_running": local.overlay_running,
            "shared_exits": local.shared_exits,
            "shared_exit_status": local.shared_exit_status,
            "sharing_acl": local.sharing_acl,
            "discovery_running": local.discovery_running,
            "discovery_error": local.discovery_error,
        })
    }

    pub fn remote_update_status(&self) -> serde_json::Value {
        let update = self.updater.snapshot();
        serde_json::json!({
            "state": update.state,
            // 远端只需确认实际通道，无需读取本机的更新配置或地址。
            "channel": znet_updater::UpdateConfig::default().channel,
            "current_version": update.current_version,
            "downloaded": update.downloaded,
            "total": update.total,
            "platform": update.platform,
            "signature_verified": update.signature_verified,
            "signature_present": update.signature_present,
            "last_check": update.last_check,
        })
    }

    /// 生成本地 `status` 报告。
    pub fn status(&self) -> StatusReport {
        let connections = self.registry.len();
        let runtime = self.runtime();
        let scene_groups = self.scene_groups(false, false);
        let inner = self.inner.lock().unwrap();
        let remote = runtime.as_ref().map(|r| &r.config().daemon.remote_control);
        let mut report = StatusReport {
            auto_takeover: inner.auto_takeover_override.unwrap_or_else(|| {
                runtime
                    .as_ref()
                    .is_some_and(|r| r.config().daemon.auto_takeover)
            }),
            takeover_requested: inner.takeover_desired,
            overlay_snapshot_fresh: Self::fresh_snapshot(&inner),
            mesh_session: inner.mesh.as_ref().map(|_| self.mesh_session_key(&inner)),
            local_peer_id: inner.mesh.as_ref().and_then(|m| m.local_peer_id),
            remote_control: Some(RemoteControlStatus {
                enabled: remote.is_some_and(|c| c.enabled),
                running: inner.remote_control_running,
                port: remote.map_or(znet_core::DEFAULT_REMOTE_CONTROL_PORT, |c| c.port),
                allowed_peers: remote.map(|c| c.allowed_peers.clone()).unwrap_or_default(),
                max_sharing_peers: remote
                    .map(|c| c.max_sharing_peers.clone())
                    .unwrap_or_default(),
                has_secret: remote.is_some_and(|c| !c.secret.is_empty()),
                error: inner.remote_control_error.clone(),
            }),
            diagnostics: None,
            phase: inner.phase,
            tun: inner.tun.clone(),
            virtual_ipv4: inner.virtual_ipv4.map(|net| net.to_string()),
            overlay_wired: crate::OVERLAY_NATIVE_WIRED,
            platform: Self::platform().to_owned(),
            tun_available: inner.tun_available,
            exit: inner.exit.clone(),
            direct_interface: if inner.phase == Phase::Running
                && inner.takeover_active
                && inner.takeover_desired
                && self.network_verified()
            {
                inner.direct_interface.clone()
            } else {
                None
            },
            urltest_groups: runtime
                .iter()
                .flat_map(|r| r.config().urltest.iter().map(|g| g.name.clone()))
                .collect(),
            peers: if Self::expired(&inner) {
                Vec::new()
            } else {
                inner.peers.clone()
            },
            routes: if Self::expired(&inner) {
                Vec::new()
            } else {
                inner.routes.iter().map(RouteEntry::from_route).collect()
            },
            scenes: inner.scenes.clone(),
            scene_groups,
            connections,
            epoch: inner.epoch,
            takeover: inner.takeover_active,
            instance_name: runtime
                .as_ref()
                .map(|runtime| runtime.config().network.instance_name.clone())
                .or_else(|| inner.instance_name.clone()),
            network_name: inner.network_name.clone(),
            peers_config: inner.peers_config.clone(),
            subnets_config: inner.subnets_config.clone(),
            overlay_running: inner.overlay_running,
            overlay_enabled: runtime
                .as_ref()
                .is_none_or(|runtime| runtime.config().network.enabled),
            disable_sym_hole_punching: runtime
                .as_ref()
                .is_none_or(|runtime| runtime.config().network.disable_sym_hole_punching),
            latency_first: runtime
                .as_ref()
                .is_some_and(|runtime| runtime.config().network.latency_first),
            enable_kcp_proxy: runtime
                .as_ref()
                .is_some_and(|runtime| runtime.config().network.enable_kcp_proxy),
            enable_exit_node: runtime
                .as_ref()
                .is_some_and(|runtime| runtime.config().network.enable_exit_node),
            shared_exits: runtime.as_ref().map_or_else(Vec::new, |runtime| {
                runtime.config().daemon.shared_exits.clone()
            }),
            sharing_acl: runtime.as_ref().map_or_else(Default::default, |runtime| {
                SharingAclStatus::from(&runtime.config().sharing.acl)
            }),
            overlay_error: inner.overlay_error.clone(),
            shared_exit_status: inner.shared_exit_status.clone(),
            discovery_running: inner.discovery_running,
            discovery_error: inner.discovery_error.clone(),
            speedtest_listen_error: inner.speedtest_listen_error.clone(),
            takeover_error: inner.takeover_error.clone(),
            restore_error: inner.restore_error.clone(),
            restore_retry_pending: inner.restore_retry_pending,
            debug_logging: crate::logging::is_enabled(),
            log_path: crate::logging::log_path().map(|p| p.display().to_string()),
            daemon_fingerprint: current_daemon_fingerprint(),
        };
        drop(inner);
        report.diagnostics = Some(self.diagnostics.summary());
        report
    }
}

/// 计算当前运行中的 `znetd` 二进制指纹（`<size>:<mtime_secs>`），进程内缓存一次。
fn current_daemon_fingerprint() -> Option<String> {
    use std::sync::OnceLock;
    use std::time::UNIX_EPOCH;
    static FINGERPRINT: OnceLock<Option<String>> = OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let meta = std::fs::metadata(exe).ok()?;
            let size = meta.len();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            Some(format!("{size}:{mtime}"))
        })
        .clone()
}

/// 稳定的短 ID 哈希（只用于日志 / 展示压缩，不承担安全语义）。
fn hash_id(id: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    id.hash(&mut hasher);
    hasher.finish()
}

/// 从连接记录的 `target`（`host:port` / `ip:port` / `[v6]:port` / `udp:...`）构造规则匹配上下文。
fn match_context_from_target(target: &str) -> znet_proxy::rules::MatchContext {
    let target = target.strip_prefix("udp:").unwrap_or(target);
    if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
        return znet_proxy::rules::MatchContext::ip(addr.ip());
    }
    let host = match target.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => target,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        znet_proxy::rules::MatchContext::ip(ip)
    } else {
        znet_proxy::rules::MatchContext::domain(host)
    }
}

/// 便于测试与日志：把虚拟网 CIDR 归一（`10.144.0.3/24` -> `10.144.0.0/24`）。
pub fn normalize_virtual_cidr(cidr: IpNet) -> IpNet {
    cidr.trunc()
}

/// 判断地址是否落在某个网段内（`status` 之外的分流逻辑共用）。
pub fn cidr_contains(cidr: &IpNet, ip: IpAddr) -> bool {
    cidr.contains(&ip)
}

/// Match the main group, any region group or concrete node of one subscription.
pub(crate) fn subscription_matches(name: &str, id: &str) -> bool {
    let prefix = format!("sub:{id}");
    name == prefix
        || name
            .strip_prefix(&prefix)
            .is_some_and(|s| s.starts_with(':') || s.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use znet_core::Endpoint;
    use znet_overlay::{PeerInfo, RouteKind, SubnetRoute};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn state() -> DaemonState {
        DaemonState::new()
            .with_outbounds([
                Outbound::Direct(znet_core::DirectOutbound::new("direct")),
                Outbound::Socks5(znet_core::Socks5Outbound::new(
                    "atrust",
                    Endpoint::loopback(1080),
                )),
            ])
            .with_scenes([
                SceneRuleGroup::enabled("company-vpn", "公司内网", "atrust"),
                SceneRuleGroup::new("ai-direct", "AI 专线", "direct"),
            ])
    }

    #[test]
    fn new_state_is_stopped_and_empty() {
        let state = DaemonState::new();
        let status = state.status();
        assert_eq!(status.phase, Phase::Stopped);
        assert!(status.tun.is_none());
        assert!(status.exit.is_none());
        assert!(status.routes.is_empty());
        assert_eq!(status.connections, 0);
        assert_eq!(status.epoch, 0);
        assert_eq!(
            status.platform,
            if cfg!(windows) {
                "windows-wintun"
            } else if cfg!(target_os = "macos") {
                "macos-utun"
            } else if cfg!(target_os = "linux") {
                "linux-headless"
            } else {
                "generic"
            }
        );
        assert_eq!(status.tun_available, znet_platform::tun_available());
    }

    #[test]
    fn set_exit_validates_and_bumps_epoch_once() {
        let state = state();
        state
            .registry()
            .register(ConnectionRecord::new("api.example:443").with_outbound("direct"));
        state.set_exit("atrust").unwrap();
        assert_eq!(state.exit().as_deref(), Some("atrust"));
        assert_eq!(state.epoch(), 1);
        assert_eq!(
            state.connections(),
            0,
            "switching exit must converge connections"
        );
        assert!(state.registry().is_empty());

        // 幂等：同名不推进世代
        state.set_exit("atrust").unwrap();
        assert_eq!(state.epoch(), 1);
    }

    #[test]
    fn set_exit_rejects_unknown_outbound() {
        let state = state();
        let err = state.set_exit("nope").unwrap_err();
        assert!(err.to_string().contains("unknown outbound"));
        assert!(
            err.to_string().contains("atrust"),
            "should list available: {err}"
        );
        assert!(state.exit().is_none());
    }

    #[test]
    fn scene_toggle_flips_and_reports_change() {
        let state = state();
        let first = state.toggle_scene("ai-direct", None).unwrap();
        assert!(first.changed);
        assert!(first.enabled);
        assert_eq!(first.epoch, 1);

        let second = state.toggle_scene("ai-direct", None).unwrap();
        assert!(second.changed);
        assert!(!second.enabled);
        assert_eq!(second.epoch, 2);

        // 显式设置成相同值：不推进世代
        let third = state.toggle_scene("ai-direct", Some(false)).unwrap();
        assert!(!third.changed);
        assert_eq!(third.epoch, 2);
    }

    #[test]
    fn scene_toggle_rejects_unknown_id() {
        let state = state();
        let err = state.toggle_scene("missing", None).unwrap_err();
        assert!(err.to_string().contains("unknown scene"));
    }

    #[test]
    fn scene_toggle_converges_connections() {
        let state = state();
        let (_, company) = state
            .registry()
            .register(ConnectionRecord::new("internal.corp:443").with_scene("company-vpn"));
        let (_, ai) = state
            .registry()
            .register(ConnectionRecord::new("api.example:443").with_scene("ai-direct"));
        assert_eq!(state.connections(), 2);

        let outcome = state.toggle_scene("company-vpn", Some(false)).unwrap();
        assert_eq!(outcome.connections_cancelled, 1);
        assert!(company.is_cancelled());
        assert!(!ai.is_cancelled());
        assert_eq!(state.connections(), 1);
    }

    #[test]
    fn scene_toggle_accepts_display_name() {
        let state = state();
        let (_, company) = state
            .registry()
            .register(ConnectionRecord::new("internal.corp:443").with_scene("company-vpn"));
        let outcome = state.toggle_scene("公司内网", None).unwrap();
        assert!(outcome.changed);
        assert!(!outcome.enabled);
        assert_eq!(outcome.connections_cancelled, 1);
        assert!(company.is_cancelled());
        // 返回的 id_hash 仍按稳定 ID 计算
        assert_eq!(outcome.id_hash, hash_id("company-vpn"));
    }

    #[test]
    fn active_scenes_filters_disabled() {
        let state = state();
        assert_eq!(state.active_scenes().len(), 1);
        assert_eq!(state.active_scenes()[0].id, "company-vpn");
        state.toggle_scene("ai-direct", Some(true)).unwrap();
        assert_eq!(state.active_scenes().len(), 2);
    }

    #[test]
    fn stale_snapshot_hides_routes_and_recovers_without_restart() {
        let state = state();
        state.set_overlay_status(true, None);
        let peer = PeerInfo::new(1, "router")
            .with_vip(ip("10.144.0.2"))
            .with_subnets([net("192.168.0.0/24")]);
        state.update_overlay_snapshot(vec![peer.clone()], vec![]);
        let session = state.overlay_session();
        assert!(state.remote_snapshot_valid());
        state.inner.lock().unwrap().peers_at =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(11));
        assert!(state.status().overlay_running);
        assert!(!state.status().overlay_snapshot_fresh);
        assert!(state.status().peers.is_empty() && state.status().routes.is_empty());
        assert!(!state.remote_peer_online(ip("10.144.0.2")));
        assert!(state.peers().is_empty() && state.route_entries().is_empty());
        state.update_overlay_snapshot(vec![peer], vec![]);
        assert_eq!(state.overlay_session(), session);
        assert!(state.remote_peer_online(ip("10.144.0.2")));
        state.invalidate_overlay_session();
        assert_ne!(state.overlay_session(), session);
        assert!(state.peers().is_empty());
    }

    #[test]
    fn update_overlay_replaces_routes_wholesale() {
        let state = state();
        state.update_overlay(
            vec![
                PeerInfo::new(1, "router")
                    .with_vip(ip("10.144.0.2"))
                    .with_subnets([net("192.168.1.0/24")]),
                PeerInfo::new(2, "pc").with_exit_node(true),
            ],
            Some(net("10.144.0.0/24")),
        );
        let status = state.status();
        assert_eq!(status.peers.len(), 2);
        assert_eq!(status.virtual_ipv4.as_deref(), Some("10.144.0.0/24"));
        // 家庭子网 + 两条 /1 接管路由
        assert_eq!(status.routes.len(), 3);
        assert_eq!(status.routes[0].kind, "home-subnet");

        // 掉线后全量刷新：路由必须消失，不留幽灵
        state.update_overlay(vec![], Some(net("10.144.0.0/24")));
        assert!(state.status().routes.is_empty());
    }

    #[test]
    fn connection_registry_is_the_single_source_of_truth() {
        let state = DaemonState::new();
        assert_eq!(state.connections(), 0);
        let (id, cancellation) = state.register_connection(ConnectionRecord::new("a:1"));
        assert_eq!(state.connections(), 1);
        assert_eq!(state.connections_snapshot().len(), 1);
        assert!(!cancellation.is_cancelled());
        assert!(state.registry().remove(id));
        assert_eq!(state.connections(), 0);
        assert!(state.connections_snapshot().is_empty());
    }

    #[test]
    fn route_entries_report_kind_and_vip() {
        let state = DaemonState::new();
        state.update_routes(vec![
            SubnetRoute::new(net("192.168.1.0/24"), 7, Some(ip("10.144.0.2"))),
            SubnetRoute::with_kind(net("0.0.0.0/1"), 7, RouteKind::ExitNode),
        ]);
        let entries = state.route_entries();
        assert_eq!(entries[0].kind, "home-subnet");
        assert_eq!(entries[0].via_peer, 7);
        assert_eq!(entries[0].via_vip.as_deref(), Some("10.144.0.2"));
        assert_eq!(entries[1].kind, "exit-node");
        assert!(entries[1].via_vip.is_none());
    }

    #[test]
    fn overlay_routes_snapshot_matches_state() {
        let state = DaemonState::new();
        state.update_overlay(
            vec![PeerInfo::new(1, "router").with_subnets([net("10.8.0.0/24")])],
            Some(net("10.144.0.0/24")),
        );
        let table = state.overlay_routes();
        assert!(table.is_virtual(ip("10.144.0.9")));
        assert!(table.contains_overlay(ip("10.8.0.9")));
        assert!(!table.contains_overlay(ip("8.8.8.8")));
    }

    #[test]
    fn helpers_normalize_and_match() {
        assert_eq!(
            normalize_virtual_cidr(net("10.144.0.3/24")),
            net("10.144.0.0/24")
        );
        assert!(cidr_contains(&net("192.168.1.0/24"), ip("192.168.1.5")));
        assert!(!cidr_contains(
            &net("192.168.1.0/24"),
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 5))
        ));
    }

    #[tokio::test]
    async fn remote_control_notification_is_independent() {
        let state = DaemonState::new();
        let notify = state.remote_control_notify();
        state.notify_remote_control_changed();
        tokio::time::timeout(std::time::Duration::from_secs(1), notify.notified())
            .await
            .unwrap();
        state.set_remote_control_status(true, None);
        assert!(state.remote_control_running());
        assert!(state.status().remote_control.unwrap().running);
    }

    #[test]
    fn remote_control_status_views_and_required_persistence() {
        let mut config =
            crate::config::ZnetConfig::parse(include_str!("../../../examples/znet.example.toml"))
                .unwrap();
        config.daemon.remote_control.secret = "ab".repeat(32);
        config.daemon.remote_control.allowed_peers = vec![net("10.0.0.7/32")];
        let runtime = crate::runtime::Runtime::build(
            config.clone(),
            Arc::new(znet_transport::MockTransport::new()),
        )
        .unwrap();
        let state = DaemonState::new().with_runtime(Arc::new(runtime));
        state.set_remote_control_status(false, Some(config.daemon.remote_control.secret.clone()));
        assert_eq!(state.remote_control_error().as_deref(), Some("[REDACTED]"));
        assert!(state.persist_required(&config).is_err());
        state.set_remote_control_status(false, Some("waiting".into()));
        assert_eq!(state.remote_control_error().as_deref(), Some("waiting"));
        let local = serde_json::to_value(state.status()).unwrap();
        assert!(!local
            .to_string()
            .contains(&config.daemon.remote_control.secret));
        assert_eq!(local["remote_control"]["has_secret"], true);
        assert_eq!(local["remote_control"]["allowed_peers"][0], "10.0.0.7/32");
        assert_eq!(local["remote_control"]["error"], "waiting");
        let remote = state.remote_status();
        assert_eq!(remote["can_remote_apply"], cfg!(target_os = "linux"));
        assert_eq!(remote["platform"], local["platform"]);
        assert!(remote["headless"].is_boolean());
        assert!(remote.get("shared_exits").is_some());
        assert!(remote.get("sharing_acl").is_some());
        for view in [remote, state.remote_update_status()] {
            for key in ["remote_control", "secret", "path", "10.0.0.7"] {
                assert!(!view.to_string().contains(key));
            }
        }
    }

    #[test]
    fn reload_preserves_all_host_settings_before_validation() {
        let mut config =
            crate::config::ZnetConfig::parse(include_str!("../../../examples/znet.example.toml"))
                .unwrap();
        config.daemon.remote_control.secret = "ab".repeat(32);
        config.daemon.remote_control.allowed_peers = vec![net("10.0.0.7/32")];
        config.daemon.easytier_bin = Some("trusted/core".into());
        config.daemon.socket = Some("trusted/control".into());
        config.daemon.easytier_socks5_port = Some(17782);
        config.metrics.db_path = "trusted/metrics.db".into();
        config.metrics.web_listen = Some("127.0.0.1:17780".into());
        config.network.raw_toml = Some("instance_name = 'trusted'".into());
        let host = HostSettings::from_config(&config);
        let runtime = crate::runtime::Runtime::build(
            config.clone(),
            Arc::new(znet_transport::MockTransport::new()),
        )
        .unwrap();
        let state = DaemonState::new().with_runtime(Arc::new(runtime));
        config.daemon.remote_control = Default::default();
        config.daemon.easytier_bin = Some("other/core".into());
        config.daemon.socket = None;
        config.daemon.easytier_socks5_port = Some(0);
        config.metrics.db_path = "other.db".into();
        config.metrics.web_listen = Some("invalid listener".into());
        config.network.raw_toml = Some("invalid toml".into());
        config.daemon.debug_logging = !config.daemon.debug_logging;
        state.reload_config(&config).unwrap();
        let runtime = state.runtime().unwrap();
        assert_eq!(HostSettings::from_config(runtime.config()), host);
        assert_eq!(
            runtime.config().daemon.debug_logging,
            config.daemon.debug_logging
        );
    }

    #[test]
    fn scene_group_reload_converges_local_routes_and_preserves_shared_exit_udp() {
        use crate::conns::ConnectionRecord;

        let mut config =
            crate::config::ZnetConfig::parse(include_str!("../../../examples/znet.example.toml"))
                .unwrap();
        let config_scene = znet_core::SceneRuleGroup::enabled("child", "Child", "direct");
        config.scene_groups.push(znet_core::SceneGroup {
            id: "local".into(),
            name: "Local".into(),
            enabled: true,
            source: Default::default(),
            scenes: vec![config_scene],
            skipped_rule_count: 0,
        });
        let transport = Arc::new(znet_transport::MockTransport::new());
        let runtime = crate::runtime::Runtime::build(config.clone(), transport).unwrap();
        let state = DaemonState::new().with_runtime(Arc::new(runtime));
        let (_, local) = state
            .registry()
            .register(ConnectionRecord::new("example.com:443").with_scene("local/child"));
        let (_, shared) = state.registry().register(
            ConnectionRecord::new("udp:10.144.0.3")
                .with_scene("shared-exit:direct")
                .with_outbound("direct"),
        );

        config.scene_groups[0].enabled = false;
        let outcome = state.reload_config(&config).unwrap();
        assert!(outcome.runtime_rebuilt);
        assert_eq!(outcome.connections_cancelled, 1);
        assert!(local.is_cancelled());
        assert!(!shared.is_cancelled());
    }

    /// `reload_config` 必须先换运行期再推进 epoch。
    ///
    /// 反序会让 `data_loop` 看到 `epoch` 已变却仍拿到旧 router / 旧 DNS。
    #[test]
    fn reload_publishes_new_runtime_before_the_new_epoch() {
        use crate::config::ZnetConfig;
        use crate::runtime::Runtime;

        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();

        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let runtime = Arc::new(Runtime::build(config.clone(), transport).unwrap());
        let state = DaemonState::new().with_runtime(runtime);

        let before = state.runtime().expect("runtime mounted");
        let old_epoch = state.epoch();
        let outcome = state.reload_config(&config).unwrap();
        assert!(outcome.runtime_rebuilt);
        assert_eq!(outcome.epoch, old_epoch + 1);

        let after = state.runtime().expect("runtime still mounted");
        assert!(
            !Arc::ptr_eq(&before, &after),
            "reload must publish a rebuilt runtime"
        );
        assert_eq!(state.epoch(), old_epoch + 1);
        // 观察者视角的终态一致性：新 epoch 一定伴随新运行期在场。
        assert!(
            state.runtime().is_some(),
            "a bumped epoch must never be observed without a mounted runtime"
        );
    }

    #[test]
    fn scene_toggle_and_exit_switch_flush_dns_even_without_active_connections() {
        let purge = Arc::new(crate::conns::RecordingDnsPurge::default());
        let state = state().with_dns_purge(Arc::clone(&purge) as Arc<dyn DnsCachePurge>);
        assert!(state.registry().is_empty());

        let outcome = state.toggle_scene("company-vpn", Some(false)).unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.connections_cancelled, 0);
        assert_eq!(purge.reasons(), vec!["scene:company-vpn"]);

        state.set_exit("atrust").unwrap();
        assert_eq!(purge.reasons(), vec!["scene:company-vpn", "exit-change"]);
    }

    #[test]
    fn fake_ip_filter_add_is_persisted_without_converging_live_connections() {
        let path = std::env::temp_dir().join(format!(
            "znet-fake-ip-filter-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut config = crate::config::ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();
        config.dns.fake_ip_filter = (0..255).map(|i| format!("host-{i}.example")).collect();
        let runtime = Arc::new(
            crate::runtime::Runtime::build(config, Arc::new(znet_transport::MockTransport::new()))
                .unwrap(),
        );
        let purge = Arc::new(crate::conns::RecordingDnsPurge::default());
        let state = DaemonState::new()
            .with_runtime(runtime.clone())
            .with_config_path(path.clone())
            .with_dns_purge(purge.clone());
        let (_, cancellation) = state.register_connection(ConnectionRecord::new("unrelated:443"));
        let epoch = state.epoch();
        let query = znet_stack::dns::build_a_query(1, "turn.health.example");
        let old_ip = runtime
            .dns()
            .handle_query(&query, 1_000)
            .unwrap()
            .fake_ip()
            .unwrap();
        for pattern in ["*", "*.*", "+.*", "*.*.*", "??.*", "foo*.bar?"] {
            assert!(state.add_fake_ip_filter(pattern).is_err(), "{pattern}");
        }
        assert!(!path.exists());
        assert_eq!(
            state.add_fake_ip_filter(" TURN.Health.Example ").unwrap(),
            ("turn.health.example".into(), true)
        );
        assert_eq!(
            state.add_fake_ip_filter("turn.health.example").unwrap(),
            ("turn.health.example".into(), false)
        );
        assert!(state.add_fake_ip_filter("extra.example").is_err());
        assert_eq!(state.epoch(), epoch);
        assert!(!cancellation.is_cancelled());
        assert_eq!(state.connections(), 1);
        assert_eq!(purge.reasons(), ["fake-ip-filter"]);
        assert!(Arc::ptr_eq(state.runtime().unwrap().dns(), runtime.dns()));
        assert!(matches!(
            runtime.dns().handle_query(&query, 1_001).unwrap(),
            znet_stack::dns::DnsDecision::Bypass
        ));
        assert_eq!(
            runtime.dns().lookup_domain(old_ip.into()).as_deref(),
            Some("turn.health.example")
        );
        let saved = crate::config::ZnetConfig::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(saved.dns.fake_ip_filter.len(), 256);
        assert_eq!(
            saved.dns.fake_ip_filter.last().unwrap(),
            "turn.health.example"
        );
    }

    #[test]
    fn reload_preserves_fake_ip_pool_and_dns_purge_hook() {
        use crate::config::ZnetConfig;
        use crate::runtime::Runtime;

        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
[[scenes]]
id = "company"
name = "公司内网"
outbound = "direct"
enabled = false
rules = ["DOMAIN-SUFFIX,corp.example"]
"#,
        )
        .unwrap();

        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let runtime = Arc::new(Runtime::build(config.clone(), transport).unwrap());
        let purge = Arc::new(crate::conns::RecordingDnsPurge::default());
        let state = DaemonState::new()
            .with_runtime(Arc::clone(&runtime))
            .with_scenes(config.scenes())
            .with_dns_purge(Arc::clone(&purge) as Arc<dyn DnsCachePurge>);

        // 先往 FakeIpPool 写入一条假 IP 映射。
        let mut query = vec![0u8; 12];
        query[0..2].copy_from_slice(&1u16.to_be_bytes());
        query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        query[4..6].copy_from_slice(&1u16.to_be_bytes());
        for label in "app.example.com".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes()); // A
        query.extend_from_slice(&1u16.to_be_bytes()); // IN
        let decision = runtime.dns().handle_query(&query, 1_000).unwrap();
        let fake_ip = IpAddr::V4(decision.fake_ip().expect("allocated fake ip"));

        // 切换场景（触发 apply_config + rebuild）后：
        // 1. FakeIpPool 反查映射必须保留，避免 1~3 秒闪断；
        // 2. 系统 DNS 刷新钩子必须被触发且不被覆写。
        let toggle = state.toggle_scene_persisted("company", Some(true)).unwrap();
        assert!(toggle.changed);
        assert_eq!(
            state
                .runtime()
                .unwrap()
                .dns()
                .lookup_domain(fake_ip)
                .as_deref(),
            Some("app.example.com"),
            "FakeIpPool reverse mapping must survive scene toggle / reload"
        );
        assert_eq!(purge.reasons(), vec!["scene:company"]);

        // 再次 reload 时，原有 DnsCachePurge 钩子依然生效（未被覆写回 SharedDns）。
        state.reload_config(&config).unwrap();
        assert_eq!(purge.reasons(), vec!["scene:company", "config-change"]);
        assert_eq!(
            state
                .runtime()
                .unwrap()
                .dns()
                .lookup_domain(fake_ip)
                .as_deref(),
            Some("app.example.com")
        );
    }

    #[test]
    fn adding_rule_to_scene_group_converges_existing_default_connections() {
        use crate::config::ZnetConfig;
        use crate::conns::ConnectionRecord;
        use crate::runtime::Runtime;

        let mut config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "sg"
type = "socks5"
server = "127.0.0.1:1080"
"#,
        )
        .unwrap();
        config.scene_groups.push(znet_core::SceneGroup {
            id: "efan".into(),
            name: "efan 分流规则".into(),
            enabled: true,
            source: znet_core::SceneGroupSource::Manual,
            scenes: vec![
                znet_core::SceneRuleGroup::enabled("proxy", "代理规则", "sg")
                    .with_rules(["DOMAIN-SUFFIX,google.com"]),
            ],
            skipped_rule_count: 0,
        });

        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let runtime = Arc::new(Runtime::build(config.clone(), transport).unwrap());
        let state = DaemonState::new().with_runtime(runtime);

        // 加规则前：iplark.com 和 ipv4.iplark.com 走默认出口（direct），baidu.com 也走默认出口。
        let (_, iplark) = state
            .registry()
            .register(ConnectionRecord::new("iplark.com:443").with_outbound("direct"));
        let (_, ipv4_iplark) = state
            .registry()
            .register(ConnectionRecord::new("ipv4.iplark.com:443").with_outbound("direct"));
        let (_, baidu) = state
            .registry()
            .register(ConnectionRecord::new("baidu.com:443").with_outbound("direct"));
        let (_, shared) = state.registry().register(
            ConnectionRecord::new("udp:10.144.0.3")
                .with_scene("shared-exit:direct")
                .with_outbound("direct"),
        );

        // 给代理子场景新增 DOMAIN-SUFFIX,iplark.com 后热生效。
        let outcome = state
            .update_config(None, |cfg| {
                cfg.scene_groups[0].scenes[0]
                    .rules
                    .push("DOMAIN-SUFFIX,iplark.com".into());
                Ok(())
            })
            .unwrap();

        assert_eq!(outcome.connections_cancelled, 2);
        assert!(
            iplark.is_cancelled(),
            "existing default connection to iplark.com must converge"
        );
        assert!(
            ipv4_iplark.is_cancelled(),
            "existing default connection to ipv4.iplark.com must converge"
        );
        assert!(
            !baidu.is_cancelled(),
            "unrelated default connection must survive"
        );
        assert!(
            !shared.is_cancelled(),
            "shared-exit connection must survive"
        );
    }

    #[test]
    fn enabling_scene_converges_existing_default_connections_matching_it() {
        use crate::config::ZnetConfig;
        use crate::conns::ConnectionRecord;
        use crate::runtime::Runtime;

        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"
[[scenes]]
id = "company"
name = "公司内网"
outbound = "atrust"
enabled = false
rules = ["DOMAIN-SUFFIX,corp.example"]
"#,
        )
        .unwrap();

        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let runtime = Arc::new(Runtime::build(config.clone(), transport).unwrap());
        let state = DaemonState::new()
            .with_runtime(runtime)
            .with_scenes(config.scenes());

        let (_, corp) = state
            .registry()
            .register(ConnectionRecord::new("git.corp.example:443").with_outbound("direct"));
        let (_, corp_udp) = state
            .registry()
            .register(ConnectionRecord::new("udp:git.corp.example:443").with_outbound("direct"));
        let (_, other) = state
            .registry()
            .register(ConnectionRecord::new("example.org:443").with_outbound("direct"));

        let toggle = state.toggle_scene_persisted("company", Some(true)).unwrap();
        assert!(toggle.changed);
        assert_eq!(toggle.connections_cancelled, 2);
        assert!(corp.is_cancelled());
        assert!(corp_udp.is_cancelled());
        assert!(!other.is_cancelled());
    }

    #[test]
    fn editing_lower_priority_domain_scene_preserves_higher_priority_process_connection() {
        use crate::config::ZnetConfig;
        use crate::conns::ConnectionRecord;
        use crate::runtime::Runtime;

        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "proxy"
type = "socks5"
server = "127.0.0.1:1080"
[[scenes]]
id = "ai-app"
name = "AI 应用"
outbound = "proxy"
enabled = true
rules = ["PROCESS-NAME,ChatGPT"]
[[scenes]]
id = "web-domains"
name = "网页域名"
outbound = "proxy"
enabled = false
rules = ["DOMAIN-SUFFIX,openai.com"]
"#,
        )
        .unwrap();

        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let runtime = Arc::new(Runtime::build(config.clone(), transport).unwrap());
        let state = DaemonState::new()
            .with_runtime(runtime)
            .with_scenes(config.scenes());

        // 该连接命中了更高优先级、未变更的进程规则组 `ai-app`。
        let (_, proc_conn) = state.registry().register(
            ConnectionRecord::new("api.openai.com:443")
                .with_scene("ai-app")
                .with_outbound("proxy"),
        );
        // 该连接走默认出口，开启低优先级 `web-domains` 后会被其接管，应当收敛。
        let (_, default_conn) = state
            .registry()
            .register(ConnectionRecord::new("chat.openai.com:443").with_outbound("direct"));

        let toggle = state
            .toggle_scene_persisted("web-domains", Some(true))
            .unwrap();
        assert!(toggle.changed);
        assert_eq!(toggle.connections_cancelled, 1);
        assert!(
            !proc_conn.is_cancelled(),
            "higher-priority unchanged process-routed connection must not be cancelled"
        );
        assert!(default_conn.is_cancelled());
    }

    #[tokio::test]
    async fn updater_proxy_dialer_distinguishes_unavailable_direct_and_proxy_outcomes() {
        use crate::{config::ZnetConfig, runtime::Runtime};
        use znet_updater::http::{DialOutcome, Dialer};

        // 1) 无活动运行期 -> Unavailable
        let slot: Arc<Mutex<Option<Arc<Runtime>>>> = Arc::new(Mutex::new(None));
        let dialer = UpdaterProxyDialer(Arc::clone(&slot));
        assert!(matches!(
            dialer.dial("github.com", 443).await,
            DialOutcome::Unavailable
        ));

        // 2) 默认出口为 direct -> Unavailable（禁止把直连当代理回退）
        let direct_cfg = ZnetConfig::parse(
            r#"
[network]
instance_name = "local"
network_name = "mesh"
virtual_ipv4 = "10.144.0.1/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();
        let transport: Arc<dyn znet_transport::Transport> =
            Arc::new(znet_transport::MockTransport::new());
        let direct_rt = Arc::new(Runtime::build(direct_cfg, Arc::clone(&transport)).unwrap());
        assert!(!direct_rt.has_proxy_exit());
        *slot.lock().unwrap() = Some(direct_rt);
        assert!(matches!(
            dialer.dial("github.com", 443).await,
            DialOutcome::Unavailable
        ));

        // 2b) 默认出口为 URLTest 组且组内解析落到 direct -> Unavailable
        let direct_group_cfg = ZnetConfig::parse(
            r#"
[network]
instance_name = "local"
network_name = "mesh"
virtual_ipv4 = "10.144.0.1/24"
[daemon]
default_exit = "auto"
[[outbounds]]
name = "direct"
type = "direct"
[[urltest]]
name = "auto"
nodes = ["direct"]
"#,
        )
        .unwrap();
        let direct_group_rt =
            Arc::new(Runtime::build(direct_group_cfg, Arc::clone(&transport)).unwrap());
        assert!(!direct_group_rt.has_proxy_exit());
        *slot.lock().unwrap() = Some(direct_group_rt);
        assert!(matches!(
            dialer.dial("github.com", 443).await,
            DialOutcome::Unavailable
        ));

        // 3) 默认出口为 SOCKS5 代理但代理服务器未监听 -> Failed（非 Unavailable）
        let proxy_cfg = ZnetConfig::parse(
            r#"
[network]
instance_name = "local"
network_name = "mesh"
virtual_ipv4 = "10.144.0.1/24"
[daemon]
default_exit = "socks-exit"
[[outbounds]]
name = "socks-exit"
type = "socks5"
server = "127.0.0.1:10899"
"#,
        )
        .unwrap();
        let proxy_rt = Arc::new(Runtime::build(proxy_cfg, Arc::clone(&transport)).unwrap());
        assert!(proxy_rt.has_proxy_exit());
        *slot.lock().unwrap() = Some(proxy_rt);
        assert!(matches!(
            dialer.dial("github.com", 443).await,
            DialOutcome::Failed(_)
        ));

        // 4) SOCKS5 代理可用并接受 CONNECT -> Connected
        let mut listener = transport
            .listen(znet_core::Endpoint::direct(
                "127.0.0.1:10899".parse::<std::net::SocketAddr>().unwrap(),
            ))
            .await
            .unwrap();
        let server_task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf).await.unwrap();
            conn.write_all(&[0x05, 0x00]).await.unwrap();
            let _ = conn.read(&mut buf).await.unwrap();
            conn.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            // 保持连接存活直到测试端关闭
            let _ = conn.read(&mut buf).await;
        });
        assert!(matches!(
            dialer.dial("github.com", 443).await,
            DialOutcome::Connected(_)
        ));
        server_task.abort();
    }
}
