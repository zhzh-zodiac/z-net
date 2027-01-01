//! 本地控制 API（UDS 上的 JSON Lines 协议）。
//!
//! `znet-cli` 与桌面 UI 都通过这份协议驱动 daemon（`ARCHITECTURE.md` §4 的
//! 本地控制 API）。选 JSON Lines 而不是二进制：调试时可以直接 `nc -U` 手打，
//! 出问题时先用 `znet-cli status` 读一眼比翻日志快。
//!
//! 语义约定：
//!
//! - **请求可枚举**：[`Request`] 是完整命令集，未知 `cmd` 反序列化即失败；
//! - **错误不抛出**：处理失败返回 `ok=false` + `error`，连接继续可用；
//! - **`net join` 立即生效**：写内存配置 + 原子落盘，并推进 overlay 世代让后台
//!   supervisor 热重启 EasyTier 子进程，不再要求用户手动重启 daemon。

mod auth;
mod dispatch;
mod handlers;
mod network;
pub(crate) mod remote;
mod routing;
pub(crate) use dispatch::scoped;
pub(crate) use remote::authorize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlScope {
    Local,
    Remote,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExchangeToken(pub String);
impl std::fmt::Debug for ExchangeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl From<String> for ExchangeToken {
    fn from(s: String) -> Self {
        Self(s)
    }
}

pub use auth::{
    authenticate_control_request, authenticate_control_response, control_token,
    decode_control_challenge, decode_request, decode_response, encode_request, encode_response,
    CONTROL_TOKEN_ENV,
};
pub(crate) use auth::{sign_control_line, verify_control_line};
pub(crate) use dispatch::status_response;
pub use dispatch::{handle, handle_async, handle_async_shared};
pub use handlers::dispatch_speedtest;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use znet_core::SceneRuleGroup as SceneConfig;

use crate::config::{OutboundConfig, SharedExitConfig};
use crate::speedtest::{SpeedtestMode, SpeedtestOptions};

/// `bench` 的默认轮数。
pub const DEFAULT_BENCH_ROUNDS: u32 = 10;

fn default_rounds() -> u32 {
    DEFAULT_BENCH_ROUNDS
}

fn default_speedtest_duration() -> u8 {
    SpeedtestOptions::default().duration_secs
}

fn default_speedtest_streams() -> u8 {
    SpeedtestOptions::default().streams
}

const SPEEDTEST_DURATION_ERROR: &str = "测速时长须为 1–15 秒";
const SPEEDTEST_STREAMS_ERROR: &str = "并发流数须为 1–8";

fn deserialize_speedtest_duration<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u8, D::Error> {
    u8::deserialize(deserializer).map_err(|_| serde::de::Error::custom(SPEEDTEST_DURATION_ERROR))
}

fn deserialize_speedtest_streams<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u8, D::Error> {
    u8::deserialize(deserializer).map_err(|_| serde::de::Error::custom(SPEEDTEST_STREAMS_ERROR))
}

/// 控制请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    RemoteControlInit {
        allowed_peers: Vec<ipnet::IpNet>,
        port: Option<u16>,
        max_sharing_peers: Option<Vec<ipnet::IpNet>>,
        #[serde(default)]
        rotate: bool,
    },
    RemoteControlSet {
        enabled: Option<bool>,
        port: Option<u16>,
        allowed_peers: Option<Vec<ipnet::IpNet>>,
        max_sharing_peers: Option<Vec<ipnet::IpNet>>,
    },
    RemoteControlExchange {
        #[serde(alias = "peer_vip")]
        peer: IpAddr,
        port: u16,
        token: ExchangeToken,
        #[serde(alias = "request_json")]
        request: Value,
        connect_timeout_ms: Option<u64>,
        request_timeout_ms: Option<u64>,
    },
    UpdateApply,
    UpdateCheck,
    UpdateStatus,
    ClientUpdateDownload {
        version: String,
        platform: Option<String>,
    },
    UpdateDownload {
        #[serde(default)]
        platform: Option<String>,
    },
    UpdateCancel,
    UpdateIgnore {
        version: Option<String>,
    },
    UpdateConfigSet {
        config: znet_updater::UpdateConfig,
    },
    SubscriptionList,
    SubscriptionUpsert {
        subscription: znet_sub::SubscriptionConfig,
        #[serde(default)]
        refresh: bool,
    },
    SubscriptionDelete {
        id: String,
    },
    SubscriptionRefresh {
        #[serde(default)]
        id: Option<String>,
    },
    SubscriptionSelect {
        id: String,
        #[serde(default)]
        region: Option<String>,
        mode: znet_sub::SelectMode,
        #[serde(default)]
        node: Option<String>,
    },
    SubscriptionImportText {
        id: String,
        #[serde(default)]
        name: Option<String>,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_rules: Option<bool>,
    },
    SubscriptionSetImportRules {
        id: String,
        enabled: bool,
    },
    /// 状态总览。
    Status,
    /// Read-only, local socket only. No user-supplied process arguments.
    MeshPeerCenter,
    Diagnostics {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alert_id: Option<String>,
    },
    #[serde(rename = "add_fake_ip_filter")]
    AddFakeIpFilter {
        pattern: String,
    },
    /// 覆盖网路由清单。
    NetRoutes,
    NetSpeedtest {
        target: String,
        #[serde(
            default = "default_speedtest_duration",
            deserialize_with = "deserialize_speedtest_duration"
        )]
        duration_secs: u8,
        #[serde(
            default = "default_speedtest_streams",
            deserialize_with = "deserialize_speedtest_streams"
        )]
        streams: u8,
        #[serde(default)]
        mode: SpeedtestMode,
    },
    /// 场景规则组清单（含开关状态与目标线路）。
    SceneList,
    OutboundList,
    #[serde(rename = "sharing-acl-set")]
    SharingAclSet {
        acl: crate::config::ExitAclConfig,
        #[serde(default)]
        keep_password: bool,
    },
    SharedExitUpsert {
        exit: SharedExitConfig,
    },
    SharedExitDelete {
        id: String,
    },
    PeerExitsDiscover {
        peer: IpAddr,
    },
    /// 新增必须使用独立命令，旧后台不能忽略参数后退化为覆盖写入。
    CreateOutbound {
        outbound: OutboundConfig,
    },
    UpsertOutbound {
        outbound: OutboundConfig,
    },
    DeleteOutbound {
        name: String,
    },
    UpsertScene {
        scene: SceneConfig,
    },
    DeleteScene {
        id: String,
    },
    /// 活跃连接清单（含命中场景 / 线路）。
    Conns,
    /// 加入组网：更新内存配置、原子落盘，并推进 overlay 世代触发 EasyTier 热重启。
    NetJoin {
        /// 本机节点名（EasyTier `instance_name` / `hostname`）；缺省或空串表示「不改动已保存的名称」。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance_name: Option<String>,
        network_name: String,
        #[serde(default)]
        virtual_ipv4: String,
        #[serde(default)]
        peers: Vec<String>,
        /// 网络密钥；缺省或空串表示「不改动已保存的密钥」。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_secret: Option<String>,
        /// 本机向组网发布的子网；缺省表示「不改动已保存的子网」。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subnets: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enable_exit_node: Option<bool>,
    },
    /// 设置默认出口。
    ExitSet {
        outbound: String,
    },
    /// 场景开关；`enabled` 缺省表示翻转。
    ///
    /// `id` 同时接受场景 ID 与展示名（线上格式也接受 `name` 字段）。
    SceneToggle {
        #[serde(alias = "name")]
        id: String,
        /// `None` 表示翻转——线上格式里直接省略该字段。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    SceneGroupList {
        #[serde(default)]
        include_rules: bool,
    },
    SceneGroupToggle {
        #[serde(alias = "name")]
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    SceneGroupSubToggle {
        group_id: String,
        scene_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    SceneGroupSubUpdate {
        group_id: String,
        scene_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outbound: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<Vec<String>>,
    },
    UpsertSceneGroup {
        group: znet_core::SceneGroup,
    },
    DeleteSceneGroup {
        id: String,
    },
    /// 控制面往返压测（CLI 侧测 RTT）。
    Bench {
        #[serde(default = "default_rounds")]
        rounds: u32,
    },
    /// 存活探测。
    Ping,
    /// URLTest：触发（可选单个组）并返回测速快照。
    UrlTest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nodes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<String>,
    },
    /// 热重载配置；`config` 是完整 TOML 文本（CLI 读取文件后发送）。
    Reload {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<String>,
    },
    /// Export portable configuration.
    ExportSnapshot,
    /// Import portable configuration and hot reload.
    ImportSnapshot {
        snapshot: crate::snapshot::ConfigSnapshot,
        #[serde(default)]
        replace: bool,
    },
    /// 请求退出（daemon 进入 `Stopping` 并还原系统状态）。
    Shutdown,
    /// 仅暂停当前进程的接管，保留下一次启动偏好。
    PauseTakeover,
    SyncGrant {
        peer: std::net::IpAddr,
        peer_id: u64,
        session: (String, (u64, u64)),
        selection: std::collections::HashSet<String>,
        confirmed: serde_json::Value,
    },
    SyncRevoke {
        id: String,
    },
    SyncPull {
        version: u8,
    },
    SyncCatalog,
    SyncExport {
        selection: std::collections::HashSet<String>,
    },
    SyncPreview {
        bundle: serde_json::Value,
        #[serde(default)]
        choices: Box<crate::sync::Choices>,
    },
    SyncApply {
        id: String,
    },
    SyncResult {
        id: String,
    },
    SyncUndo {
        id: String,
    },
    ListInterfaces,
    RetryRestore,
    UpgradeStatus,
    UpgradePrepare {
        id: String,
        mode: String,
        version: String,
    },
    UpgradeFinish {
        id: String,
        #[serde(default)]
        cancel: bool,
    },
    /// 暂停 / 恢复单 TUN 接管；暂停时还原系统路由与 NRPT DNS，daemon 与 UI 保持存活。
    SetTakeover {
        enabled: bool,
    },
    /// Connect or disconnect EasyTier without discarding mesh configuration.
    SetOverlay {
        enabled: bool,
    },
    /// Change symmetric NAT hole punching policy and reconcile EasyTier.
    SetSymHolePunching {
        enabled: bool,
    },
    /// Prefer lowest-latency EasyTier route over minimum hop count.
    SetLatencyFirst {
        enabled: bool,
    },
    /// Enable EasyTier KCP proxy to mitigate TCP-over-TCP congestion.
    SetKcpProxy {
        enabled: bool,
    },
    /// 实时开关详细诊断日志（同时持久化到配置）。
    SetLogging {
        enabled: bool,
    },
    /// 获取最近的诊断日志（可选清空）。
    Logs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default)]
        clear: bool,
    },
    /// 紧急一键还原网络配置：关闭代理接管与 EasyTier（保留配置），并执行无状态强制路由/DNS 清理。
    ResetNetwork,
    /// 实时网络监控总览（整机物理 / 代理接管 / EasyTier 速率与 120s 波形、DNS 摘要、DB 占用）。
    MetricsOverview {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        series_secs: Option<usize>,
    },
    /// 多维流量排行榜（出口线路 / 场景 / 域名 / 根域名 / IP / 进程 / 共享对端）。
    MetricsBreakdown {
        dim: crate::metrics::MetricDimension,
        #[serde(default)]
        range: crate::metrics::TimeRange,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outbound: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
        #[serde(default)]
        sort: crate::metrics::BreakdownSort,
    },
    /// 历史时间分桶趋势曲线（1h / 24h / today / 7d / 30d）。
    MetricsHistory {
        scope_type: String,
        #[serde(default)]
        scope_key: Option<String>,
        #[serde(default)]
        range: crate::metrics::TimeRange,
    },
    /// 手动重置或清空监控统计数据（全部 / 历史 / 已关闭连接 / 单条线路计费计数）。
    MetricsReset {
        target: crate::metrics::ResetTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// 运行时调整监控与隐私/保留策略配置（同时持久化到 `znet.toml`）。
    MetricsConfigSet {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        record_domains: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        record_processes: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minutely_retention_hours: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hourly_retention_days: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daily_retention_days: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_db_size_mb: Option<u64>,
    },
    /// 最近已关闭连接环形缓冲（最新在前）。
    ClosedConns {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    /// 发现当前正在使用的本机应用与网站（用于一键捕获分流）。
    DiscoverActive,
}

/// 控制响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    /// 成功响应。
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// 失败响应。
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }

    /// 是否成功。
    pub fn is_ok(&self) -> bool {
        self.ok
    }
}

#[cfg(test)]
mod tests;
