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

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use znet_core::{NetError, NetResult, DEFAULT_SPEEDTEST_PORT};
use znet_overlay::{EasyTierConfig, PeerUri};

use crate::config::{OutboundConfig, SharedExitConfig};
use crate::speedtest::{self, SpeedtestMode, SpeedtestOptions, SpeedtestReport, TopologySnapshot};
use crate::state::{DaemonState, StatusReport};
use std::net::IpAddr;
use std::sync::Arc;
use znet_core::SceneRuleGroup as SceneConfig;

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
    UpdateCheck,
    UpdateStatus,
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

/// 处理一条请求。
///
/// 永不 panic：所有失败都转成 `ok=false` 的响应，因为 daemon 不能因为一条
/// 畸形命令就崩掉整条隧道。
pub fn handle(state: &DaemonState, request: &Request) -> Response {
    match request {
        Request::SubscriptionList
        | Request::SubscriptionUpsert { .. }
        | Request::SubscriptionDelete { .. }
        | Request::SubscriptionRefresh { .. }
        | Request::SubscriptionSelect { .. }
        | Request::SubscriptionSetImportRules { .. }
        | Request::SubscriptionImportText { .. } => crate::subscriptions::handle(state, request),
        Request::Status => {
            let mut value = serde_json::to_value(state.status()).unwrap_or_default();
            value["version"] = json!(znet_updater::VERSION);
            value["git_sha"] = json!(znet_updater::GIT_SHA);
            value["build_target"] = json!(znet_updater::BUILD_TARGET);
            Response::ok(value)
        },
        Request::UpdateStatus => update_response(state),
        Request::UpdateCancel => {state.updater.cancel(); update_response(state)},
        Request::UpdateIgnore { version } => mutation_response(state.update_config(None, |config| {
            if let Some(v) = version { v.parse::<znet_updater::Version>().map_err(NetError::Config)?; }
            config.update.ignored_version = version.clone(); Ok(())
        })),
        Request::UpdateConfigSet { config } => {
            if let Err(e) = config.validate() { return Response::err(e); }
            match state.updater.configure(|| state.update_config(None, |current| {
                current.update=config.clone();Ok(())
            }).map(|_| ()).map_err(|e| e.to_string())) {
                Ok(()) => update_response(state), Err(e) => Response::err(e)
            }
        },
        Request::UpdateCheck | Request::UpdateDownload {..} => Response::err("update operation requires async dispatch"),
        Request::Diagnostics { limit, alert_id } => to_response(serde_json::to_value(
            state.diagnostics.details(*limit, alert_id.as_deref()),
        )),
        Request::AddFakeIpFilter { pattern } => match state.add_fake_ip_filter(pattern) {
            Ok((pattern, added)) => to_response(Ok(serde_json::json!({"pattern": pattern, "added": added}))),
            Err(error) => Response::err(error.to_string()),
        },
        Request::NetSpeedtest { .. } => Response::err("测速需要异步控制接口"),
        Request::NetRoutes => to_response(serde_json::to_value(state.route_entries())),
        Request::SceneList => to_response(serde_json::to_value(state.scenes())),
        Request::SceneGroupList { include_rules } => to_response(serde_json::to_value(state.scene_groups(*include_rules, true))),
        Request::SceneGroupToggle { id, enabled } => mutation_response(state.update_config(None, |config| {
            let groups = &mut config.scene_groups;
            let index = groups.iter().position(|group| group.id == *id)
                .or_else(|| groups.iter().position(|group| group.name == *id))
                .ok_or_else(|| NetError::Config(format!("unknown scene group {id:?}")))?;
            let enabled = enabled.unwrap_or(!groups[index].enabled);
            if enabled && groups[index].is_subscription() {
                for group in groups.iter_mut().filter(|group| group.is_subscription()) {
                    group.enabled = false;
                }
            }
            groups[index].enabled = enabled;
            Ok(())
        })),
        Request::SceneGroupSubToggle { group_id, scene_id, enabled } => mutation_response(state.update_config(None, |config| {
            let scene = config.scene_groups.iter_mut().find(|group| group.id == *group_id)
                .and_then(|group| group.scenes.iter_mut().find(|scene| scene.id == *scene_id))
                .ok_or_else(|| NetError::Config(format!("unknown scene {group_id}/{scene_id}")))?;
            scene.enabled = enabled.unwrap_or(!scene.enabled);
            Ok(())
        })),
        Request::SceneGroupSubUpdate { group_id, scene_id, name, enabled, outbound, rules } => {
            mutation_response(state.update_config(None, |config| {
                let scene = config.scene_groups.iter_mut().find(|group| group.id == *group_id)
                    .and_then(|group| group.scenes.iter_mut().find(|scene| scene.id == *scene_id))
                    .ok_or_else(|| NetError::Config(format!("unknown scene {group_id}/{scene_id}")))?;
                if let Some(name) = name {
                    let name = name.trim();
                    if name.is_empty() {
                        return Err(NetError::Config("scene name must not be empty".into()));
                    }
                    scene.name = name.to_owned();
                }
                if let Some(enabled) = enabled {
                    scene.enabled = *enabled;
                }
                if let Some(outbound) = outbound {
                    scene.outbound.clone_from(outbound);
                }
                if let Some(rules) = rules {
                    scene.rules.clone_from(rules);
                }
                Ok(())
            }))
        }
        Request::UpsertSceneGroup { group } => mutation_response(state.update_config(None, |config| {
            let existing = config.scene_groups.iter_mut().find(|existing| existing.id == group.id);
            if group.is_subscription() || existing.as_ref().is_some_and(|existing| existing.is_subscription()) {
                return Err(NetError::Config("cannot edit a subscription-managed scene group".into()));
            }
            if let Some(existing) = existing {
                *existing = group.clone();
            } else {
                config.scene_groups.push(group.clone());
            }
            Ok(())
        })),
        Request::DeleteSceneGroup { id } => mutation_response(state.update_config(None, |config| {
            let index = config.scene_groups.iter().position(|group| group.id == *id)
                .ok_or_else(|| NetError::Config(format!("unknown scene group {id:?}")))?;
            if config.scene_groups[index].is_subscription() {
                return Err(NetError::Config("remove the subscription or disable its rule import".into()));
            }
            config.scene_groups.remove(index);
            Ok(())
        })),
        Request::OutboundList => match state.runtime() {
            Some(runtime) => Response::ok(Value::Array(
                runtime
                    .config()
                    .outbounds
                    .iter()
                    .map(outbound_view)
                    .chain(runtime.config().subscriptions.iter().filter(|s| s.enabled).flat_map(|s| {
                        let mut groups = vec![json!({"name": format!("sub:{}", s.id), "type": "subscription", "subscription_id": s.id})];
                        if s.region_groups {
                            if let Some(cache) = runtime.subscriptions().get(&s.id) {
                                groups.extend(cache.regions.iter().map(|r| json!({"name": r.group_name, "type": "subscription", "subscription_id": s.id, "region": r.code})));
                            }
                        }
                        groups
                    }))
                    .collect(),
            )),
            None => Response::err("outbound list requires a runtime"),
        },
        Request::SharingAclSet { acl, keep_password } => {
            mutation_response(state.update_config(None, |config| {
                let mut next = acl.clone();
                if *keep_password && next.username.is_some() && next.password.is_none() {
                    next.password = config.sharing.acl.password.clone();
                }
                next.validate()?;
                config.sharing.acl = next;
                Ok(())
            }))
        }
        Request::SharedExitUpsert { exit } => {
            mutation_response(state.update_config(None, |config| {
                let existing = config
                    .daemon
                    .shared_exits
                    .iter_mut()
                    .find(|item| item.id == exit.id);
                if exit.port == DEFAULT_SPEEDTEST_PORT
                    && existing.as_ref().is_none_or(|item| item.port != exit.port)
                {
                    return Err(NetError::Config(format!(
                        "端口 {DEFAULT_SPEEDTEST_PORT} 保留用于组网测速"
                    )));
                }
                if let Some(existing) = existing {
                    *existing = exit.clone();
                } else {
                    config.daemon.shared_exits.push(exit.clone());
                }
                Ok(())
            }))
        }
        Request::SharedExitDelete { id } => {
            mutation_response(state.update_config(None, |config| {
                let before = config.daemon.shared_exits.len();
                config.daemon.shared_exits.retain(|item| item.id != *id);
                if before == config.daemon.shared_exits.len() {
                    return Err(NetError::Config(format!("unknown shared exit {id:?}")));
                }
                Ok(())
            }))
        }
        Request::PeerExitsDiscover { peer } => Response::ok(json!({"peer": peer, "exits": []})),
        Request::UpsertOutbound { outbound } => {
            mutation_response(state.update_config(None, |config| {
                if let OutboundConfig::PeerExit { peer, .. } = outbound {
                    let local_vip = config.network.virtual_ipv4.addr();
                    if *peer == local_vip {
                        return Err(NetError::Config(format!(
                            "peer-exit target {peer} matches this device's own virtual IP ({local_vip}); cannot point a peer exit to yourself"
                        )));
                    }
                }
                if let Some(existing) = config
                    .outbounds
                    .iter_mut()
                    .find(|item| item.name() == outbound.name())
                {
                    *existing = outbound.clone();
                } else {
                    config.outbounds.push(outbound.clone());
                }
                Ok(())
            }))
        }
        Request::DeleteOutbound { name } => {
            mutation_response(state.update_config(None, |config| {
                let index = config
                    .outbounds
                    .iter()
                    .position(|item| item.name() == name)
                    .ok_or_else(|| NetError::Config(format!("unknown outbound {name:?}")))?;
                if matches!(config.outbounds[index], OutboundConfig::Direct { .. }) {
                    return Err(NetError::Config(format!(
                        "cannot delete direct outbound {name:?}"
                    )));
                }
                if config.default_exit().as_deref() == Some(name) {
                    return Err(NetError::Config(format!(
                        "outbound {name:?} is referenced by default_exit"
                    )));
                }
                if let Some(scene) = config.scenes.iter().find(|scene| scene.outbound == *name) {
                    return Err(NetError::Config(format!(
                        "outbound {name:?} is referenced by scene {:?}",
                        scene.id
                    )));
                }
                if let Some((group, scene)) = config.scene_groups.iter().find_map(|group| {
                    group
                        .scenes
                        .iter()
                        .find(|scene| scene.outbound == *name)
                        .map(|scene| (group, scene))
                }) {
                    return Err(NetError::Config(format!(
                        "outbound {name:?} is referenced by scene group {}/{}",
                        group.id, scene.id
                    )));
                }
                if let Some(group) = config
                    .urltest
                    .iter()
                    .find(|group| group.nodes.iter().any(|node| node == name))
                {
                    return Err(NetError::Config(format!(
                        "outbound {name:?} is referenced by urltest {:?}",
                        group.name
                    )));
                }
                if config
                    .daemon
                    .shared_exits
                    .iter()
                    .any(|exit| exit.outbound == *name)
                {
                    return Err(NetError::Config(format!(
                        "outbound {name:?} is referenced by a shared exit"
                    )));
                }
                config.outbounds.remove(index);
                Ok(())
            }))
        }
        Request::UpsertScene { scene } => {
            // A newly enabled rule can redirect connections that previously had no scene.
            let existing = state.scenes().iter().any(|item| item.id == scene.id);
            let scope = existing.then_some(scene.id.as_str());
            mutation_response(state.update_config(scope, |config| {
                if let Some(existing) = config.scenes.iter_mut().find(|item| item.id == scene.id) {
                    *existing = scene.clone();
                } else {
                    config.scenes.push(scene.clone());
                }
                Ok(())
            }))
        }
        Request::DeleteScene { id } => mutation_response(state.update_config(Some(id), |config| {
            let index = config
                .scenes
                .iter()
                .position(|scene| scene.id == *id)
                .ok_or_else(|| NetError::Config(format!("unknown scene {id:?}")))?;
            config.scenes.remove(index);
            Ok(())
        })),
        Request::Conns => to_response(serde_json::to_value(state.connections_snapshot())),
        Request::ExitSet { outbound } => match state.set_exit_persisted(outbound) {
            Ok(()) => Response::ok(json!({
                "exit": outbound,
                "epoch": state.epoch(),
                "connections": state.connections(),
            })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::SceneToggle { id, enabled } => match state.toggle_scene_persisted(id, *enabled) {
            Ok(outcome) => to_response(serde_json::to_value(outcome)),
            Err(err) => Response::err(err.to_string()),
        },
        Request::NetJoin {
            instance_name,
            network_name,
            virtual_ipv4,
            peers,
            network_secret,
            subnets,
            enable_exit_node,
        } => match JoinRequest::parse(network_name, virtual_ipv4, peers, subnets.as_deref())
            .and_then(|joined| apply_net_join(
                state,
                joined,
                instance_name.as_deref(),
                network_secret.as_deref(),
                *enable_exit_node,
            )) {
            Ok(value) => Response::ok(value),
            Err(err) => Response::err(err.to_string()),
        },
        Request::Bench { rounds } => Response::ok(json!({
            "rounds": rounds,
            "accepted": true,
        })),
        // 同步路径只返回缓存快照；真正触发探测走 [`handle_async`]。
        Request::UrlTest { group } => match state.runtime() {
            Some(runtime) => {
                let names = match group {
                    Some(name) => vec![name.clone()],
                    None => runtime.urltest_names(),
                };
                let mut views = Vec::with_capacity(names.len());
                for name in names {
                    match runtime.urltest_view(&name) {
                        Some(view) => views.push(urltest_json(&view)),
                        None => {
                            return Response::err(format!(
                                "unknown urltest group {name:?}; available: {:?}",
                                runtime.urltest_names()
                            ))
                        }
                    }
                }
                Response::ok(json!({ "triggered": false, "groups": views }))
            }
            None => Response::err("urltest requires a runtime (start znetd with --config)"),
        },
        Request::Reload { config } => match config {
            Some(text) => match crate::config::ZnetConfig::parse(text) {
                Ok(config) => match state.reload_config(&config) {
                    Ok(outcome) => to_response(serde_json::to_value(outcome)),
                    Err(err) => Response::err(err.to_string()),
                },
                Err(err) => Response::err(err.to_string()),
            },
            None => Response::err(
                "reload requires the config text (use znet-cli reload --config <path>)",
            ),
        },
        Request::ExportSnapshot => match state.runtime() {
            Some(runtime) => to_response(serde_json::to_value(
                crate::snapshot::ConfigSnapshot::export(runtime.config()),
            )),
            None => Response::err("snapshot export requires a runtime"),
        },
        Request::ImportSnapshot { snapshot, replace } => {
            let mode = if *replace {
                crate::snapshot::ImportMode::Replace
            } else {
                crate::snapshot::ImportMode::Merge
            };
            match state.update_config(None, |current| {
                *current = snapshot.apply(current, mode)?;
                Ok(())
            }) {
                Ok(outcome) => to_response(serde_json::to_value(outcome)),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::Ping => Response::ok(json!({ "pong": true })),
        Request::PauseTakeover => {
            state.pause_takeover();
            Response::ok(json!({ "enabled": false, "phase": state.phase().as_str() }))
        }
        Request::SetTakeover { enabled } => match state.set_takeover_persisted(*enabled) {
            Ok(phase) => Response::ok(json!({ "enabled": enabled, "phase": phase.as_str() })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::SetOverlay { enabled } => {
            let result = state.update_config(None, |config| {
                config.network.enabled = *enabled;
                Ok(())
            });
            match result {
                Ok(_) => {
                    if let Some(runtime) = state.runtime() {
                        let network = &runtime.config().network;
                        state.set_network_config(
                            network.network_name.clone(),
                            Some(network.virtual_ipv4),
                            network.peers.clone(),
                            network.subnets.iter().map(ToString::to_string).collect(),
                        );
                        if !enabled {
                            state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
                        }
                    }
                    Response::ok(json!({ "enabled": enabled }))
                }
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetSymHolePunching { enabled } => {
            match state.update_config(None, |config| {
                config.network.disable_sym_hole_punching = !enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"disable_sym_hole_punching": !enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetLatencyFirst { enabled } => {
            match state.update_config(None, |config| {
                config.network.latency_first = *enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"latency_first": *enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetKcpProxy { enabled } => {
            match state.update_config(None, |config| {
                config.network.enable_kcp_proxy = *enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"enable_kcp_proxy": *enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetLogging { enabled } => {
            crate::logging::set_enabled(*enabled);
            if state.runtime().is_some() {
                if let Err(err) = state.update_config(None, |config| {
                    config.daemon.debug_logging = *enabled;
                    Ok(())
                }) {
                    return Response {
                        ok: false,
                        data: Some(json!({"runtime_changed": true, "persisted": false, "enabled": enabled})),
                        error: Some(format!("logging switched at runtime but persistence failed: {err}")),
                    };
                }
            }
            Response::ok(json!({
                "enabled": crate::logging::is_enabled(),
                "log_path": crate::logging::log_path().map(|p| p.display().to_string()),
            }))
        }
        Request::Logs { limit, clear } => {
            if *clear && !crate::logging::clear() {
                return Response::err("log writer queue full");
            }
            let lines = crate::logging::recent(*limit);
            let (dropped, write_failures) = crate::logging::write_counters();
            Response::ok(json!({
                "enabled": crate::logging::is_enabled(),
                "log_path": crate::logging::log_path().map(|p| p.display().to_string()),
                "lines": lines,
                "dropped": dropped,
                "write_failures": write_failures,
            }))
        }
        Request::Shutdown => {
            state.set_phase(crate::state::Phase::Stopping);
            Response::ok(json!({ "shutdown": true }))
        }
        Request::ResetNetwork => {
            let Ok(_guard) = state.takeover_lifecycle.try_lock() else {
                return reset_network_response(state, Err("takeover transition is in progress".into()));
            };
            let Some(_reset) = state.begin_reset() else {
                return reset_network_response(state, Err("network reset is already in progress".into()));
            };
            let report = disable_takeover_and_overlay(state).and_then(|()| run_network_reset(state));
            reset_network_response(state, report)
        }
        Request::MetricsOverview { series_secs } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let secs = series_secs.unwrap_or(60).clamp(1, crate::metrics::DEFAULT_SPEED_RING_LEN);
            let snapshot = state.metrics().overview(now_ts, secs, state.connections());
            to_response(serde_json::to_value(snapshot))
        }
        Request::MetricsBreakdown {
            dim,
            range,
            origin,
            outbound,
            limit,
            sort,
        } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let outbound_filter = outbound.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let origin_filter = crate::metrics::TrafficOrigin::parse_filter(origin.as_deref());
            let active = state.active_dim_counts_filtered(outbound_filter, origin_filter);
            let query = crate::metrics::BreakdownQuery {
                dim: *dim,
                range: *range,
                origin: origin_filter,
                outbound: outbound_filter.map(str::to_owned),
                limit: limit.unwrap_or(50),
                sort: *sort,
            };
            let resp = state.metrics().breakdown(&query, now_ts, &active);
            to_response(serde_json::to_value(resp))
        }
        Request::MetricsHistory {
            scope_type,
            scope_key,
            range,
        } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let query = crate::metrics::HistoryQuery {
                scope_type: scope_type.clone(),
                scope_key: scope_key.clone().unwrap_or_else(|| "all".to_owned()),
                range: *range,
            };
            let resp = state.metrics().history(&query, now_ts);
            to_response(serde_json::to_value(resp))
        }
        Request::MetricsReset { target, key } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            match state.metrics().reset(*target, key.as_deref(), now_ts) {
                Ok(report) => to_response(serde_json::to_value(report)),
                Err(err) => Response::err(err),
            }
        }
        Request::MetricsConfigSet {
            enabled,
            record_domains,
            record_processes,
            minutely_retention_hours,
            hourly_retention_days,
            daily_retention_days,
            max_db_size_mb,
        } => {
            let mut next_cfg = state.metrics().config();
            if let Some(v) = enabled {
                next_cfg.enabled = *v;
            }
            if let Some(v) = record_domains {
                next_cfg.record_domains = *v;
            }
            if let Some(v) = record_processes {
                next_cfg.record_processes = *v;
            }
            if let Some(v) = minutely_retention_hours {
                next_cfg.minutely_retention_hours = (*v).clamp(1, 24 * 7);
            }
            if let Some(v) = hourly_retention_days {
                next_cfg.hourly_retention_days = (*v).clamp(1, 365);
            }
            if let Some(v) = daily_retention_days {
                next_cfg.daily_retention_days = (*v).clamp(7, 3650);
            }
            if let Some(v) = max_db_size_mb {
                next_cfg.max_db_size_mb = (*v).clamp(5, 1024);
            }
            state.metrics().update_config(next_cfg.clone());
            if state.runtime().is_some() {
                if let Err(err) = state.update_config(None, |config| {
                    config.metrics = next_cfg.clone();
                    Ok(())
                }) {
                    return Response::err(err.to_string());
                }
            }
            to_response(serde_json::to_value(next_cfg))
        }
        Request::ClosedConns { limit } => {
            let items = state.closed_connections(limit.unwrap_or(200).min(1000));
            to_response(serde_json::to_value(items))
        }
        Request::DiscoverActive => {
            let snapshot = crate::discover::discover_active_targets(state);
            to_response(serde_json::to_value(snapshot))
        }
    }
}

fn disable_takeover_and_overlay(state: &DaemonState) -> Result<(), String> {
    state.set_takeover_desired(false);
    state.set_takeover_error(None);
    if state.runtime().is_some() {
        state
            .update_config(None, |config| {
                config.daemon.auto_takeover = false;
                config.network.enabled = false;
                Ok(())
            })
            .map_err(|err| err.to_string())?;
        if let Some(runtime) = state.runtime() {
            let network = &runtime.config().network;
            state.set_network_config(
                network.network_name.clone(),
                Some(network.virtual_ipv4),
                network.peers.clone(),
                network.subnets.iter().map(ToString::to_string).collect(),
            );
            state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
        }
    }
    state.set_overlay_status(false, None);
    state.registry().converge_all();
    Ok(())
}

type ResetReport = znet_platform::NetworkResetReport;

fn run_network_reset(state: &DaemonState) -> Result<ResetReport, String> {
    if state.restore_error().is_some() {
        let restored = crate::state::retry_pending_restore(&state.pending_restore);
        state.set_restore_error(restored.as_ref().err().cloned());
        restored?;
    }
    state
        .run_network_reset()
        .ok_or_else(|| "system reset unavailable".into())
}

fn reset_network_response(state: &DaemonState, report: Result<ResetReport, String>) -> Response {
    let (report, executed) = match report {
        Ok(report) => {
            let executed = !report.executed.is_empty();
            (report, executed)
        }
        Err(error) => (
            ResetReport {
                warnings: vec![error],
                ..ResetReport::default()
            },
            false,
        ),
    };
    let outcome = if report.warnings.is_empty() && report.succeeded > 0 {
        "success"
    } else if report.succeeded > 0 {
        "partial"
    } else {
        "failed"
    };
    let status = state.status();
    Response {
        ok: outcome == "success",
        data: Some(json!({
            "outcome": outcome,
            "takeover_disabled": !state.takeover_desired() && !status.takeover
                && !matches!(status.phase, crate::state::Phase::Starting | crate::state::Phase::Restoring | crate::state::Phase::RestoreFailed),
            "overlay_disabled": !status.overlay_enabled,
            "system_reset_executed": executed,
            "phase": status.phase.as_str(),
            "executed": report.executed,
            "succeeded": report.succeeded,
            "warnings": report.warnings,
        })),
        error: (outcome != "success").then(|| {
            if report.warnings.is_empty() {
                "no system reset commands succeeded".into()
            } else {
                report.warnings.join("; ")
            }
        }),
    }
}

fn mutation_response(result: NetResult<crate::state::ReloadOutcome>) -> Response {
    match result {
        Ok(outcome) => to_response(serde_json::to_value(outcome)),
        Err(err) => Response::err(err.to_string()),
    }
}

fn outbound_view(outbound: &OutboundConfig) -> Value {
    match outbound {
        OutboundConfig::Direct { name, .. } => {
            json!({"name": name, "type": "direct", "server": null, "peer": null, "port": null, "sni": null, "skip_cert_verify": false, "has_auth": false})
        }
        OutboundConfig::Socks5 {
            name,
            server,
            username,
            password,
            ..
        }
        | OutboundConfig::Http {
            name,
            server,
            username,
            password,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": username.is_some() || password.is_some()})
        }
        OutboundConfig::AnyTls {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::PeerExit {
            name,
            peer,
            port,
            username,
            password,
        } => {
            json!({"name": name, "type": outbound.kind(), "server": null, "peer": peer, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": username.is_some() || password.is_some()})
        }
        OutboundConfig::Shadowsocks {
            name,
            server,
            cipher,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": true, "cipher": cipher})
        }
        OutboundConfig::Trojan {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::Vmess {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        }
        | OutboundConfig::Vless {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::Hysteria2 {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
    }
}

#[derive(Serialize)]
struct SpeedtestResponse {
    target_vip: IpAddr,
    hostname: Option<String>,
    mode: SpeedtestMode,
    duration_secs: u8,
    streams: u8,
    #[serde(flatten)]
    report: SpeedtestReport,
}

fn speedtest_target<'a>(
    status: &'a StatusReport,
    target: &str,
) -> Result<(IpAddr, Option<&'a znet_overlay::PeerInfo>), &'static str> {
    let (vip, peer) = if let Ok(vip) = target.parse::<IpAddr>() {
        (vip, status.peers.iter().find(|peer| peer.vip == Some(vip)))
    } else {
        let mut matches = status
            .peers
            .iter()
            .filter(|peer| peer.hostname.eq_ignore_ascii_case(target));
        let peer = matches.next().ok_or("未找到在线节点")?;
        if matches.next().is_some() {
            return Err("找到多个同名节点，请传入具体虚拟 IP");
        }
        (peer.vip.ok_or("在线节点没有虚拟 IP")?, Some(peer))
    };
    let local = status.virtual_ipv4.as_deref().and_then(|value| {
        value
            .parse::<IpNet>()
            .ok()
            .map(|net| net.addr())
            .or_else(|| value.parse().ok())
    });
    if local == Some(vip) {
        return Err("不能对本机执行测速");
    }
    Ok((vip, peer))
}

pub async fn dispatch_speedtest(state: Arc<DaemonState>, request: Request) -> Response {
    handle_speedtest(&state, &request).await
}

async fn handle_speedtest(state: &DaemonState, request: &Request) -> Response {
    let Request::NetSpeedtest {
        target,
        duration_secs,
        streams,
        mode,
    } = request
    else {
        return Response::err("需要 net-speedtest 请求");
    };
    let Ok(_permit) = state.speedtest_lock().try_acquire_owned() else {
        return Response::err("本机已有测速正在进行中，请稍候");
    };
    let target = target.trim();
    if target.is_empty() {
        return Response::err("测速目标不能为空，请传入虚拟 IP 或节点名");
    }
    if !(1..=15).contains(duration_secs) {
        return Response::err(SPEEDTEST_DURATION_ERROR);
    }
    if !(1..=8).contains(streams) {
        return Response::err(SPEEDTEST_STREAMS_ERROR);
    }

    let status = state.status();
    let (target_vip, peer) = match speedtest_target(&status, target) {
        Ok(target) => target,
        Err(err) => return Response::err(err),
    };
    if !status.overlay_running {
        return Response::err("组网尚未启动，无法测速");
    }
    let Some(transport) = state.overlay_transport() else {
        return Response::err("组网传输尚未就绪，无法测速");
    };
    let topology_snapshot = peer.map_or_else(TopologySnapshot::default, |peer| TopologySnapshot {
        route_cost: Some(peer.cost.as_str().to_owned()),
        next_hop: peer
            .next_hop_hostname
            .clone()
            .or_else(|| peer.next_hop_peer_id.map(|id| id.to_string())),
        tunnel_proto: peer.tunnel_proto.clone(),
    });
    let options = SpeedtestOptions {
        mode: *mode,
        duration_secs: *duration_secs,
        streams: *streams,
    };
    // run_speedtest applies deadline_for to the complete network operation.
    match speedtest::run_speedtest(
        transport.as_ref(),
        target_vip,
        DEFAULT_SPEEDTEST_PORT,
        options,
    )
    .await
    {
        Ok(mut report) => {
            report.topology_snapshot = topology_snapshot;
            to_response(serde_json::to_value(SpeedtestResponse {
                target_vip,
                hostname: peer.map(|peer| peer.hostname.clone()),
                mode: *mode,
                duration_secs: *duration_secs,
                streams: *streams,
                report,
            }))
        }
        Err(err) => Response::err(err),
    }
}

/// 异步处理一条请求：`urlTest` 会真正触发并发探测。
///
/// `server` 用这个入口；其它命令仍然走同步的 [`handle`]，保持既有行为不变。
pub async fn handle_async(state: &DaemonState, request: &Request) -> Response {
    if matches!(request, Request::NetSpeedtest { .. }) {
        return handle_speedtest(state, request).await;
    }
    if matches!(
        request,
        Request::SubscriptionRefresh { .. } | Request::SubscriptionUpsert { refresh: true, .. }
    ) {
        return crate::subscriptions::refresh(state, request).await;
    }
    if let Request::PeerExitsDiscover { peer } = request {
        let exits = if state.status().overlay_running {
            if let Some(transport) = state.overlay_transport() {
                crate::exit_server::discover_peer_exits(
                    transport.as_ref(),
                    *peer,
                    std::time::Duration::from_secs(2),
                )
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        return Response::ok(json!({"peer": peer, "exits": exits}));
    }
    if let Request::UrlTest { group } = request {
        let Some(runtime) = state.runtime() else {
            return Response::err("urltest requires a runtime (start znetd with --config)");
        };
        return match runtime.run_urltest(group.as_deref()).await {
            Ok(views) => Response::ok(json!({
                "triggered": true,
                "groups": views.iter().map(urltest_json).collect::<Vec<_>>(),
            })),
            Err(err) => Response::err(err.to_string()),
        };
    }
    handle(state, request)
}

async fn reset_network_async(state: std::sync::Arc<DaemonState>) -> Response {
    let Some(_reset) = state.begin_reset() else {
        return reset_network_response(&state, Err("network reset is already in progress".into()));
    };
    state.set_takeover_desired(false);
    let lifecycle = std::sync::Arc::clone(&state.takeover_lifecycle);
    let guard = match tokio::time::timeout(
        std::time::Duration::from_secs(12),
        lifecycle.lock_owned(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(_) => {
            return reset_network_response(
                &state,
                Err("timed out waiting for takeover restoration".into()),
            )
        }
    };
    let reset_state = std::sync::Arc::clone(&state);
    let report = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        disable_takeover_and_overlay(&reset_state)?;
        run_network_reset(&reset_state)
    })
    .await
    .unwrap_or_else(|err| Err(format!("network reset task failed: {err}")));
    reset_network_response(&state, report)
}

/// 供 `server` 入口使用：异步命令直接执行，同步命令（含可能持锁写盘/编译规则的配置变更）
/// 统一调度到 `tokio::task::spawn_blocking`，避免阻塞 Tokio 异步 worker 线程。
pub async fn handle_async_shared(state: std::sync::Arc<DaemonState>, request: Request) -> Response {
    handle_with_audit(state, request, |line| crate::logging::audit("audit", line)).await
}

async fn handle_with_audit(
    state: std::sync::Arc<DaemonState>,
    request: Request,
    write_audit: impl FnOnce(String),
) -> Response {
    let Some((cmd, parameter)) = audit_request(&request) else {
        return dispatch_shared(state, request).await;
    };
    let start = std::time::Instant::now();
    let response = dispatch_shared(state, request).await;
    let mut event = json!({
        "cmd": cmd,
        "result": if response.ok { "ok" } else { "err" },
        "elapsed_ms": start.elapsed().as_millis() as u64,
    });
    if let Some((name, value)) = parameter {
        event[name] = json!(value);
    }
    if !response.ok {
        let persisted_logging_failed = cmd == "set-logging"
            && response
                .data
                .as_ref()
                .is_some_and(|data| data["runtime_changed"] == true);
        event["error_code"] = json!(if persisted_logging_failed {
            "runtime_changed_persist_failed"
        } else {
            "command_failed"
        });
    }
    write_audit(event.to_string());
    response
}

async fn dispatch_shared(state: std::sync::Arc<DaemonState>, request: Request) -> Response {
    if matches!(
        request,
        Request::UpdateCheck | Request::UpdateDownload { .. }
    ) {
        let config = update_config(&state);
        if !config.enabled {
            return Response::err("updates disabled");
        }
        if let Request::UpdateDownload {
            platform: Some(ref key),
        } = request
        {
            if znet_updater::manifest::platform(
                std::env::consts::OS,
                std::env::consts::ARCH,
                key.ends_with("installer"),
            )
            .ok()
                != Some(key.as_str())
            {
                return Response::err("unsupported platform");
            }
        }
        let result = match request {
            Request::UpdateCheck => state.updater.start_check(config),
            Request::UpdateDownload { platform } => state.updater.start_download(platform),
            _ => unreachable!(),
        };
        return match result {
            Ok(()) => update_response(&state),
            Err(e) => Response::err(e),
        };
    }
    if matches!(request, Request::ResetNetwork) {
        return reset_network_async(state).await;
    }

    if matches!(request, Request::NetSpeedtest { .. }) {
        return dispatch_speedtest(state, request).await;
    }

    let is_async_cmd = matches!(
        request,
        Request::SubscriptionRefresh { .. }
            | Request::SubscriptionUpsert { refresh: true, .. }
            | Request::PeerExitsDiscover { .. }
            | Request::UrlTest { .. }
    );
    if is_async_cmd {
        return handle_async(&state, &request).await;
    }
    tokio::task::spawn_blocking(move || handle(&state, &request))
        .await
        .unwrap_or_else(|err| Response::err(format!("control command task failed: {err}")))
}

type AuditParameter = (&'static str, bool);

fn audit_request(request: &Request) -> Option<(&'static str, Option<AuditParameter>)> {
    match request {
        Request::UpdateCheck | Request::UpdateStatus => None,
        Request::UpdateDownload { .. } => Some(("update-download", None)),
        Request::UpdateCancel => Some(("update-cancel", None)),
        Request::UpdateIgnore { .. } => Some(("update-ignore", None)),
        Request::UpdateConfigSet { .. } => Some(("update-config-set", None)),
        Request::ExitSet { .. } => Some(("exit-set", None)),
        Request::UpsertSceneGroup { .. } => Some(("upsert-scene-group", None)),
        Request::DeleteSceneGroup { .. } => Some(("delete-scene-group", None)),
        Request::UpsertScene { .. } => Some(("upsert-scene", None)),
        Request::DeleteScene { .. } => Some(("delete-scene", None)),
        Request::AddFakeIpFilter { .. } => Some(("add-fake-ip-filter", None)),
        Request::UpsertOutbound { .. } => Some(("upsert-outbound", None)),
        Request::DeleteOutbound { .. } => Some(("delete-outbound", None)),
        Request::SharingAclSet { keep_password, .. } => {
            Some(("sharing-acl-set", Some(("keep_password", *keep_password))))
        }
        Request::SharedExitUpsert { .. } => Some(("shared-exit-upsert", None)),
        Request::SharedExitDelete { .. } => Some(("shared-exit-delete", None)),
        Request::NetJoin {
            enable_exit_node, ..
        } => Some((
            "net-join",
            enable_exit_node.map(|value| ("enable_exit_node", value)),
        )),
        Request::Reload { .. } => Some(("reload", None)),
        Request::ImportSnapshot { replace, .. } => {
            Some(("import-snapshot", Some(("replace", *replace))))
        }
        Request::ResetNetwork => Some(("reset-network", None)),
        Request::Shutdown => Some(("shutdown", None)),
        Request::PauseTakeover => Some(("pause-takeover", None)),
        Request::MetricsReset { .. } => Some(("metrics-reset", None)),
        Request::SubscriptionUpsert { refresh, .. } => {
            Some(("subscription-upsert", Some(("refresh", *refresh))))
        }
        Request::SubscriptionDelete { .. } => Some(("subscription-delete", None)),
        Request::SubscriptionRefresh { .. } => Some(("subscription-refresh", None)),
        Request::SubscriptionSelect { .. } => Some(("subscription-select", None)),
        Request::SubscriptionImportText { .. } => Some(("subscription-import-text", None)),
        Request::SetTakeover { enabled, .. } => Some(("set-takeover", Some(("enabled", *enabled)))),
        Request::SetOverlay { enabled, .. } => Some(("set-overlay", Some(("enabled", *enabled)))),
        Request::SetLogging { enabled, .. } => Some(("set-logging", Some(("enabled", *enabled)))),
        Request::SetSymHolePunching { enabled, .. } => {
            Some(("set-sym-hole-punching", Some(("enabled", *enabled))))
        }
        Request::SetLatencyFirst { enabled, .. } => {
            Some(("set-latency-first", Some(("enabled", *enabled))))
        }
        Request::SetKcpProxy { enabled, .. } => {
            Some(("set-kcp-proxy", Some(("enabled", *enabled))))
        }
        Request::SubscriptionSetImportRules { enabled, .. } => {
            Some(("subscription-set-import-rules", Some(("enabled", *enabled))))
        }
        Request::SceneToggle { enabled, .. } => {
            Some(("scene-toggle", enabled.map(|value| ("enabled", value))))
        }
        Request::SceneGroupToggle { enabled, .. } => Some((
            "scene-group-toggle",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::SceneGroupSubToggle { enabled, .. } => Some((
            "scene-group-sub-toggle",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::SceneGroupSubUpdate { enabled, .. } => Some((
            "scene-group-sub-update",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::MetricsConfigSet { enabled, .. } => Some((
            "metrics-config-set",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::Logs { clear: true, .. } => Some(("logs-clear", Some(("clear", true)))),
        Request::Status
        | Request::Diagnostics { .. }
        | Request::NetRoutes
        | Request::NetSpeedtest { .. }
        | Request::SceneList
        | Request::SceneGroupList { .. }
        | Request::OutboundList
        | Request::Conns
        | Request::ClosedConns { .. }
        | Request::PeerExitsDiscover { .. }
        | Request::Bench { .. }
        | Request::UrlTest { .. }
        | Request::ExportSnapshot
        | Request::Ping
        | Request::MetricsOverview { .. }
        | Request::MetricsBreakdown { .. }
        | Request::MetricsHistory { .. }
        | Request::DiscoverActive
        | Request::SubscriptionList
        | Request::Logs { clear: false, .. } => None,
    }
}

fn urltest_json(view: &crate::runtime::UrlTestView) -> Value {
    json!({
        "name": view.name,
        "fastest": view.fastest,
        "tested_at_millis": view.tested_at_millis,
        "nodes": view.nodes.iter().map(|node| json!({
            "name": node.name,
            "latency_ms": node.latency_ms,
            "available": node.available,
        })).collect::<Vec<_>>(),
    })
}

/// `net join` 的已校验参数。
struct JoinRequest {
    network_name: String,
    virtual_ipv4: IpNet,
    peers: Vec<String>,
    subnets: Option<Vec<IpNet>>,
}

impl JoinRequest {
    fn parse(
        network_name: &str,
        virtual_ipv4: &str,
        peers: &[String],
        subnets: Option<&[String]>,
    ) -> NetResult<Self> {
        if network_name.trim().is_empty() {
            return Err(NetError::Config("network_name must not be empty".into()));
        }
        if virtual_ipv4.trim().is_empty() {
            return Err(NetError::Config(
                "virtual_ipv4 is required (e.g. 10.144.0.3/24)".into(),
            ));
        }
        let virtual_ipv4: IpNet = virtual_ipv4
            .parse()
            .map_err(|_| NetError::Config(format!("bad virtual_ipv4: {virtual_ipv4:?}")))?;

        // 先解析对端，再构造配置：错误信息会更精确。
        let mut parsed = Vec::with_capacity(peers.len());
        for peer in peers {
            parsed.push(PeerUri::parse(peer)?.to_uri());
        }
        let subnets = subnets
            .map(|list| {
                list.iter()
                    .map(|subnet| znet_overlay::parse_cidr(subnet))
                    .collect::<NetResult<Vec<IpNet>>>()
            })
            .transpose()?;

        EasyTierConfig::new("znet-node", network_name, virtual_ipv4).validate()?;
        Ok(Self {
            network_name: network_name.to_owned(),
            virtual_ipv4,
            peers: parsed,
            subnets,
        })
    }
}

/// `net join`：校验 -> 写运行期配置（原子落盘）-> 推进 overlay 世代。
///
/// 落盘走 [`DaemonState::update_config`]，与 `upsert-outbound` / `upsert-scene`
/// 同一条路径（先校验、再重建、最后 `save_atomic`），因此命令返回 `ok` 时
/// `znet.toml` 里已经是新组网配置。
fn apply_net_join(
    state: &DaemonState,
    joined: JoinRequest,
    instance_name: Option<&str>,
    network_secret: Option<&str>,
    enable_exit_node: Option<bool>,
) -> NetResult<Value> {
    let instance = instance_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if let Some(name) = &instance {
        EasyTierConfig::new(name.as_str(), &joined.network_name, joined.virtual_ipv4).validate()?;
    }
    // 同一张组网内校验虚拟 IP 是否已被其他在线对端占用，防止 VIP 冲突导致路由抢占和反复掉线；
    // 放行与本机同名的刚重启旧会话残留。
    let snapshot = state.status();
    if snapshot.network_name.as_deref() == Some(joined.network_name.as_str()) {
        let target_ip = joined.virtual_ipv4.addr();
        let effective_instance = instance
            .as_deref()
            .or(snapshot.instance_name.as_deref())
            .unwrap_or("");
        if let Some(conflict) = snapshot.peers.iter().find(|peer| {
            peer.vip.is_some_and(|vip| vip == target_ip)
                && (effective_instance.is_empty()
                    || !peer.hostname.eq_ignore_ascii_case(effective_instance))
        }) {
            return Err(NetError::Config(format!(
                "virtual IP {target_ip} conflicts with online peer {:?}; please choose a unique virtual IP",
                conflict.hostname
            )));
        }
    }
    let secret = network_secret
        .map(str::trim)
        .filter(|secret| !secret.is_empty())
        .map(str::to_owned);

    if state.runtime().is_some() {
        state.update_config(None, |config| {
            if let Some(name) = &instance {
                config.network.instance_name = name.clone();
            }
            config.network.network_name = joined.network_name.clone();
            config.network.virtual_ipv4 = joined.virtual_ipv4;
            config.network.peers = joined.peers.clone();
            // 只有明确给出非空密钥时才覆盖：UI 里「留空 = 不改变」是常见预期，
            // 静默把密钥清掉会让组网里的其它节点全部掉线。
            if let Some(secret) = &secret {
                config.network.network_secret = secret.clone();
            }
            if let Some(subnets) = &joined.subnets {
                config.network.subnets = subnets.clone();
            }
            if let Some(enabled) = enable_exit_node {
                config.network.enable_exit_node = enabled;
            }
            Ok(())
        })?;
    } else if let Some(name) = &instance {
        state.set_instance_name(name.clone());
    }

    let instance_view = state.instance_name();
    let subnets_view: Vec<String> = joined
        .subnets
        .clone()
        .or_else(|| {
            state
                .runtime()
                .map(|runtime| runtime.config().network.subnets.clone())
        })
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();

    // 内存状态 + overlay 世代：后台 supervisor 看到世代变化就热重启 EasyTier。
    state.set_network_config(
        joined.network_name.clone(),
        Some(joined.virtual_ipv4),
        joined.peers.clone(),
        subnets_view.clone(),
    );

    Ok(json!({
        "instance_name": instance_view,
        "network_name": joined.network_name,
        "virtual_ipv4": joined.virtual_ipv4.to_string(),
        "peers": joined.peers,
        "subnets": subnets_view,
        "enable_exit_node": state.runtime().is_some_and(|runtime| runtime.config().network.enable_exit_node),
        "applied": true,
        // 桌面端双 TUN 架构：EasyTier 以完整原生 TUN 运行，且本次变更已在运行期生效。
        "no_tun": false,
        "restart_required": false,
    }))
}

fn to_response(result: serde_json::Result<Value>) -> Response {
    match result {
        Ok(value) => Response::ok(value),
        Err(err) => Response::err(format!("serialize error: {err}")),
    }
}

pub const CONTROL_TOKEN_ENV: &str = "ZNET_CONTROL_TOKEN";

/// The installed Windows service shares its token via an ACL-protected file.
pub fn control_token(endpoint: &str) -> Option<String> {
    if let Ok(token) = std::env::var(CONTROL_TOKEN_ENV) {
        return Some(token);
    }
    #[cfg(windows)]
    if endpoint == "tcp://127.0.0.1:17777" {
        let program_files =
            std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))?;
        return std::fs::read_to_string(
            std::path::PathBuf::from(program_files)
                .join("z-net")
                .join("control.token"),
        )
        .ok()
        .map(|token| token.trim().to_owned());
    }
    let _ = endpoint;
    None
}

fn control_mac(
    token: &str,
    domain: &str,
    challenge: &str,
    payload: &str,
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::Mac;
    let mut mac = hmac::Hmac::new_from_slice(token.as_bytes()).expect("HMAC accepts any key size");
    mac.update(domain.as_bytes());
    mac.update(challenge.as_bytes());
    mac.update(b"\n");
    mac.update(payload.as_bytes());
    mac
}

pub fn decode_control_challenge<'a>(token: &str, line: &'a str) -> NetResult<&'a str> {
    let line = line.trim_end_matches(['\r', '\n']);
    if let Some((_, nonce)) = line.split_once(' ') {
        if nonce.len() == 64
            && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            && verify_control_line(token, "challenge:", nonce, line).is_some()
        {
            return Ok(nonce);
        }
    }
    Err(NetError::Protocol(
        "control challenge authentication failed".into(),
    ))
}

pub fn authenticate_control_request(token: &str, nonce: &str, request: &str) -> String {
    sign_control_line(token, "request:", nonce, request)
}

pub(crate) fn sign_control_line(token: &str, domain: &str, challenge: &str, line: &str) -> String {
    use hmac::Mac;
    let payload = line.trim_end_matches(['\r', '\n']);
    let proof = control_mac(token, domain, challenge, payload)
        .finalize()
        .into_bytes();
    format!("{} {payload}\n", hex::encode(proof))
}

pub fn authenticate_control_response<'a>(
    token: &str,
    challenge: &str,
    line: &'a str,
) -> NetResult<&'a str> {
    verify_control_line(
        token,
        "response:",
        challenge,
        line.trim_end_matches(['\r', '\n']),
    )
    .ok_or_else(|| NetError::Protocol("control response authentication failed".into()))
}

pub(crate) fn verify_control_line<'a>(
    token: &str,
    domain: &str,
    challenge: &str,
    line: &'a str,
) -> Option<&'a str> {
    use hmac::Mac;
    let (proof, request) = line.split_once(' ')?;
    let mut bytes = [0; 32];
    hex::decode_to_slice(proof, &mut bytes).ok()?;
    control_mac(token, domain, challenge, request)
        .verify_slice(&bytes)
        .ok()?;
    Some(request)
}

/// 编码一条请求为 JSON Lines 文本（带结尾换行）。
pub fn encode_request(request: &Request) -> NetResult<String> {
    let mut line = serde_json::to_string(request)
        .map_err(|err| NetError::Protocol(format!("encode request: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行请求。
pub fn decode_request(line: &str) -> NetResult<Request> {
    let line = line.trim();
    let err = match serde_json::from_str(line) {
        Ok(request) => return Ok(request),
        Err(err) => err,
    };
    if let Ok(Value::Object(mut fields)) = serde_json::from_str(line) {
        if !fields.contains_key("cmd")
            && fields.get("type").and_then(Value::as_str) == Some("scene-group-sub-update")
        {
            fields.remove("type");
            fields.insert("cmd".into(), json!("scene-group-sub-update"));
            return serde_json::from_value(Value::Object(fields))
                .map_err(|err| NetError::Protocol(format!("decode request: {err}")));
        }
    }
    Err(NetError::Protocol(format!("decode request: {err}")))
}

/// 编码一条响应为 JSON Lines 文本（带结尾换行）。
pub fn encode_response(response: &Response) -> NetResult<String> {
    let mut line = serde_json::to_string(response)
        .map_err(|err| NetError::Protocol(format!("encode response: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行响应。
pub fn decode_response(line: &str) -> NetResult<Response> {
    serde_json::from_str(line.trim())
        .map_err(|err| NetError::Protocol(format!("decode response: {err}")))
}

fn update_config(state: &DaemonState) -> znet_updater::UpdateConfig {
    state
        .runtime()
        .map(|r| r.config().update.clone())
        .unwrap_or_default()
}
fn update_response(state: &DaemonState) -> Response {
    let mut data = serde_json::to_value(state.updater.snapshot()).unwrap_or_default();
    data["config"] = json!(update_config(state));
    Response::ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakdown_request_accepts_old_and_new_outbound_forms() {
        let old: Request =
            serde_json::from_value(serde_json::json!({"cmd":"metrics-breakdown","dim":"domain"}))
                .unwrap();
        assert!(matches!(
            old,
            Request::MetricsBreakdown { outbound: None, .. }
        ));
        let new: Request = serde_json::from_value(
            serde_json::json!({"cmd":"metrics-breakdown","dim":"domain","outbound":"A"}),
        )
        .unwrap();
        assert!(
            matches!(new, Request::MetricsBreakdown { outbound: Some(ref ob), .. } if ob == "A")
        );
    }
    use crate::config::ZnetConfig;
    use crate::runtime::Runtime;
    use std::sync::Arc;
    use znet_transport::MockTransport;

    use znet_core::{DirectOutbound, Endpoint, Outbound, SceneRuleGroup, Socks5Outbound};

    #[test]
    fn speedtest_resolves_vips_and_hostnames() {
        let mut status = DaemonState::new().status();
        status.virtual_ipv4 = Some("10.0.0.1/24".into());
        let mut peer = znet_overlay::PeerInfo::new(2, "Remote");
        peer.vip = Some("10.0.0.2".parse().unwrap());
        let mut local = znet_overlay::PeerInfo::new(1, "Local");
        local.vip = Some("10.0.0.1".parse().unwrap());
        status.peers = vec![peer.clone(), local];

        for target in ["10.0.0.1", "local"] {
            assert_eq!(speedtest_target(&status, target), Err("不能对本机执行测速"));
        }
        assert_eq!(speedtest_target(&status, "missing"), Err("未找到在线节点"));
        for target in ["10.0.0.2", "REMOTE"] {
            assert_eq!(
                speedtest_target(&status, target),
                Ok((peer.vip.unwrap(), Some(&peer)))
            );
        }
        assert_eq!(
            speedtest_target(&status, "10.0.0.9"),
            Ok(("10.0.0.9".parse().unwrap(), None))
        );

        peer.peer_id = 3;
        peer.vip = Some("10.0.0.3".parse().unwrap());
        status.peers.push(peer);
        assert_eq!(
            speedtest_target(&status, "remote"),
            Err("找到多个同名节点，请传入具体虚拟 IP")
        );
    }

    #[tokio::test]
    async fn speedtest_validates_parameters_and_overlay() {
        let state = Arc::new(DaemonState::new());
        assert_eq!(
            decode_request(r#"{"cmd":"net-speedtest","target":"10.0.0.2"}"#).unwrap(),
            Request::NetSpeedtest {
                target: "10.0.0.2".into(),
                duration_secs: 3,
                streams: 4,
                mode: SpeedtestMode::Both,
            },
        );
        for (field, value, error) in [
            ("duration_secs", -1, SPEEDTEST_DURATION_ERROR),
            ("duration_secs", 256, SPEEDTEST_DURATION_ERROR),
            ("streams", -1, SPEEDTEST_STREAMS_ERROR),
            ("streams", 256, SPEEDTEST_STREAMS_ERROR),
        ] {
            let line =
                format!(r#"{{"cmd":"net-speedtest","target":"10.0.0.2","{field}":{value}}}"#,);
            assert!(decode_request(&line)
                .unwrap_err()
                .to_string()
                .contains(error));
        }
        for (target, duration_secs, streams, error) in [
            (" ", 3, 4, "不能为空"),
            ("10.0.0.2", 0, 4, "1–15"),
            ("10.0.0.2", 16, 4, "1–15"),
            ("10.0.0.2", 3, 0, "1–8"),
            ("10.0.0.2", 3, 9, "1–8"),
            ("10.0.0.2", 1, 1, "尚未启动"),
            ("10.0.0.2", 15, 8, "尚未启动"),
        ] {
            let response = dispatch_speedtest(
                Arc::clone(&state),
                Request::NetSpeedtest {
                    target: target.into(),
                    duration_secs,
                    streams,
                    mode: SpeedtestMode::Ping,
                },
            )
            .await;
            assert!(response.error.unwrap().contains(error));
        }
        state.set_overlay_status(true, None);
        let request = decode_request(r#"{"cmd":"net-speedtest","target":"10.0.0.2"}"#).unwrap();
        let response = handle_async_shared(state, request).await;
        assert!(response.error.unwrap().contains("传输尚未就绪"));
    }

    #[test]
    fn update_controls_persist_and_old_config_defaults() {
        let path =
            std::env::temp_dir().join(format!("znet-update-api-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        assert_eq!(
            state.runtime().unwrap().config().update,
            znet_updater::UpdateConfig::default()
        );
        let mut config = znet_updater::UpdateConfig {
            channel: "beta".into(),
            auto_check: false,
            feed_url: znet_updater::BETA_FEED.into(),
            ..Default::default()
        };
        let request = Request::UpdateConfigSet {
            config: config.clone(),
        };
        assert!(handle(&state, &request).ok);
        assert_eq!(ZnetConfig::load_validated(&path).unwrap().update, config);
        assert!(
            handle(
                &state,
                &Request::UpdateIgnore {
                    version: Some("2.0.0".into())
                }
            )
            .ok
        );
        assert_eq!(
            handle(&state, &Request::UpdateStatus).data.unwrap()["config"]["ignored_version"],
            "2.0.0"
        );
        assert!(handle(&state, &Request::UpdateCancel).ok);
        let mut untrusted = config.clone();
        untrusted.feed_url = "https://mirror.test/beta.json".into();
        assert!(!handle(&state, &Request::UpdateConfigSet { config: untrusted }).ok);
        assert_eq!(
            ZnetConfig::load_validated(&path).unwrap().update.feed_url,
            znet_updater::BETA_FEED
        );
        config.channel = "bad".into();
        assert!(!handle(&state, &Request::UpdateConfigSet { config }).ok);
        assert!(
            !handle(
                &state,
                &Request::UpdateIgnore {
                    version: Some("bad".into())
                }
            )
            .ok
        );
        let status = handle(&state, &Request::Status).data.unwrap();
        assert_eq!(status["version"], znet_updater::VERSION);
        assert_eq!(status["git_sha"], znet_updater::GIT_SHA);
        assert_eq!(status["build_target"], znet_updater::BUILD_TARGET);
        for raw in [
            r#"{"cmd":"update-check"}"#,
            r#"{"cmd":"update-status"}"#,
            r#"{"cmd":"update-download"}"#,
            r#"{"cmd":"update-cancel"}"#,
            r#"{"cmd":"update-ignore","version":null}"#,
        ] {
            assert!(decode_request(raw).is_ok());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn scene_list_reports_switches_and_targets() {
        let state = state();
        let response = handle(&state, &Request::SceneList);
        assert!(response.is_ok());
        let scenes = response.data.unwrap();
        let scenes = scenes.as_array().unwrap();
        assert_eq!(scenes.len(), 2);
        assert_eq!(scenes[0]["id"], "company-vpn");
        assert_eq!(scenes[0]["name"], "公司内网");
        assert_eq!(scenes[0]["enabled"], true);
        assert_eq!(scenes[0]["outbound"], "atrust");
        assert_eq!(scenes[1]["enabled"], false);
    }

    #[test]
    fn scene_toggle_accepts_name_and_reports_cancelled_connections() {
        let state = state();
        state.registry().register(
            crate::conns::ConnectionRecord::new("internal.corp:443").with_scene("company-vpn"),
        );
        let response = handle(
            &state,
            &Request::SceneToggle {
                id: "公司内网".into(),
                enabled: Some(false),
            },
        );
        assert!(response.is_ok(), "{response:?}");
        let data = response.data.unwrap();
        assert_eq!(data["enabled"], false);
        assert_eq!(data["changed"], true);
        assert_eq!(data["connections_cancelled"], 1);
        assert_eq!(state.connections(), 0);
    }

    #[test]
    fn conns_lists_active_connections_with_scene_and_line() {
        let state = state();
        assert_eq!(handle(&state, &Request::Conns).data.unwrap(), json!([]));

        state.registry().register(
            crate::conns::ConnectionRecord::new("internal.corp:443")
                .with_scene("company-vpn")
                .with_outbound("atrust"),
        );
        let response = handle(&state, &Request::Conns);
        assert!(response.is_ok());
        let conns = response.data.unwrap();
        let conns = conns.as_array().unwrap();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0]["id"], 1);
        assert_eq!(conns[0]["target"], "internal.corp:443");
        assert_eq!(conns[0]["scene"], "company-vpn");
        assert_eq!(conns[0]["outbound"], "atrust");
    }

    fn state() -> DaemonState {
        DaemonState::new()
            .with_outbounds([
                Outbound::Direct(DirectOutbound::new("direct")),
                Outbound::Socks5(Socks5Outbound::new("atrust", Endpoint::loopback(1080))),
            ])
            .with_scenes([
                SceneRuleGroup::enabled("company-vpn", "公司内网", "atrust"),
                SceneRuleGroup::new("ai-direct", "AI 专线", "direct"),
            ])
    }

    fn configured_state(path: std::path::PathBuf) -> DaemonState {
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
password = "secret-value"
[[urltest]]
name = "auto"
nodes = ["direct", "proxy"]
[[scenes]]
id = "work"
name = "Work"
enabled = true
outbound = "proxy"
rules = ["DOMAIN-SUFFIX,corp.example"]
"#,
        )
        .unwrap();
        config.save_atomic(&path).unwrap();
        let runtime =
            Arc::new(Runtime::build(config.clone(), Arc::new(MockTransport::new())).unwrap());
        DaemonState::new()
            .with_runtime(runtime)
            .with_config_path(path)
            .with_outbounds(config.outbounds().unwrap())
            .with_scenes(config.scenes())
    }

    #[test]
    fn diagnostics_request_and_fake_ip_fix_round_trip() {
        let path =
            std::env::temp_dir().join(format!("znet-fake-ip-fix-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let request =
            decode_request(r#"{"cmd":"diagnostics","limit":1,"alert_id":"unknown"}"#).unwrap();
        let details = handle(&state, &request).data.unwrap();
        assert_eq!(details["summary"]["health"], "healthy");
        assert_eq!(details["alerts"], json!([]));
        assert!(state.status().diagnostics.is_some());

        for pattern in [" ", "contains spaces", "bad..example", "example.com/path"] {
            assert!(!handle(
                &state,
                &Request::AddFakeIpFilter {
                    pattern: pattern.into()
                }
            )
            .is_ok());
        }
        let request =
            decode_request(r#"{"cmd":"add_fake_ip_filter","pattern":" TURN.Health.Example "}"#)
                .unwrap();
        let runtime = state.runtime().unwrap();
        let query = znet_stack::dns::build_a_query(123, "turn.health.example");
        assert!(matches!(
            runtime.dns().handle_query(&query, 1000).unwrap(),
            znet_stack::dns::DnsDecision::FakeIp { .. }
        ));
        let epoch = state.epoch();
        let added = handle(&state, &request).data.unwrap();
        assert_eq!(
            added,
            json!({"pattern": "turn.health.example", "added": true})
        );
        let duplicate = handle(&state, &request).data.unwrap();
        assert_eq!(
            duplicate,
            json!({"pattern": "turn.health.example", "added": false})
        );
        assert_eq!(state.epoch(), epoch);
        let runtime = state.runtime().unwrap();
        assert!(matches!(
            runtime.dns().handle_query(&query, 1001).unwrap(),
            znet_stack::dns::DnsDecision::Bypass
        ));
        let persisted = ZnetConfig::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            persisted
                .dns
                .fake_ip_filter
                .iter()
                .filter(|item| *item == "turn.health.example")
                .count(),
            1
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn sharing_acl_set_persists_and_rejects_invalid_updates() {
        let path =
            std::env::temp_dir().join(format!("znet-sharing-acl-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let request: Request = serde_json::from_value(json!({
            "cmd": "sharing-acl-set",
            "acl": { "peers": ["10.144.0.0/24"], "username": "mesh", "password": "secret" }
        }))
        .unwrap();
        let Request::SharingAclSet {
            acl,
            keep_password: false,
        } = &request
        else {
            panic!("unexpected request")
        };
        assert!(handle(&state, &request).is_ok());
        for invalid in [
            json!({"username": "mesh"}),
            json!({"peers": ["10.144.0.0/99"]}),
        ] {
            let invalid =
                serde_json::from_value(json!({"cmd": "sharing-acl-set", "acl": invalid})).unwrap();
            assert!(!handle(&state, &invalid).is_ok());
        }
        assert_eq!(&ZnetConfig::load_validated(&path).unwrap().sharing.acl, acl);
        let status = state.status();
        assert!(status.sharing_acl.auth_required);
        assert_eq!(status.sharing_acl.username.as_deref(), Some("mesh"));
        let json = serde_json::to_value(&status).unwrap();
        assert!(json["sharing_acl"].get("password").is_none());
        assert!(!json.to_string().contains("secret"));

        let update = serde_json::from_value(json!({
            "cmd": "sharing-acl-set",
            "keep_password": true,
            "acl": { "allow_any": true, "peers": ["10.145.0.0/24"], "username": "mesh" }
        }))
        .unwrap();
        assert!(handle(&state, &update).is_ok());
        let saved = ZnetConfig::load_validated(&path).unwrap().sharing.acl;
        assert!(saved.allow_any);
        assert_eq!(saved.peers, ["10.145.0.0/24"]);
        assert_eq!(saved.password.as_deref(), Some("secret"));

        let clear = serde_json::from_value(json!({
            "cmd": "sharing-acl-set", "keep_password": true, "acl": {}
        }))
        .unwrap();
        assert!(handle(&state, &clear).is_ok());
        assert_eq!(state.status().sharing_acl, Default::default());
        assert!(ZnetConfig::load_validated(&path)
            .unwrap()
            .sharing
            .acl
            .password
            .is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn shared_exit_speedtest_port_preserves_legacy_entries() {
        let path = std::env::temp_dir().join(format!(
            "znet-shared-exit-speedtest-{}.toml",
            std::process::id()
        ));
        let state = configured_state(path.clone());
        let mut exit = SharedExitConfig {
            id: "office".into(),
            name: "Office".into(),
            outbound: "proxy".into(),
            port: DEFAULT_SPEEDTEST_PORT,
            enabled: true,
            allowed_peers: Vec::new(),
        };
        let upsert = |exit: &SharedExitConfig| {
            handle(&state, &Request::SharedExitUpsert { exit: exit.clone() }).is_ok()
        };
        assert!(!upsert(&exit));
        exit.port = 10802;
        assert!(upsert(&exit));
        exit.port = DEFAULT_SPEEDTEST_PORT;
        assert!(!upsert(&exit));
        assert_eq!(state.status().shared_exits[0].port, 10802);

        state
            .update_config(None, |config| {
                config.daemon.shared_exits[0].port = DEFAULT_SPEEDTEST_PORT;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .shared_exits[0]
                .port,
            DEFAULT_SPEEDTEST_PORT
        );
        exit.name = "Legacy office".into();
        exit.enabled = false;
        assert!(upsert(&exit));
        exit.enabled = true;
        assert!(upsert(&exit));
        assert_eq!(state.status().shared_exits, vec![exit.clone()]);
        exit.port = 10802;
        assert!(upsert(&exit));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn shared_exit_commands_persist_and_update_status() {
        let path =
            std::env::temp_dir().join(format!("znet-shared-exit-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let exit = SharedExitConfig {
            id: "office".into(),
            name: "Office".into(),
            outbound: "proxy".into(),
            port: 10802,
            enabled: true,
            allowed_peers: Vec::new(),
        };
        assert!(handle(&state, &Request::SharedExitUpsert { exit: exit.clone() }).is_ok());
        assert_eq!(state.status().shared_exits, vec![exit.clone()]);
        assert_eq!(
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .shared_exits,
            vec![exit]
        );
        assert!(handle(
            &state,
            &Request::SharedExitDelete {
                id: "office".into()
            }
        )
        .is_ok());
        assert!(state.status().shared_exits.is_empty());
        assert!(ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .shared_exits
            .is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn peer_discovery_without_overlay_returns_empty_catalog() {
        let peer: IpAddr = "10.144.0.2".parse().unwrap();
        let response =
            handle_async(&DaemonState::new(), &Request::PeerExitsDiscover { peer }).await;
        assert!(response.is_ok());
        assert_eq!(
            response.data.unwrap(),
            json!({"peer": "10.144.0.2", "exits": []})
        );
    }

    #[test]
    fn outbound_and_scene_commands_persist_and_protect_references() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-{}-{}.toml",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("test")
                .replace(':', "_")
        ));
        let state = configured_state(path.clone());
        let list = handle(&state, &Request::OutboundList).data.unwrap();
        assert_eq!(list.as_array().unwrap().len(), 2);
        assert_eq!(list[1]["has_auth"], true);
        assert!(!list.to_string().contains("secret-value"));
        assert!(!list.to_string().contains("password"));

        let extra = OutboundConfig::Socks5 {
            name: "extra".into(),
            server: "127.0.0.1:2080".into(),
            transport: Default::default(),
            username: None,
            password: Some("extra-secret".into()),
            udp_associate: true,
        };
        assert!(handle(
            &state,
            &Request::UpsertOutbound {
                outbound: extra.clone()
            }
        )
        .is_ok());
        assert_eq!(
            ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
            3
        );
        let changed = OutboundConfig::Socks5 {
            name: "extra".into(),
            server: "127.0.0.1:3080".into(),
            transport: Default::default(),
            username: None,
            password: Some("extra-secret".into()),
            udp_associate: true,
        };
        assert!(handle(&state, &Request::UpsertOutbound { outbound: changed }).is_ok());
        assert_eq!(
            ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
            3
        );

        let scene = SceneConfig::enabled("extra-scene", "Extra", "extra")
            .with_rules(["DOMAIN,extra.example"]);
        assert!(handle(
            &state,
            &Request::UpsertScene {
                scene: scene.clone()
            }
        )
        .is_ok());
        assert_eq!(ZnetConfig::load_validated(&path).unwrap().scenes.len(), 2);
        let mut changed_scene = scene;
        changed_scene.name = "Updated".into();
        assert!(handle(
            &state,
            &Request::UpsertScene {
                scene: changed_scene
            }
        )
        .is_ok());
        assert_eq!(ZnetConfig::load_validated(&path).unwrap().scenes.len(), 2);

        for (name, reason) in [("direct", "direct"), ("proxy", "scene"), ("extra", "scene")] {
            let error = handle(&state, &Request::DeleteOutbound { name: name.into() })
                .error
                .unwrap();
            assert!(error.contains(reason), "{error}");
        }
        assert!(handle(
            &state,
            &Request::DeleteScene {
                id: "extra-scene".into()
            }
        )
        .is_ok());
        assert!(handle(
            &state,
            &Request::DeleteOutbound {
                name: "extra".into()
            }
        )
        .is_ok());
        assert_eq!(
            ZnetConfig::load_validated(&path).unwrap(),
            *state.runtime().unwrap().config()
        );
        assert_eq!(
            ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
            2
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn delete_outbound_reports_scene_group_reference() {
        use znet_core::{SceneGroup, SceneGroupSource};

        let path =
            std::env::temp_dir().join(format!("znet-api-group-refs-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        assert!(handle(&state, &Request::DeleteScene { id: "work".into() }).is_ok());
        let response = handle(
            &state,
            &Request::UpsertSceneGroup {
                group: SceneGroup {
                    id: "manual".into(),
                    name: "Manual".into(),
                    enabled: false,
                    source: SceneGroupSource::Manual,
                    scenes: vec![SceneConfig::enabled("child", "Child", "proxy")
                        .with_rules(["DOMAIN,example.test"])],
                    skipped_rule_count: 0,
                },
            },
        );
        assert!(response.is_ok(), "{response:?}");
        let before = ZnetConfig::load_validated(&path).unwrap();

        let response = handle(
            &state,
            &Request::DeleteOutbound {
                name: "proxy".into(),
            },
        );
        let error = response.error.unwrap();
        assert!(
            error.contains(r#"outbound "proxy" is referenced by scene group manual/child"#),
            "{error}"
        );
        assert_eq!(ZnetConfig::load_validated(&path).unwrap(), before);
        assert_eq!(*state.runtime().unwrap().config(), before);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn subscription_node_targets_survive_refresh_or_fall_back() {
        let dir = std::env::temp_dir().join(format!(
            "znet-api-subscription-targets-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let state = configured_state(path.clone());
        let import = |name| {
            let response = handle(
                &state,
                &Request::SubscriptionImportText {
                    id: "feed".into(),
                    name: None,
                    content: format!(
                        "proxies:\n  - {{name: {name}, type: socks5, server: 192.0.2.1, port: 1080}}\n\
                         rules:\n  - DOMAIN-SUFFIX,proxy.example,PROXY\n"
                    ),
                    import_rules: Some(true),
                },
            );
            assert!(response.is_ok(), "{:?}", response.error);
        };
        import("HK");
        let runtime = state.runtime().unwrap();
        let node = runtime.subscriptions()["feed"].nodes[0]
            .outbound_name
            .clone();
        let group = "sub:feed";
        let missing = "sub:feed/missing";

        let response = handle(
            &state,
            &Request::ExitSet {
                outbound: missing.into(),
            },
        );
        assert!(!response.is_ok());
        let mut invalid = runtime.config().clone();
        invalid.scenes[0].outbound = missing.into();
        assert!(invalid.validate().is_err());
        invalid.scenes[0].outbound = node.clone();
        invalid.scene_groups[0].scenes[0].outbound = missing.into();
        assert!(invalid.validate().is_err());

        state
            .update_config(None, |config| {
                config.scenes[0].outbound.clone_from(&node);
                config.scene_groups[0].scenes[0].outbound.clone_from(&node);
                config.scene_groups[0].enabled = true;
                Ok(())
            })
            .unwrap();
        let response = handle(
            &state,
            &Request::ExitSet {
                outbound: node.clone(),
            },
        );
        assert!(response.is_ok(), "{:?}", response.error);
        let rebuilt = Runtime::build(
            ZnetConfig::load_validated(&path).unwrap(),
            Arc::new(MockTransport::new()),
        )
        .unwrap();
        assert_eq!(
            rebuilt.config().default_exit().as_deref(),
            Some(node.as_str())
        );
        assert_eq!(rebuilt.router().kind_of(&node), Some("socks5"));
        assert_eq!(rebuilt.router().resolve_node(&node), Some(node.clone()));

        // Both remote refresh and text import apply the cache through update_subscriptions.
        let refresh = |cache: znet_sub::SubscriptionCache| {
            state
                .update_subscriptions(&["feed".into()], |_| Ok(vec![cache]))
                .unwrap();
        };
        refresh(runtime.subscriptions()["feed"].clone());
        let retained = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(retained.scene_groups[0].scenes[0].outbound, node);

        import("Japan");
        let fallback = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(fallback.daemon.default_exit.as_deref(), Some(group));
        assert_eq!(fallback.scenes[0].outbound, group);
        assert_eq!(fallback.scene_groups[0].scenes[0].outbound, group);
        assert_eq!(state.exit().as_deref(), Some(group));
        assert!(!state.runtime().unwrap().router().names().contains(&node));

        state
            .update_config(None, |config| {
                config.subscriptions[0].region_groups = true;
                config.scene_groups[0].scenes[0].outbound = "sub:feed:hk".into();
                Ok(())
            })
            .unwrap();
        import("HK");
        let retained = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(retained.scene_groups[0].scenes[0].outbound, "sub:feed:hk");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reference_errors_and_failed_changes_keep_disk_and_runtime_consistent() {
        let path = std::env::temp_dir().join(format!("znet-api-refs-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let before = ZnetConfig::load_validated(&path).unwrap();
        let invalid = SceneConfig::enabled("broken", "Broken", "missing");
        assert!(!handle(&state, &Request::UpsertScene { scene: invalid }).is_ok());
        assert_eq!(ZnetConfig::load_validated(&path).unwrap(), before);
        assert!(!handle(
            &state,
            &Request::DeleteScene {
                id: "missing".into()
            }
        )
        .is_ok());

        assert!(handle(&state, &Request::DeleteScene { id: "work".into() }).is_ok());
        let error = handle(
            &state,
            &Request::DeleteOutbound {
                name: "proxy".into(),
            },
        )
        .error
        .unwrap();
        assert!(error.contains("urltest"), "{error}");
        assert!(handle(
            &state,
            &Request::ExitSet {
                outbound: "proxy".into()
            }
        )
        .is_ok());
        assert_eq!(
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .default_exit
                .as_deref(),
            Some("proxy")
        );
        let error = handle(
            &state,
            &Request::DeleteOutbound {
                name: "proxy".into(),
            },
        )
        .error
        .unwrap();
        assert!(error.contains("default_exit"), "{error}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn scene_mutations_converge_matching_connections_and_toggle_is_saved() {
        use crate::conns::ConnectionRecord;
        let path = std::env::temp_dir().join(format!("znet-api-scene-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        state.register_connection(ConnectionRecord::new("a:443").with_scene("work"));
        state.register_connection(ConnectionRecord::new("b:443").with_scene("other"));
        let mut scene = state.scenes().remove(0);
        scene.name = "Updated work".into();
        let response = handle(&state, &Request::UpsertScene { scene });
        assert!(response.is_ok());
        assert_eq!(response.data.unwrap()["connections_cancelled"], 1);
        assert_eq!(state.connections(), 1);
        let response = handle(
            &state,
            &Request::SceneToggle {
                id: "work".into(),
                enabled: Some(false),
            },
        );
        assert!(response.is_ok());
        assert!(!ZnetConfig::load_validated(&path).unwrap().scenes[0].enabled);
        state.register_connection(ConnectionRecord::new("c:443").with_scene("work"));
        let response = handle(&state, &Request::DeleteScene { id: "work".into() });
        assert_eq!(response.data.unwrap()["connections_cancelled"], 1);
        assert_eq!(state.connections(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn snapshot_import_writes_the_active_config() {
        let path =
            std::env::temp_dir().join(format!("znet-api-import-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let mut snapshot =
            crate::snapshot::ConfigSnapshot::export(state.runtime().unwrap().config());
        snapshot.fake_ip_filter.push("imported.example".into());
        let response = handle(
            &state,
            &Request::ImportSnapshot {
                snapshot,
                replace: false,
            },
        );
        assert!(response.is_ok(), "{:?}", response.error);
        let loaded = ZnetConfig::load_validated(&path).unwrap();
        assert!(loaded
            .dns
            .fake_ip_filter
            .contains(&"imported.example".to_owned()));
        assert_eq!(loaded, *state.runtime().unwrap().config());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn request_roundtrips_as_json_line() {
        let cases = vec![
            Request::Status,
            Request::NetRoutes,
            Request::SceneList,
            Request::OutboundList,
            Request::UpsertOutbound {
                outbound: OutboundConfig::Direct {
                    name: "another".into(),
                    bind_interface: None,
                    no_resolve: false,
                },
            },
            Request::DeleteOutbound {
                name: "another".into(),
            },
            Request::UpsertScene {
                scene: SceneConfig::new("new", "New", "direct"),
            },
            Request::DeleteScene { id: "new".into() },
            Request::Conns,
            Request::ExitSet {
                outbound: "atrust".into(),
            },
            Request::SceneToggle {
                id: "company-vpn".into(),
                enabled: Some(false),
            },
            Request::SceneToggle {
                id: "ai-direct".into(),
                enabled: None,
            },
            Request::NetJoin {
                instance_name: Some("macbook-pro".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["tcp://router.lan:11010".into()],
                network_secret: Some("shared-secret".into()),
                subnets: Some(vec!["192.168.1.0/24".into()]),
                enable_exit_node: None,
            },
            Request::Bench { rounds: 5 },
            Request::Ping,
            Request::Shutdown,
        ];
        for request in cases {
            let line = encode_request(&request).unwrap();
            assert!(line.ends_with('\n'));
            assert_eq!(decode_request(&line).unwrap(), request);
        }
    }

    #[test]
    fn request_wire_format_is_stable() {
        assert_eq!(
            encode_request(&Request::Status).unwrap(),
            "{\"cmd\":\"status\"}\n"
        );
        assert_eq!(
            encode_request(&Request::ExitSet {
                outbound: "atrust".into()
            })
            .unwrap(),
            "{\"cmd\":\"exit-set\",\"outbound\":\"atrust\"}\n"
        );
        // enabled 缺省 -> 翻转
        assert_eq!(
            encode_request(&Request::SceneToggle {
                id: "x".into(),
                enabled: None
            })
            .unwrap(),
            "{\"cmd\":\"scene-toggle\",\"id\":\"x\"}\n"
        );
        // rounds 缺省由服务端默认值补齐
        assert_eq!(
            decode_request("{\"cmd\":\"bench\"}").unwrap(),
            Request::Bench {
                rounds: DEFAULT_BENCH_ROUNDS
            }
        );
    }

    #[test]
    fn unknown_command_is_rejected() {
        let err = decode_request("{\"cmd\":\"rm-rf\"}").unwrap_err();
        assert!(matches!(err, NetError::Protocol(_)), "{err}");
        assert!(decode_request("not json").is_err());
    }

    #[test]
    fn status_reports_daemon_shape() {
        let state = state();
        state.set_tun("utun7");
        state.set_phase(crate::state::Phase::Running);
        let response = handle(&state, &Request::Status);
        assert!(response.is_ok());

        let data = response.data.unwrap();
        assert_eq!(data["phase"], "running");
        assert_eq!(data["tun"], "utun7");
        assert_eq!(data["overlay_wired"], crate::OVERLAY_NATIVE_WIRED);
        assert_eq!(
            data["platform"],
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
        assert_eq!(data["scenes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn exit_set_validates_and_updates() {
        let state = state();
        let response = handle(
            &state,
            &Request::ExitSet {
                outbound: "atrust".into(),
            },
        );
        assert!(response.is_ok());
        assert_eq!(response.data.unwrap()["exit"], "atrust");
        assert_eq!(state.exit().as_deref(), Some("atrust"));

        let bad = handle(
            &state,
            &Request::ExitSet {
                outbound: "ghost".into(),
            },
        );
        assert!(!bad.is_ok());
        assert!(bad.error.unwrap().contains("unknown outbound"));
    }

    #[test]
    fn scene_toggle_reports_change_and_epoch() {
        let state = state();
        let response = handle(
            &state,
            &Request::SceneToggle {
                id: "ai-direct".into(),
                enabled: Some(true),
            },
        );
        let data = response.data.unwrap();
        assert_eq!(data["enabled"], true);
        assert_eq!(data["changed"], true);
        assert_eq!(data["epoch"], 1);

        let err = handle(
            &state,
            &Request::SceneToggle {
                id: "ghost".into(),
                enabled: None,
            },
        );
        assert!(!err.is_ok());
    }

    #[test]
    fn net_routes_lists_prioritized_routes() {
        let state = state();
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(1, "router")
                .with_subnets([stdlib_net("192.168.1.0/24")])],
            Some(stdlib_net("10.144.0.0/24")),
        );
        let response = handle(&state, &Request::NetRoutes);
        let routes = response.data.unwrap();
        let routes = routes.as_array().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["cidr"], "192.168.1.0/24");
        assert_eq!(routes[0]["kind"], "home-subnet");
    }

    #[test]
    fn net_join_validates_and_normalizes_peers() {
        let state = state();
        let response = handle(
            &state,
            &Request::NetJoin {
                instance_name: Some("mac-pro".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["router.lan:11010".into()],
                network_secret: None,
                subnets: None,
                enable_exit_node: None,
            },
        );
        let data = response.data.unwrap();
        assert_eq!(data["instance_name"], "mac-pro");
        assert_eq!(data["network_name"], "rea-home");
        assert_eq!(data["virtual_ipv4"], "10.144.0.3/24");
        assert_eq!(data["no_tun"], false);
        assert_eq!(data["peers"][0], "tcp://router.lan:11010");
        // 组网配置已在运行期生效，不需要重启 daemon。
        assert_eq!(data["applied"], true);
        assert_eq!(data["restart_required"], false);
        assert_eq!(state.network_name().as_deref(), Some("rea-home"));
        assert_eq!(state.overlay_generation(), 1);
    }

    #[test]
    fn net_join_applies_secret_and_subnets_and_persists() {
        let path = std::env::temp_dir().join(format!("znet-api-join-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let generation = state.overlay_generation();

        let response = handle(
            &state,
            &Request::NetJoin {
                instance_name: Some("office-mac".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.9/24".into(),
                peers: vec!["tcp://router.lan:11020".into()],
                network_secret: Some("shared-secret".into()),
                subnets: Some(vec!["192.168.1.0/24".into(), "10.9.0.0/16".into()]),
                enable_exit_node: Some(true),
            },
        );
        assert!(response.is_ok(), "{:?}", response.error);
        let data = response.data.unwrap();
        assert_eq!(data["applied"], true);
        assert_eq!(data["instance_name"], "office-mac");
        assert_eq!(data["network_name"], "rea-home");
        assert_eq!(data["virtual_ipv4"], "10.144.0.9/24");
        assert_eq!(data["peers"][0], "tcp://router.lan:11020");
        assert_eq!(data["subnets"][0], "192.168.1.0/24");
        assert_eq!(data["enable_exit_node"], true);
        assert!(state.status().enable_exit_node);
        assert!(
            ZnetConfig::load_validated(&path)
                .unwrap()
                .network
                .enable_exit_node
        );
        assert_eq!(data["subnets"][1], "10.9.0.0/16");

        // 内存状态：status 立刻反映新组网，并推进了 overlay 世代。
        let status = state.status();
        assert_eq!(status.instance_name.as_deref(), Some("office-mac"));
        assert_eq!(status.network_name.as_deref(), Some("rea-home"));
        assert_eq!(
            status.peers_config,
            vec!["tcp://router.lan:11020".to_owned()]
        );
        assert_eq!(
            status.subnets_config,
            vec!["192.168.1.0/24".to_owned(), "10.9.0.0/16".to_owned()]
        );
        assert!(state.overlay_generation() > generation);

        // 落盘：`znet.toml` 里已经是新组网配置（原子写）。
        let saved = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(saved.network.instance_name, "office-mac");
        assert_eq!(saved.network.network_name, "rea-home");
        assert_eq!(saved.network.network_secret, "shared-secret");
        assert_eq!(saved.network.virtual_ipv4.to_string(), "10.144.0.9/24");
        assert_eq!(
            saved.network.peers,
            vec!["tcp://router.lan:11020".to_owned()]
        );
        assert_eq!(saved.network.subnets.len(), 2);
        // 运行期配置与磁盘一致，supervisor 重建时看到的就是这份。
        assert_eq!(saved, *state.runtime().unwrap().config());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn net_join_keeps_saved_secret_and_subnets_when_omitted() {
        let path = std::env::temp_dir().join(format!("znet-api-join2-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        assert!(handle(
            &state,
            &Request::NetJoin {
                instance_name: Some("keep-node".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.9/24".into(),
                peers: vec!["tcp://router.lan:11020".into()],
                network_secret: Some("keep-me".into()),
                subnets: Some(vec!["192.168.7.0/24".into()]),
                enable_exit_node: Some(true),
            },
        )
        .is_ok());

        // 空名称/空密钥 = 不改变；不给 subnets = 不改变。
        let response = handle(
            &state,
            &Request::NetJoin {
                instance_name: Some("  ".into()),
                network_name: "rea-home-2".into(),
                virtual_ipv4: "10.144.0.10/24".into(),
                peers: vec!["tcp://router.lan:11020".into()],
                network_secret: Some("  ".into()),
                subnets: None,
                enable_exit_node: None,
            },
        );
        assert!(response.is_ok(), "{:?}", response.error);
        let saved = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(saved.network.instance_name, "keep-node");
        assert_eq!(saved.network.network_name, "rea-home-2");
        assert_eq!(saved.network.network_secret, "keep-me");
        assert!(saved.network.enable_exit_node);
        assert_eq!(saved.network.subnets.len(), 1);
        assert_eq!(
            state.status().subnets_config,
            vec!["192.168.7.0/24".to_owned()]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn status_reports_network_and_overlay_fields() {
        let state = state();
        state.set_network_config(
            "rea-home",
            Some(stdlib_net("10.144.0.9/24")),
            vec!["tcp://router.lan:11020".into()],
            vec!["192.168.1.0/24".into()],
        );
        state.set_overlay_status(false, Some("easytier-core not found".into()));
        let report = state.status();
        assert_eq!(report.network_name.as_deref(), Some("rea-home"));
        assert_eq!(
            report.peers_config,
            vec!["tcp://router.lan:11020".to_owned()]
        );
        assert_eq!(report.subnets_config, vec!["192.168.1.0/24".to_owned()]);
        assert!(!report.overlay_running);
        assert_eq!(
            report.overlay_error.as_deref(),
            Some("easytier-core not found")
        );

        // 实时快照：对端 + 路由一次刷新，虚拟网 CIDR 仍保留。
        state.set_overlay_status(true, None);
        state.update_overlay_snapshot(
            vec![znet_overlay::PeerInfo::new(7, "router")
                .with_subnets([stdlib_net("172.16.0.0/16")])],
            vec![znet_overlay::SubnetRoute::new(
                stdlib_net("10.20.0.0/16"),
                9,
                None,
            )],
        );
        let report = state.status();
        assert!(report.overlay_running);
        assert_eq!(report.overlay_error, None);
        assert_eq!(report.peers.len(), 1);
        assert_eq!(report.peers[0].hostname, "router");
        let cidrs: Vec<String> = report.routes.iter().map(|r| r.cidr.clone()).collect();
        assert!(cidrs.contains(&"172.16.0.0/16".to_owned()), "{cidrs:?}");
        assert!(cidrs.contains(&"10.20.0.0/16".to_owned()), "{cidrs:?}");

        // 只剩对端也不留下幽灵路由。
        state.update_overlay_snapshot(Vec::new(), Vec::new());
        let report = state.status();
        assert_eq!(report.peers.len(), 0);
        assert_eq!(report.routes.len(), 0);
    }

    #[test]
    fn status_report_deserializes_without_the_new_fields() {
        // 向后兼容：旧版 daemon 的 `status` 响应仍能解析。
        let legacy = serde_json::json!({
            "phase": "running",
            "overlay_wired": false,
            "platform": "macos-utun",
            "tun_available": true,
            "connections": 0,
            "epoch": 0,
        });
        let report: crate::state::StatusReport = serde_json::from_value(legacy).unwrap();
        assert_eq!(report.network_name, None);
        assert!(report.peers_config.is_empty());
        assert!(report.subnets_config.is_empty());
        assert!(!report.overlay_running);
        assert_eq!(report.overlay_error, None);
    }

    #[test]
    fn net_join_rejects_bad_input() {
        let state = state();
        for (name, ipv4, peer, subnet) in [
            ("", "10.144.0.3/24", "tcp://a:1", None),
            ("net", "", "tcp://a:1", None),
            ("net", "not-a-cidr", "tcp://a:1", None),
            ("net", "10.144.0.3/24", "bad uri", None),
            ("net", "10.144.0.3/24", "tcp://a:1", Some("not-a-cidr")),
        ] {
            let response = handle(
                &state,
                &Request::NetJoin {
                    instance_name: None,
                    network_name: name.into(),
                    virtual_ipv4: ipv4.into(),
                    peers: vec![peer.into()],
                    network_secret: None,
                    subnets: subnet.map(|subnet| vec![subnet.to_owned()]),
                    enable_exit_node: None,
                },
            );
            assert!(
                !response.is_ok(),
                "should reject {name:?} {ipv4:?} {peer:?} {subnet:?}"
            );
            assert!(response.error.is_some());
        }
    }

    #[test]
    fn bench_ping_and_shutdown() {
        let state = state();
        assert_eq!(
            handle(&state, &Request::Bench { rounds: 3 }).data.unwrap()["rounds"],
            3
        );
        assert_eq!(handle(&state, &Request::Ping).data.unwrap()["pong"], true);
        assert!(handle(&state, &Request::Shutdown).is_ok());
        assert_eq!(state.phase(), crate::state::Phase::Stopping);
    }

    #[test]
    fn set_takeover_toggles_desired_and_reports_phase() {
        let state = state();
        let paused = handle(&state, &Request::SetTakeover { enabled: false });
        assert!(paused.is_ok());
        let data = paused.data.unwrap();
        assert_eq!(data["enabled"], false);
        assert_eq!(data["phase"], state.phase().as_str());
        assert!(!state.takeover_desired());
        // 暂停 -> 恢复
        let resumed = handle(&state, &Request::SetTakeover { enabled: true });
        assert!(resumed.is_ok());
        assert_eq!(resumed.data.unwrap()["enabled"], true);
        assert!(state.takeover_desired());
        assert_eq!(
            encode_request(&Request::SetTakeover { enabled: false }).unwrap(),
            "{\"cmd\":\"set-takeover\",\"enabled\":false}\n"
        );
    }

    #[tokio::test]
    async fn audits_mutations_once_with_safe_fields_and_skips_reads() {
        let path = std::env::temp_dir().join(format!("znet-audit-api-{}.toml", std::process::id()));
        let state = std::sync::Arc::new(configured_state(path.clone()));
        let generation = state.overlay_generation();
        let requests: [(&str, &str, bool); 4] = [
            (
                r#"{"cmd":"set-sym-hole-punching","enabled":true}"#,
                "set-sym-hole-punching",
                true,
            ),
            (
                r#"{"cmd":"net-join","network_name":"","network_secret":"audit-test-secret"}"#,
                "net-join",
                false,
            ),
            (
                r#"{"cmd":"subscription-refresh","id":"https://example.invalid/audit-test-token"}"#,
                "subscription-refresh",
                false,
            ),
            (r#"{"cmd":"status"}"#, "status", true),
        ];
        for (wire, cmd, ok) in requests {
            let mut records = Vec::new();
            let response =
                handle_with_audit(state.clone(), serde_json::from_str(wire).unwrap(), |line| {
                    records.push(line)
                })
                .await;
            assert_eq!(response.ok, ok, "{response:?}");
            if cmd == "status" {
                assert!(records.is_empty());
                continue;
            }
            assert_eq!(records.len(), 1, "{cmd}");
            let line = &records[0];
            assert!(!line.contains("audit-test-secret"));
            assert!(!line.contains("audit-test-token"));
            let record: Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["cmd"], cmd);
            assert_eq!(record["result"], if ok { "ok" } else { "err" });
            assert!(record["elapsed_ms"].is_u64());
        }
        assert!(!state.status().disable_sym_hole_punching);
        assert_eq!(state.overlay_generation(), generation + 1);
        assert!(
            !ZnetConfig::load_validated(&path)
                .unwrap()
                .network
                .disable_sym_hole_punching
        );
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn set_latency_first_and_kcp_proxy_persist_and_bump_overlay_generation() {
        let path =
            std::env::temp_dir().join(format!("znet-overlay-tuning-{}.toml", std::process::id()));
        let state = std::sync::Arc::new(configured_state(path.clone()));
        assert!(!state.status().latency_first);
        assert!(!state.status().enable_kcp_proxy);
        let gen0 = state.overlay_generation();

        let r1 = handle(&state, &Request::SetLatencyFirst { enabled: true });
        assert!(r1.ok, "{r1:?}");
        assert!(state.status().latency_first);
        assert_eq!(state.overlay_generation(), gen0 + 1);

        let r2 = handle(&state, &Request::SetKcpProxy { enabled: true });
        assert!(r2.ok, "{r2:?}");
        assert!(state.status().enable_kcp_proxy);
        assert_eq!(state.overlay_generation(), gen0 + 2);

        let persisted = ZnetConfig::load_validated(&path).unwrap();
        assert!(persisted.network.latency_first);
        assert!(persisted.network.enable_kcp_proxy);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn set_logging_audits_runtime_change_when_config_persistence_fails() {
        let _guard = crate::logging::TEST_LOG_STATE.lock().unwrap();
        let original = crate::logging::is_enabled();
        let path =
            std::env::temp_dir().join(format!("znet-audit-logging-{}.toml", std::process::id()));
        let state = std::sync::Arc::new(configured_state(path.clone()));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();

        let mut record = None;
        let response = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(handle_with_audit(
                state,
                Request::SetLogging { enabled: !original },
                |line| {
                    record = serde_json::from_str::<Value>(&line).ok();
                },
            ));
        let active = crate::logging::is_enabled();
        crate::logging::set_enabled(original);
        std::fs::remove_dir(path).unwrap();

        assert_ne!(active, original);
        assert!(!response.ok);
        assert_eq!(response.data.unwrap()["persisted"], false);
        assert_eq!(
            record.unwrap()["error_code"],
            "runtime_changed_persist_failed"
        );
    }

    #[test]
    fn set_overlay_persists_switch_and_preserves_network() {
        let path =
            std::env::temp_dir().join(format!("znet-api-overlay-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let original = state.runtime().unwrap().config().network.clone();
        let generation = state.overlay_generation();
        let encoded = encode_request(&Request::SetOverlay { enabled: false }).unwrap();
        assert_eq!(encoded, "{\"cmd\":\"set-overlay\",\"enabled\":false}\n");

        let off = handle(&state, &Request::SetOverlay { enabled: false });
        assert!(off.is_ok(), "{:?}", off.error);
        assert_eq!(off.data.unwrap()["enabled"], false);
        assert!(!state.status().overlay_enabled);
        assert!(!ZnetConfig::load_validated(&path).unwrap().network.enabled);
        assert!(state.overlay_generation() > generation);

        let on = handle(&state, &Request::SetOverlay { enabled: true });
        assert!(on.is_ok(), "{:?}", on.error);
        assert_eq!(on.data.unwrap()["enabled"], true);
        assert!(state.status().overlay_enabled);
        let saved = ZnetConfig::load_validated(&path).unwrap().network;
        assert_eq!(saved, original);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn takeover_master_switch_is_persisted_alongside_exit_and_scene_toggles() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-takeover-{}-{}.toml",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("test")
                .replace(':', "_")
        ));
        let state = configured_state(path.clone());
        let persisted_takeover = || {
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .auto_takeover
        };

        // 首次启动：配置缺省 -> 不接管。
        assert!(!persisted_takeover());

        let response = handle(&state, &Request::SetTakeover { enabled: true });
        assert!(response.is_ok(), "{:?}", response.error);
        assert!(state.takeover_desired());
        assert!(persisted_takeover());

        assert!(handle(&state, &Request::PauseTakeover).is_ok());
        assert!(!state.takeover_desired());
        assert!(persisted_takeover());

        // 与出口 / 场景的持久化互不覆盖。
        assert!(handle(
            &state,
            &Request::ExitSet {
                outbound: "direct".into()
            }
        )
        .is_ok());
        assert!(handle(
            &state,
            &Request::SceneToggle {
                id: "work".into(),
                enabled: Some(false),
            }
        )
        .is_ok());
        let reloaded = ZnetConfig::load_validated(&path).unwrap();
        assert_eq!(reloaded.daemon.default_exit.as_deref(), Some("direct"));
        assert!(!reloaded.scenes[0].enabled);
        assert!(reloaded.daemon.auto_takeover);

        let response = handle(&state, &Request::SetTakeover { enabled: false });
        assert!(response.is_ok(), "{:?}", response.error);
        assert!(!state.takeover_desired());
        assert!(!persisted_takeover());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn takeover_persistence_failure_preserves_intent_and_override() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-takeover-save-failure-{}.toml",
            std::process::id()
        ));
        let state = configured_state(path.clone());
        assert!(handle(&state, &Request::SetTakeover { enabled: false }).is_ok());
        state.set_takeover_error(Some("existing takeover failure".into()));
        let phase = state.phase();

        let backup = path.with_extension("backup");
        std::fs::rename(&path, &backup).unwrap();
        std::fs::create_dir(&path).unwrap();
        let failed = handle(&state, &Request::SetTakeover { enabled: true });
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&backup, &path).unwrap();

        assert!(!failed.is_ok());
        assert!(!state.takeover_desired());
        assert_eq!(state.phase(), phase);
        assert_eq!(
            state.status().takeover_error.as_deref(),
            Some("existing takeover failure")
        );
        state.update_config(None, |_| Ok(())).unwrap();
        assert!(
            !ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .auto_takeover
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn opposite_takeover_requests_leave_disk_and_intent_in_agreement() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-takeover-concurrent-{}.toml",
            std::process::id()
        ));
        let state = configured_state(path.clone());
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for enabled in [true, false] {
                let (state, start) = (&state, &start);
                scope.spawn(move || {
                    start.wait();
                    assert!(handle(state, &Request::SetTakeover { enabled }).is_ok());
                });
            }
        });
        assert_eq!(
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .auto_takeover,
            state.takeover_desired()
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn response_encode_decode_roundtrip() {
        let ok = Response::ok(json!({"a": 1}));
        assert_eq!(decode_response(&encode_response(&ok).unwrap()).unwrap(), ok);

        let err = Response::err("boom");
        let decoded = decode_response(&encode_response(&err).unwrap()).unwrap();
        assert!(!decoded.ok);
        assert_eq!(decoded.error.as_deref(), Some("boom"));
    }

    #[test]
    fn reset_network_disables_takeover_and_overlay_preserves_config_and_runs_hook() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-reset-network-{}.toml",
            std::process::id()
        ));
        let state = configured_state(path.clone());
        let original_network = state.runtime().unwrap().config().network.clone();
        assert_eq!(
            encode_request(&Request::ResetNetwork).unwrap(),
            "{\"cmd\":\"reset-network\"}\n"
        );
        assert!(handle(&state, &Request::SetTakeover { enabled: true }).is_ok());
        assert!(handle(&state, &Request::SetOverlay { enabled: true }).is_ok());
        assert!(state.takeover_desired());
        assert!(state.status().overlay_enabled);

        state.set_network_reset_hook(std::sync::Arc::new(|| znet_platform::NetworkResetReport {
            executed: vec!["cleanup-nrpt".into(), "ipconfig /flushdns".into()],
            succeeded: 2,
            warnings: Vec::new(),
        }));

        let resp = handle(&state, &Request::ResetNetwork);
        assert!(resp.is_ok(), "{:?}", resp.error);
        let data = resp.data.unwrap();
        assert_eq!(data["takeover_disabled"], true);
        assert_eq!(data["overlay_disabled"], true);
        assert_eq!(data["system_reset_executed"], true);
        assert_eq!(data["succeeded"], 2);
        assert!(!state.takeover_desired());
        assert!(!state.status().overlay_enabled);

        let saved = ZnetConfig::load_validated(&path).unwrap();
        assert!(!saved.daemon.auto_takeover);
        assert!(!saved.network.enabled);
        assert_eq!(saved.network.network_name, original_network.network_name);
        assert_eq!(saved.network.virtual_ipv4, original_network.virtual_ipv4);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn emergency_reset_waits_for_starting_and_restoring() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let state = Arc::new(DaemonState::new());
        let called = Arc::new(AtomicBool::new(false));
        state.set_network_reset_hook(Arc::new({
            let called = Arc::clone(&called);
            move || {
                called.store(true, Ordering::Release);
                ResetReport {
                    executed: vec!["restored DNS".into(), "remove route".into()],
                    succeeded: 1,
                    warnings: vec!["remove route failed".into()],
                }
            }
        }));
        let lifecycle = state.takeover_lifecycle.lock().await;
        state.set_phase(crate::state::Phase::Starting);
        let reset = tokio::spawn(handle_async_shared(
            Arc::clone(&state),
            Request::ResetNetwork,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while state.takeover_desired() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!called.load(Ordering::Acquire));
        state.set_phase(crate::state::Phase::Restoring);
        tokio::task::yield_now().await;
        assert!(!reset.is_finished());
        assert!(!called.load(Ordering::Acquire));
        state.set_phase(crate::state::Phase::Paused);
        drop(lifecycle);
        let response = reset.await.unwrap();
        assert!(called.load(Ordering::Acquire));
        assert!(!response.ok);
        let report = response.data.unwrap();
        assert_eq!(report["outcome"], "partial");
        assert_eq!(report["warnings"][0], "remove route failed");
    }

    #[test]
    fn unavailable_reset_returns_failed_report() {
        let response = handle(&DaemonState::new(), &Request::ResetNetwork);
        assert!(!response.ok);
        let report = response.data.unwrap();
        assert_eq!(report["outcome"], "failed");
        assert_eq!(report["system_reset_executed"], false);
    }

    #[test]
    fn upsert_outbound_rejects_peer_exit_pointing_to_self() {
        let path = std::env::temp_dir().join(format!(
            "znet-api-self-peer-exit-{}.toml",
            std::process::id()
        ));
        let state = configured_state(path.clone());
        let local_vip = state
            .runtime()
            .unwrap()
            .config()
            .network
            .virtual_ipv4
            .addr();
        let resp = handle(
            &state,
            &Request::UpsertOutbound {
                outbound: OutboundConfig::PeerExit {
                    name: "self-loop".into(),
                    peer: local_vip,
                    port: 10802,
                    username: None,
                    password: None,
                },
            },
        );
        assert!(!resp.is_ok(), "pointing peer-exit to self must fail");
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("matches this device's own virtual IP"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn net_join_rejects_virtual_ip_conflicting_with_online_peer() {
        let path =
            std::env::temp_dir().join(format!("znet-api-vip-conflict-{}.toml", std::process::id()));
        let state = configured_state(path.clone());
        let net_name = state
            .runtime()
            .unwrap()
            .config()
            .network
            .network_name
            .clone();
        state.set_network_config(
            net_name.clone(),
            Some(stdlib_net("10.144.0.3/24")),
            Vec::new(),
            Vec::new(),
        );
        let mut peer = znet_overlay::PeerInfo::new(42, "znet-zz-pc");
        peer.vip = Some("10.144.0.9".parse().unwrap());
        state.update_overlay(vec![peer], Some(stdlib_net("10.144.0.3/24")));

        let resp = handle(
            &state,
            &Request::NetJoin {
                instance_name: None,
                network_name: net_name,
                virtual_ipv4: "10.144.0.9/24".into(),
                peers: vec!["tcp://router.lan:11010".into()],
                network_secret: None,
                subnets: None,
                enable_exit_node: None,
            },
        );
        assert!(!resp.is_ok(), "conflicting VIP must be rejected");
        let err = resp.error.unwrap_or_default();
        assert!(
            err.contains("conflicts with online peer") && err.contains("znet-zz-pc"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    fn stdlib_net(s: &str) -> ipnet::IpNet {
        s.parse().unwrap()
    }
}
