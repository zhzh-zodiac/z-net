//! 活跃连接注册表 + 变更收敛。
//!
//! 架构要求「场景/规则组一键开关与连接收敛」（`ARCHITECTURE.md` §2.3）：
//! 点开关时热更新内存规则表，**不断开 EasyTier、不重启 TUN**，但要主动中断
//! 受该规则组影响的存量长连接（HTTP/2、WebSocket、QUIC），并刷新本地 DNS 缓存，
//! 避免旧连接残留或公网 `NXDOMAIN` 负缓存导致切换后短时不可用。
//!
//! 本模块提供三件事：
//!
//! - [`ConnectionRegistry`]：登记每条连接的 `ID / 目标 / 命中场景 / 线路 / 取消句柄`；
//! - [`Cancellation`]：daemon 的数据面 task 持有的取消信号（可 `await`，也可轮询）；
//! - [`Converge`]：收敛范围——`scene toggle` 只断该组的连接，`exit set` 断全部。
//!
//! 收敛后统一调用 [`DnsCachePurge`]，把「断连接」和「清 DNS 缓存」绑在一个动作里，
//! 调用方不会漏掉其中一半。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// 连接 ID（单调递增，进程内唯一）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConnectionId(pub u64);

impl std::fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// 单条连接的取消信号。
///
/// 数据面 task 通过 [`Self::cancelled`] 与转发循环 `select!`，
/// 收敛时 registry 调 [`Self::cancel`] 即可让长连接立刻结束。
#[derive(Debug, Default)]
pub struct Cancellation {
    cancelled: AtomicBool,
    notify: Notify,
}

impl Cancellation {
    /// 新建一个未取消的信号。
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 触发取消（幂等）。
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    /// 是否已取消。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// 等待取消发生；已取消时立即返回。
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        // 先登记 waiter 再复查标志，避免 `cancel()` 落在两次检查之间而永久挂起。
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

impl znet_diagnostics::FlowLiveness for Cancellation {
    fn is_live(&self) -> bool {
        !self.is_cancelled()
    }
}

use crate::metrics::engine::{now_unix_secs, ActiveDimCounts, ConnDimMeta};
use crate::metrics::{
    extract_host_from_target, root_domain_of, ClosedConnectionRecord, ConnTraffic, MetricHandle,
    MetricsEngine, TrafficOrigin,
};

/// 连接登记信息（写入时提供）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionRecord {
    /// 目标（`example.com:443` / `1.2.3.4:80`）。
    pub target: String,
    /// 协议（`tcp` / `udp`）。
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// 还原出的域名（Fake-IP 反查 / SOCKS5 ATYP=3）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 目标 IP（若可得）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    /// 命中的场景规则组 ID；`None` 表示走默认出口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    /// 实际使用的线路名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// 入站对端（共享出口代转时的对端 VIP）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// 归属进程名（桌面端）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// 命中的具体规则文本。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// 来源：本机发起或共享出口代转。
    #[serde(default)]
    pub origin: TrafficOrigin,
}

fn default_protocol() -> String {
    "tcp".to_owned()
}

impl ConnectionRecord {
    /// 构造。
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            protocol: default_protocol(),
            domain: None,
            dst_ip: None,
            scene: None,
            outbound: None,
            member: None,
            interface: None,
            peer: None,
            process_name: None,
            rule: None,
            origin: TrafficOrigin::Local,
        }
    }

    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = protocol.into();
        self
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    pub fn with_dst_ip(mut self, dst_ip: impl Into<String>) -> Self {
        self.dst_ip = Some(dst_ip.into());
        self
    }

    /// 命中场景。
    pub fn with_scene(mut self, scene: impl Into<String>) -> Self {
        self.scene = Some(scene.into());
        self
    }

    /// 使用线路。
    pub fn with_outbound(mut self, outbound: impl Into<String>) -> Self {
        self.outbound = Some(outbound.into());
        self
    }

    /// 入站对端。
    pub fn with_peer(mut self, peer: impl Into<String>) -> Self {
        self.peer = Some(peer.into());
        self.origin = TrafficOrigin::Shared;
        self
    }

    pub fn with_process(mut self, process: impl Into<String>) -> Self {
        self.process_name = Some(process.into());
        self
    }

    pub fn with_rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }

    pub fn with_origin(mut self, origin: TrafficOrigin) -> Self {
        self.origin = origin;
        self
    }

    pub(crate) fn to_dim_meta(&self) -> ConnDimMeta {
        ConnDimMeta {
            target: self.target.clone(),
            domain: self.domain.clone(),
            dst_ip: self
                .dst_ip
                .as_deref()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok()),
            outbound: self.outbound.clone(),
            scene: self.scene.clone(),
            process_name: self.process_name.clone(),
            peer: self.peer.clone(),
            origin: self.origin,
        }
    }
}

/// `conns` 命令返回的一条快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: u64,
    pub target: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default)]
    pub origin: TrafficOrigin,
    /// 建立时刻（Unix 毫秒）。
    pub opened_millis: u64,
    #[serde(default)]
    pub bytes_up: u64,
    #[serde(default)]
    pub bytes_down: u64,
    #[serde(default)]
    pub speed_up_bps: u64,
    #[serde(default)]
    pub speed_down_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_latency_ms: Option<u32>,
}

/// 收敛范围。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Converge {
    /// 全部连接（切默认出口 / 整体重连）。
    All,
    /// 只断命中该场景规则组的连接（`scene toggle`）。
    Scene(String),
    /// 只断使用该线路的连接（线路摘除 / 出口切换的精细化版本）。
    Outbound(String),
}

impl Converge {
    /// 是否命中某条连接。
    pub fn matches(&self, record: &ConnectionRecord) -> bool {
        match self {
            Converge::All => true,
            Converge::Scene(scene) => record.scene.as_deref() == Some(scene.as_str()),
            Converge::Outbound(outbound) => record.outbound.as_deref() == Some(outbound.as_str()),
        }
    }

    /// 传给 DNS 清理钩子的原因字符串。
    pub fn reason(&self) -> String {
        match self {
            Converge::All => "exit-change".to_owned(),
            Converge::Scene(scene) => format!("scene-toggle:{scene}"),
            Converge::Outbound(outbound) => format!("outbound-change:{outbound}"),
        }
    }
}

/// DNS 缓存清理钩子。
///
/// 单独成 trait 而不是直接依赖 `znet_stack`：客户端 fake-ip DNS 在
/// `znet-stack`（Wave 2 分组 A），daemon 只负责在正确的时机调它。
pub trait DnsCachePurge: Send + Sync {
    /// 清理 DNS 缓存（含负缓存）。`reason` 用于日志与诊断。
    fn purge(&self, reason: &str);
}

/// 空实现（未接入内置 DNS 时）。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDnsPurge;

impl DnsCachePurge for NoopDnsPurge {
    fn purge(&self, _reason: &str) {}
}

/// 记录型实现（单测断言用）。
#[derive(Debug, Default)]
pub struct RecordingDnsPurge {
    reasons: Mutex<Vec<String>>,
}

impl RecordingDnsPurge {
    /// 记录到的清理原因。
    pub fn reasons(&self) -> Vec<String> {
        self.reasons.lock().unwrap().clone()
    }
}

impl DnsCachePurge for RecordingDnsPurge {
    fn purge(&self, reason: &str) {
        self.reasons.lock().unwrap().push(reason.to_owned());
    }
}

/// 默认系统 DNS 刷新防抖窗口，避免频繁开关场景时刷爆 `mDNSResponder` / `ipconfig`。
pub const DEFAULT_DNS_FLUSH_DEBOUNCE: Duration = Duration::from_secs(1);

struct InFlightGuard(Arc<AtomicBool>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// 异步刷新操作系统 DNS 缓存（带防抖与并发合并）。
///
/// 专门用于清除操作系统侧的公网 `NXDOMAIN` 负缓存，**不清空** `znet-stack`
/// 内存中的 `FakeIpPool` 反查表，避免切换场景瞬间已有假 IP 无法反查域名导致
/// 1~3 秒闪断。
pub struct SystemDnsCachePurge {
    debounce: Duration,
    last_triggered: Mutex<Option<Instant>>,
    in_flight: Arc<AtomicBool>,
    runner: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Default for SystemDnsCachePurge {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemDnsCachePurge {
    /// 生产环境构造：使用平台系统命令（macOS `dscacheutil` + `mDNSResponder`，
    /// Windows `ipconfig /flushdns`）与默认 1 秒防抖。
    pub fn new() -> Self {
        Self::with_runner(DEFAULT_DNS_FLUSH_DEBOUNCE, |reason| {
            let mut runner = znet_platform::SystemRunner;
            let report = znet_platform::flush_system_dns_cache(&mut runner);
            if !report.warnings.is_empty() {
                crate::logging::warn(
                    "dns",
                    format!(
                        "system dns flush ({reason}) warnings: {}",
                        report.warnings.join("; ")
                    ),
                );
            } else if !report.executed.is_empty() {
                crate::logging::debug(
                    "dns",
                    format!(
                        "system dns cache flushed ({reason}): {}",
                        report.executed.join(", ")
                    ),
                );
            }
        })
    }

    /// 注入自定义执行器与防抖窗口（单测用）。
    pub fn with_runner<F>(debounce: Duration, runner: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            debounce,
            last_triggered: Mutex::new(None),
            in_flight: Arc::new(AtomicBool::new(false)),
            runner: Arc::new(runner),
        }
    }
}

impl DnsCachePurge for SystemDnsCachePurge {
    fn purge(&self, reason: &str) {
        let now = Instant::now();
        {
            let mut last = self.last_triggered.lock().unwrap();
            if let Some(prev) = *last {
                if now.saturating_duration_since(prev) < self.debounce {
                    return;
                }
            }
            if self
                .in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            *last = Some(now);
        }

        let in_flight = Arc::clone(&self.in_flight);
        let runner = Arc::clone(&self.runner);
        let reason = reason.to_owned();
        if std::thread::Builder::new()
            .name("znet-dns-flush".to_owned())
            .spawn(move || {
                let _guard = InFlightGuard(in_flight);
                runner(&reason);
            })
            .is_err()
        {
            self.in_flight.store(false, Ordering::Release);
        }
    }
}

struct Entry {
    record: ConnectionRecord,
    routing_pending: bool,
    opened_millis: u64,
    cancellation: Arc<Cancellation>,
    traffic: Arc<ConnTraffic>,
    dial_latency_ms: Option<u32>,
    opened_recorded: bool,
}

struct Inner {
    next: u64,
    entries: HashMap<u64, Entry>,
}

/// 活跃连接注册表。
pub struct ConnectionRegistry {
    inner: Mutex<Inner>,
    purge: Mutex<Arc<dyn DnsCachePurge>>,
    metrics: Mutex<Option<Arc<MetricsEngine>>>,
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionRegistry")
            .field("connections", &self.len())
            .finish()
    }
}

impl ConnectionRegistry {
    /// 空注册表（DNS 清理钩子为空实现）。
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                next: 1,
                entries: HashMap::new(),
            }),
            purge: Mutex::new(Arc::new(NoopDnsPurge)),
            metrics: Mutex::new(None),
        }
    }

    /// 绑定监控引擎（使所有 TCP / UDP / 共享出口连接自动接入实时流量与历史统计）。
    pub fn set_metrics(&self, metrics: Arc<MetricsEngine>) {
        *self.metrics.lock().unwrap() = Some(metrics);
    }

    /// 获取已绑定的监控引擎。
    pub fn metrics(&self) -> Option<Arc<MetricsEngine>> {
        self.metrics.lock().unwrap().clone()
    }

    /// 带 DNS 清理钩子。
    pub fn with_purge(purge: Arc<dyn DnsCachePurge>) -> Self {
        let registry = Self::new();
        registry.set_purge(purge);
        registry
    }

    /// 替换 DNS 清理钩子。
    pub fn set_purge(&self, purge: Arc<dyn DnsCachePurge>) {
        *self.purge.lock().unwrap() = purge;
    }

    /// 登记一条连接，返回 `(ID, 取消句柄)`。
    pub fn register(&self, record: ConnectionRecord) -> (ConnectionId, Arc<Cancellation>) {
        self.register_at(record, now_millis())
    }

    /// 带时间戳登记（测试可注入固定时刻）。
    pub fn register_at(
        &self,
        record: ConnectionRecord,
        opened_millis: u64,
    ) -> (ConnectionId, Arc<Cancellation>) {
        self.register_inner(record, opened_millis, false)
    }

    pub(crate) fn register_pending(&self, target: String) -> (ConnectionId, Arc<Cancellation>) {
        self.register_inner(ConnectionRecord::new(target), now_millis(), true)
    }

    fn register_inner(
        &self,
        record: ConnectionRecord,
        opened_millis: u64,
        routing_pending: bool,
    ) -> (ConnectionId, Arc<Cancellation>) {
        let cancellation = Cancellation::new();
        let traffic = ConnTraffic::new();
        let dim_meta = if !routing_pending {
            Some(record.to_dim_meta())
        } else {
            None
        };
        let id = {
            let mut inner = self.inner.lock().unwrap();
            let id = inner.next;
            inner.next += 1;
            inner.entries.insert(
                id,
                Entry {
                    record,
                    routing_pending,
                    opened_millis,
                    cancellation: Arc::clone(&cancellation),
                    traffic,
                    dial_latency_ms: None,
                    opened_recorded: !routing_pending,
                },
            );
            id
        };
        if let (Some(meta), Some(metrics)) = (dim_meta, self.metrics()) {
            metrics.record_connection_opened(&meta, opened_millis / 1000);
        }
        (ConnectionId(id), cancellation)
    }

    /// Publish the route only if teardown or convergence has not removed the entry.
    pub(crate) fn finish_routing(&self, id: ConnectionId, record: ConnectionRecord) -> bool {
        let (dim_meta, opened_secs) = {
            let mut inner = self.inner.lock().unwrap();
            let Some(entry) = inner.entries.get_mut(&id.0) else {
                return false;
            };
            entry.record = record;
            entry.routing_pending = false;
            let should_record = !entry.opened_recorded;
            entry.opened_recorded = true;
            let meta = if should_record {
                Some(entry.record.to_dim_meta())
            } else {
                None
            };
            (meta, entry.opened_millis / 1000)
        };
        if let (Some(meta), Some(metrics)) = (dim_meta, self.metrics()) {
            metrics.record_connection_opened(&meta, opened_secs);
        }
        true
    }

    /// 获取该连接的无锁热路径流量句柄（用于 TCP / UDP / 共享出口数据面）。
    pub fn metric_handle(&self, id: ConnectionId) -> Option<MetricHandle> {
        let metrics = self.metrics()?;
        let inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(&id.0)?;
        Some(metrics.handle_for(
            Arc::clone(&entry.traffic),
            entry.record.outbound.as_deref(),
            entry.record.scene.as_deref(),
            entry.record.origin,
        ))
    }

    pub fn record_path(&self, id: ConnectionId, member: String, interface: Option<String>) {
        if let Some(entry) = self.inner.lock().unwrap().entries.get_mut(&id.0) {
            entry.record.member = Some(member);
            entry.record.interface = interface;
        }
    }

    /// 记录该连接的建连耗时（ms）。
    pub fn set_dial_latency(&self, id: ConnectionId, ms: u32) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.entries.get_mut(&id.0) {
            entry.dial_latency_ms = Some(ms);
        }
    }

    /// 连接正常结束（任务自己退出时调用）。
    pub fn remove(&self, id: ConnectionId) -> bool {
        self.remove_with_reason(id, None)
    }

    /// 连接结束并附带可选关闭原因，自动刷入剩余流量并写入已关闭连接环形缓冲。
    pub fn remove_with_reason(&self, id: ConnectionId, reason: Option<String>) -> bool {
        let removed = self.inner.lock().unwrap().entries.remove(&id.0);
        let Some(entry) = removed else {
            return false;
        };
        self.finalize_closed_entry(id.0, entry, reason);
        true
    }

    fn finalize_closed_entry(&self, id: u64, entry: Entry, reason: Option<String>) {
        let Some(metrics) = self.metrics() else {
            return;
        };
        let now_ms = now_millis();
        let (pending_up, pending_down) = entry.traffic.take_pending_dim();
        if pending_up > 0 || pending_down > 0 {
            let meta = entry.record.to_dim_meta();
            metrics.record_connection_bytes(&meta, pending_up, pending_down, now_ms / 1000);
        }
        let (bytes_up, bytes_down) = entry.traffic.totals();
        metrics.record_closed_connection(ClosedConnectionRecord {
            id,
            protocol: entry.record.protocol,
            target: entry.record.target,
            domain: entry.record.domain,
            dst_ip: entry.record.dst_ip,
            scene: entry.record.scene,
            outbound: entry.record.outbound,
            peer: entry.record.peer,
            process_name: entry.record.process_name,
            rule: entry.record.rule,
            origin: entry.record.origin,
            opened_millis: entry.opened_millis,
            closed_millis: now_ms,
            bytes_up,
            bytes_down,
            dial_latency_ms: entry.dial_latency_ms,
            close_reason: reason,
        });
    }

    /// 1s 采样：刷新所有活跃连接的实时速率，并把未归档维度字节增量刷入 `MetricsEngine`。
    pub fn sample_active_to_metrics(&self, now_ts: u64) {
        let Some(metrics) = self.metrics() else {
            return;
        };
        let pending_batch: Vec<(ConnDimMeta, u64, u64)> = {
            let inner = self.inner.lock().unwrap();
            inner
                .entries
                .values()
                .filter_map(|entry| {
                    let _ = entry.traffic.sample_speed();
                    let (du, dd) = entry.traffic.take_pending_dim();
                    if du > 0 || dd > 0 {
                        Some((entry.record.to_dim_meta(), du, dd))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let ts = if now_ts == 0 { now_unix_secs() } else { now_ts };
        metrics.record_connection_batch(
            pending_batch.iter().map(|(meta, du, dd)| (meta, *du, *dd)),
            ts,
        );
    }

    /// 统计当前各维度的活跃连接数（供 `metrics-breakdown` 使用）。
    pub fn active_dim_counts(&self) -> ActiveDimCounts {
        self.active_dim_counts_filtered(None, None)
    }

    pub fn active_dim_counts_filtered(
        &self,
        outbound: Option<&str>,
        origin: Option<TrafficOrigin>,
    ) -> ActiveDimCounts {
        let inner = self.inner.lock().unwrap();
        let mut counts = ActiveDimCounts {
            ..Default::default()
        };
        for entry in inner.entries.values() {
            if outbound.is_some_and(|ob| entry.record.outbound.as_deref() != Some(ob))
                || origin.is_some_and(|orig| entry.record.origin != orig)
            {
                continue;
            }
            counts.total += 1;
            if let Some(ob) = entry.record.outbound.as_deref().filter(|s| !s.is_empty()) {
                *counts.outbound.entry(ob.to_owned()).or_default() += 1;
            }
            if let Some(sc) = entry.record.scene.as_deref().filter(|s| !s.is_empty()) {
                *counts.scene.entry(sc.to_owned()).or_default() += 1;
            }
            if let Some(proc_name) = entry
                .record
                .process_name
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                *counts.process.entry(proc_name.to_owned()).or_default() += 1;
            }
            if let Some(peer) = entry.record.peer.as_deref().filter(|s| !s.is_empty()) {
                *counts.peer.entry(peer.to_owned()).or_default() += 1;
            }
            let domain = entry
                .record
                .domain
                .as_deref()
                .map(str::to_ascii_lowercase)
                .or_else(|| {
                    let h = extract_host_from_target(&entry.record.target);
                    if !h.is_empty() && h.parse::<std::net::IpAddr>().is_err() {
                        Some(h)
                    } else {
                        None
                    }
                });
            if let Some(dom) = domain {
                let root = root_domain_of(&dom);
                *counts.domain.entry(dom).or_default() += 1;
                if !root.is_empty() {
                    *counts.root_domain.entry(root).or_default() += 1;
                }
            }
            let ip = entry.record.dst_ip.clone().or_else(|| {
                let h = extract_host_from_target(&entry.record.target);
                if h.parse::<std::net::IpAddr>().is_ok() {
                    Some(h)
                } else {
                    None
                }
            });
            if let Some(ip_str) = ip {
                *counts.ip.entry(ip_str).or_default() += 1;
            }
        }
        counts
    }

    /// 当前连接数。
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 快照（按 ID 升序，保证 CLI 输出稳定）。
    pub fn snapshot(&self) -> Vec<ConnectionSnapshot> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<ConnectionSnapshot> = inner
            .entries
            .iter()
            .map(|(id, entry)| {
                let (bytes_up, bytes_down) = entry.traffic.totals();
                let (speed_up_bps, speed_down_bps) = entry.traffic.speeds();
                ConnectionSnapshot {
                    id: *id,
                    target: entry.record.target.clone(),
                    protocol: entry.record.protocol.clone(),
                    domain: entry.record.domain.clone(),
                    dst_ip: entry.record.dst_ip.clone(),
                    scene: entry.record.scene.clone(),
                    outbound: entry.record.outbound.clone(),
                    member: entry.record.member.clone(),
                    interface: entry.record.interface.clone(),
                    peer: entry.record.peer.clone(),
                    process_name: entry.record.process_name.clone(),
                    rule: entry.record.rule.clone(),
                    origin: entry.record.origin,
                    opened_millis: entry.opened_millis,
                    bytes_up,
                    bytes_down,
                    speed_up_bps,
                    speed_down_bps,
                    dial_latency_ms: entry.dial_latency_ms,
                }
            })
            .collect();
        drop(inner);
        out.sort_by_key(|snapshot| snapshot.id);
        out
    }

    /// 收敛：取消并移除命中的连接，返回取消数量。
    ///
    /// 只要有连接被取消就触发一次 DNS 清理（即使 0 条也清也没意义，
    /// 反而会在频繁开关时刷爆 mDNSResponder）。
    pub fn converge(&self, filter: &Converge) -> usize {
        self.converge_where(&filter.reason(), |record| filter.matches(record))
    }

    /// 按自定义条件收敛连接：取消并移除满足谓词（或仍在路由判定中）的连接。
    pub fn converge_where<F>(&self, reason: &str, predicate: F) -> usize
    where
        F: FnMut(&ConnectionRecord) -> bool,
    {
        self.close_matching(reason, true, predicate)
    }

    /// A link changed without a rule change. Flows still choosing a line will
    /// see the replacement binding. Leave the system resolver and Fake-IP alone.
    pub fn close_path(
        &self,
        reason: &str,
        predicate: impl FnMut(&ConnectionRecord) -> bool,
    ) -> usize {
        self.close_matching(reason, false, predicate)
    }

    pub(crate) fn count_affected(&self, predicate: impl Fn(&ConnectionRecord) -> bool) -> usize {
        let records: Vec<_> = self
            .inner
            .lock()
            .unwrap()
            .entries
            .values()
            .map(|entry| (!entry.routing_pending).then(|| entry.record.clone()))
            .collect();
        records
            .iter()
            .filter(|record| record.as_ref().is_none_or(&predicate))
            .count()
    }

    fn close_matching(
        &self,
        reason: &str,
        rules_changed: bool,
        mut predicate: impl FnMut(&ConnectionRecord) -> bool,
    ) -> usize {
        let removed_entries: Vec<(u64, Entry)> = {
            let mut inner = self.inner.lock().unwrap();
            let ids: Vec<u64> = inner
                .entries
                .iter()
                // A pending route may select the changed scene or outbound.
                .filter(|(_, entry)| {
                    if entry.routing_pending {
                        rules_changed
                    } else {
                        predicate(&entry.record)
                    }
                })
                .map(|(id, _)| *id)
                .collect();
            let mut removed = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(entry) = inner.entries.remove(&id) {
                    entry.cancellation.cancel();
                    removed.push((id, entry));
                }
            }
            removed
        };

        let cancelled = removed_entries.len();
        for (id, entry) in removed_entries {
            self.finalize_closed_entry(id, entry, Some(format!("converge:{reason}")));
        }

        if rules_changed && cancelled != 0 {
            let purge = Arc::clone(&*self.purge.lock().unwrap());
            purge.purge(reason);
        }
        cancelled
    }

    /// 主动触发一次 DNS 缓存刷新（即便没有存量连接被断开，例如刚开启公司内网场景
    /// 以清除 OS 侧的 `NXDOMAIN` 负缓存）。
    pub fn flush_dns(&self, reason: &str) {
        let purge = Arc::clone(&*self.purge.lock().unwrap());
        purge.purge(reason);
    }

    /// 断开全部连接（切默认出口）。
    pub fn converge_all(&self) -> usize {
        self.converge(&Converge::All)
    }

    /// 只断命中某场景的连接（`scene toggle`）。
    pub fn converge_scene(&self, scene: &str) -> usize {
        self.converge(&Converge::Scene(scene.to_owned()))
    }

    /// 只断使用某线路的连接。
    pub fn converge_outbound(&self, outbound: &str) -> usize {
        self.converge(&Converge::Outbound(outbound.to_owned()))
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_counts_filter_outbound_and_record_origin() {
        let (registry, _) = registry();
        for (ob, origin) in [
            ("A", TrafficOrigin::Local),
            ("A", TrafficOrigin::Shared),
            ("B", TrafficOrigin::Shared),
        ] {
            registry.register(
                ConnectionRecord::new("same.example:443")
                    .with_domain("same.example")
                    .with_outbound(ob)
                    .with_origin(origin),
            );
        }
        assert_eq!(registry.active_dim_counts().total, 3);
        let filtered = registry.active_dim_counts_filtered(Some("A"), Some(TrafficOrigin::Shared));
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.domain["same.example"], 1);
        assert_eq!(filtered.outbound["A"], 1);
        assert_eq!(
            registry
                .active_dim_counts_filtered(Some("B"), Some(TrafficOrigin::Local))
                .total,
            0
        );
    }

    fn registry() -> (ConnectionRegistry, Arc<RecordingDnsPurge>) {
        let purge = Arc::new(RecordingDnsPurge::default());
        let registry = ConnectionRegistry::with_purge(purge.clone());
        (registry, purge)
    }

    fn register(
        registry: &ConnectionRegistry,
        target: &str,
        scene: Option<&str>,
        outbound: Option<&str>,
    ) -> (ConnectionId, Arc<Cancellation>) {
        let mut record = ConnectionRecord::new(target);
        if let Some(scene) = scene {
            record = record.with_scene(scene);
        }
        if let Some(outbound) = outbound {
            record = record.with_outbound(outbound);
        }
        registry.register_at(record, 1_700_000_000_000)
    }

    #[test]
    fn convergence_prevents_pending_route_from_being_published() {
        let (registry, _) = registry();
        let (id, cancellation) = registry.register_pending("198.18.0.2:443".into());
        assert_eq!(registry.converge_scene("company"), 1);
        assert!(cancellation.is_cancelled());
        assert!(!registry.finish_routing(
            id,
            ConnectionRecord::new("app.example:443").with_scene("company"),
        ));
        assert!(registry.is_empty());
    }

    #[test]
    fn records_id_target_scene_outbound_and_handle() {
        let (registry, _) = registry();
        let (id, cancellation) = register(
            &registry,
            "internal.corp:443",
            Some("company-vpn"),
            Some("atrust"),
        );
        assert_eq!(id, ConnectionId(1));
        assert!(!cancellation.is_cancelled());
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].id, 1);
        assert_eq!(snapshot[0].target, "internal.corp:443");
        assert_eq!(snapshot[0].scene.as_deref(), Some("company-vpn"));
        assert_eq!(snapshot[0].outbound.as_deref(), Some("atrust"));
        assert_eq!(snapshot[0].opened_millis, 1_700_000_000_000);
    }

    #[test]
    fn ids_increase_and_removal_is_reported() {
        let (registry, _) = registry();
        let (first, _) = register(&registry, "a:1", None, None);
        let (second, _) = register(&registry, "b:2", None, None);
        assert!(second > first);
        assert_eq!(registry.len(), 2);
        assert!(registry.remove(first));
        assert!(!registry.remove(first));
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.snapshot()[0].target, "b:2");
    }

    #[test]
    fn scene_toggle_only_cancels_matching_connections() {
        let (registry, purge) = registry();
        let (_, company_long) = register(&registry, "a:443", Some("company-vpn"), Some("atrust"));
        let (_, company_ws) = register(&registry, "b:443", Some("company-vpn"), Some("atrust"));
        let (_, ai) = register(
            &registry,
            "api.openai.com:443",
            Some("ai-direct"),
            Some("direct"),
        );
        let (_, plain) = register(&registry, "cdn.example:443", None, None);

        assert_eq!(registry.converge_scene("company-vpn"), 2);
        assert!(company_long.is_cancelled());
        assert!(company_ws.is_cancelled());
        assert!(!ai.is_cancelled());
        assert!(!plain.is_cancelled());
        assert_eq!(registry.len(), 2);
        assert_eq!(
            purge.reasons(),
            vec!["scene-toggle:company-vpn".to_owned()],
            "DNS cache must be flushed exactly once per converge"
        );
    }

    #[test]
    fn exit_change_cancels_everything_and_flushes_dns() {
        let (registry, purge) = registry();
        let (_, first) = register(&registry, "a:1", Some("s1"), Some("x"));
        let (_, second) = register(&registry, "b:2", None, Some("y"));

        assert_eq!(registry.converge_all(), 2);
        assert!(first.is_cancelled() && second.is_cancelled());
        assert!(registry.is_empty());
        assert_eq!(purge.reasons(), vec!["exit-change".to_owned()]);
    }

    #[test]
    fn converge_without_matches_does_not_flush_dns() {
        let (registry, purge) = registry();
        register(&registry, "a:1", Some("ai-direct"), Some("direct"));
        assert_eq!(registry.converge_scene("company-vpn"), 0);
        assert_eq!(registry.len(), 1, "non-matching connections must survive");
        assert!(purge.reasons().is_empty());
    }

    #[test]
    fn outbound_scoped_converge_is_supported() {
        let (registry, purge) = registry();
        let (_, atrust) = register(&registry, "a:1", Some("company-vpn"), Some("atrust"));
        let (_, direct) = register(&registry, "b:2", None, Some("direct"));
        assert_eq!(registry.converge_outbound("atrust"), 1);
        assert!(atrust.is_cancelled());
        assert!(!direct.is_cancelled());
        assert_eq!(purge.reasons(), vec!["outbound-change:atrust".to_owned()]);
    }

    #[tokio::test]
    async fn awaiting_cancellation_wakes_up() {
        let (registry, _) = registry();
        let (_, cancellation) = register(&registry, "a:1", None, None);

        let waiter = cancellation.cancelled();
        tokio::pin!(waiter);
        tokio::select! {
            biased;
            _ = &mut waiter => panic!("cancellation resolved before being triggered"),
            _ = std::future::ready(()) => {}
        }
        registry.converge_all();
        tokio::select! {
            biased;
            _ = &mut waiter => {}
            _ = std::future::ready(()) => panic!("cancellation did not resolve immediately"),
        }
        assert!(cancellation.is_cancelled());
    }

    #[tokio::test]
    async fn cancelling_before_awaiting_returns_immediately() {
        let cancellation = Cancellation::new();
        cancellation.cancel();
        cancellation.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), cancellation.cancelled())
            .await
            .expect("already-cancelled signal must resolve immediately");
        assert!(cancellation.is_cancelled());
    }

    #[test]
    fn converge_filters_are_described_for_dns_hook() {
        assert_eq!(Converge::All.reason(), "exit-change");
        assert_eq!(Converge::Scene("s".into()).reason(), "scene-toggle:s");
        assert_eq!(Converge::Outbound("o".into()).reason(), "outbound-change:o");
        let record = ConnectionRecord::new("x:1")
            .with_scene("s")
            .with_outbound("o");
        assert!(Converge::All.matches(&record));
        assert!(Converge::Scene("s".into()).matches(&record));
        assert!(!Converge::Scene("t".into()).matches(&record));
        assert!(Converge::Outbound("o".into()).matches(&record));
        assert!(!Converge::Outbound("p".into()).matches(&record));
    }

    #[test]
    fn snapshot_is_sorted_by_id() {
        let (registry, _) = registry();
        for idx in 0..5 {
            register(&registry, &format!("t{idx}:1"), None, None);
        }
        let ids: Vec<u64> = registry.snapshot().iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn flush_dns_invokes_purge_even_with_empty_registry() {
        let (registry, purge) = registry();
        registry.flush_dns("scene:company-vpn");
        assert_eq!(purge.reasons(), vec!["scene:company-vpn"]);
    }

    #[test]
    fn system_dns_cache_purge_debounces_and_runs_asynchronously() {
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = Arc::clone(&calls);
        let purge = SystemDnsCachePurge::with_runner(Duration::from_millis(80), move |reason| {
            recorded.lock().unwrap().push(reason.to_owned());
        });

        purge.purge("scene:company-vpn");
        // 防抖窗口内的重复调用会被合并跳过。
        purge.purge("scene:ai-direct");
        purge.purge("exit-change");

        let deadline = Instant::now() + Duration::from_secs(1);
        while calls.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(calls.lock().unwrap().as_slice(), &["scene:company-vpn"]);

        // 超过防抖窗口后可再次触发。
        std::thread::sleep(Duration::from_millis(100));
        purge.purge("exit-change");
        let deadline = Instant::now() + Duration::from_secs(1);
        while calls.lock().unwrap().len() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &["scene:company-vpn", "exit-change"]
        );
    }
}
