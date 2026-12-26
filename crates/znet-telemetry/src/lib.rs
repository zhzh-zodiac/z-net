//! 无锁流量计数器、统计模型及移动端流量增量环。

mod delta;
pub use delta::{TrafficDeltaRecord, TrafficDeltaRing};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// 长尾归并兜底键（高基数域名 / IP 淘汰或整点 Top-N 压缩后归入此桶）。
pub const OTHER_BUCKET_KEY: &str = "_other";

/// 默认单连接已关闭历史上限。
pub const DEFAULT_CLOSED_CONNS_LIMIT: usize = 500;
/// 默认实时波形缓存点数（1s 粒度 = 最近 120 秒）。
pub const DEFAULT_SPEED_RING_LEN: usize = 120;
/// 默认每小时域名/IP 落盘 Top-N 保留条数。
pub const DEFAULT_HOURLY_TOP_N: usize = 200;

/// `[metrics]` 配置段（对应 `znet.toml`，全部字段可选，开箱即用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// 是否启用监控采集与统计。
    pub enabled: bool,
    /// SQLite 数据库路径；相对路径基于 `znet.toml` 所在目录；为空时仅运行内存模式。
    pub db_path: String,
    /// 分钟级表保留小时数（默认 24 小时）。
    pub minutely_retention_hours: u64,
    /// 小时级表保留天数（默认 30 天）。
    pub hourly_retention_days: u64,
    /// 天级表保留天数（默认 365 天）。
    pub daily_retention_days: u64,
    /// 数据库磁盘占用硬上限（MB，默认 50 MB）。
    pub max_db_size_mb: u64,
    /// 内存中保留的最近已关闭连接条数上限（默认 500）。
    pub closed_conns_limit: usize,
    /// 是否记录域名与目标 IP 明细（隐私开关，默认 true）。
    pub record_domains: bool,
    /// 是否记录本机进程明细（隐私开关，默认 true）。
    pub record_processes: bool,
    /// 可选内嵌只读 Web 监控面板监听地址（如 `"127.0.0.1:17780"` 或 EasyTier VIP `"10.144.0.1:17780"`）。
    /// 默认关闭（`None`），适合无 GUI Linux 服务器在组网内或通过 SSH 转发查看图表。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_listen: Option<String>,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            db_path: "traffic.db".to_owned(),
            minutely_retention_hours: 24,
            hourly_retention_days: 30,
            daily_retention_days: 365,
            max_db_size_mb: 50,
            closed_conns_limit: DEFAULT_CLOSED_CONNS_LIMIT,
            record_domains: true,
            record_processes: true,
            web_listen: None,
        }
    }
}

/// 流量来源：本机主动发起 vs 组网对端借用本机共享出口代转。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficOrigin {
    #[default]
    Local,
    Shared,
}

impl TrafficOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Shared => "shared",
        }
    }

    pub fn parse_filter(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("local") => Some(Self::Local),
            Some("shared") => Some(Self::Shared),
            _ => None,
        }
    }
}

/// 维度枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDimension {
    Outbound,
    Scene,
    Domain,
    RootDomain,
    Ip,
    Process,
    Peer,
}

impl MetricDimension {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Scene => "scene",
            Self::Domain => "domain",
            Self::RootDomain => "root_domain",
            Self::Ip => "ip",
            Self::Process => "process",
            Self::Peer => "peer",
        }
    }
}

/// 统计时间范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimeRange {
    #[default]
    Session,
    Today,
    #[serde(rename = "7d")]
    Days7,
    #[serde(rename = "30d")]
    Days30,
    #[serde(rename = "1h")]
    Hour1,
    #[serde(rename = "24h")]
    Hours24,
}

impl TimeRange {
    pub fn since(self, now_ts: u64) -> u64 {
        match self {
            TimeRange::Today => align_day(now_ts),
            TimeRange::Hour1 => now_ts.saturating_sub(3600),
            TimeRange::Hours24 => now_ts.saturating_sub(86400),
            TimeRange::Days7 => now_ts.saturating_sub(7 * 86400),
            TimeRange::Days30 => now_ts.saturating_sub(30 * 86400),
            TimeRange::Session => now_ts,
        }
    }
}

#[inline]
pub fn align_day(ts: u64) -> u64 {
    ts - (ts % 86400)
}

/// 排行排序字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BreakdownSort {
    #[default]
    Total,
    Speed,
    Up,
    Down,
    Conns,
}

/// 清理目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetTarget {
    /// 清空全部内存会话与磁盘历史（含计费计数）。
    All,
    /// 清空磁盘历史聚合表（保留当前活跃会话）。
    History,
    /// 仅清空已关闭连接环形缓冲。
    ClosedConns,
    /// 仅重置某条出口线路的计费累计计数器（`key` 必填）。
    OutboundCounter,
}

/// 热路径无锁原子字节计数器（复用于单连接、出口线路、场景、对端）。
#[derive(Debug, Default)]
pub struct AtomicTraffic {
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl AtomicTraffic {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn add_up(&self, n: u64) {
        if n > 0 {
            self.bytes_up.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        if n > 0 {
            self.bytes_down.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn load(&self) -> (u64, u64) {
        (
            self.bytes_up.load(Ordering::Relaxed),
            self.bytes_down.load(Ordering::Relaxed),
        )
    }

    /// 原子取出并清零当前累积增量（供 1s 采样器使用）。
    #[inline]
    pub fn take(&self) -> (u64, u64) {
        (
            self.bytes_up.swap(0, Ordering::Relaxed),
            self.bytes_down.swap(0, Ordering::Relaxed),
        )
    }
}

/// 单连接实时流量计数器：同时维护累计字节与最近 1 秒速率（B/s）。
#[derive(Debug, Default)]
pub struct ConnTraffic {
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    last_sampled_up: AtomicU64,
    last_sampled_down: AtomicU64,
    speed_up_bps: AtomicU64,
    speed_down_bps: AtomicU64,
    /// 尚未归档到维度聚合表的增量（防止短连接漏记）。
    pending_dim_up: AtomicU64,
    pending_dim_down: AtomicU64,
}

impl ConnTraffic {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[inline]
    pub fn add_up(&self, n: u64) {
        if n > 0 {
            self.bytes_up.fetch_add(n, Ordering::Relaxed);
            self.pending_dim_up.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        if n > 0 {
            self.bytes_down.fetch_add(n, Ordering::Relaxed);
            self.pending_dim_down.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn totals(&self) -> (u64, u64) {
        (
            self.bytes_up.load(Ordering::Relaxed),
            self.bytes_down.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn speeds(&self) -> (u64, u64) {
        (
            self.speed_up_bps.load(Ordering::Relaxed),
            self.speed_down_bps.load(Ordering::Relaxed),
        )
    }

    /// 1s 采样时刷新本连接瞬时速率，并返回本周期 `(delta_up, delta_down)`。
    pub fn sample_speed(&self) -> (u64, u64) {
        let up = self.bytes_up.load(Ordering::Relaxed);
        let down = self.bytes_down.load(Ordering::Relaxed);
        let prev_up = self.last_sampled_up.swap(up, Ordering::Relaxed);
        let prev_down = self.last_sampled_down.swap(down, Ordering::Relaxed);
        let du = up.saturating_sub(prev_up);
        let dd = down.saturating_sub(prev_down);
        self.speed_up_bps.store(du, Ordering::Relaxed);
        self.speed_down_bps.store(dd, Ordering::Relaxed);
        (du, dd)
    }

    /// 取出尚未归档到 L1 维度表的增量。
    pub fn take_pending_dim(&self) -> (u64, u64) {
        (
            self.pending_dim_up.swap(0, Ordering::Relaxed),
            self.pending_dim_down.swap(0, Ordering::Relaxed),
        )
    }
}

/// 挂在单条连接数据面上的无锁流量归属句柄。
///
/// 热路径只需调用 `add_up` / `add_down`：原子同时更新连接自身计数器与
/// 代理总计/线路/场景/来源桶，短命连接（< 1s）也 100% 不丢字节。
#[derive(Clone)]
pub struct MetricHandle {
    pub conn: Arc<ConnTraffic>,
    pub proxy_total: Arc<AtomicTraffic>,
    pub proxy_origin: Arc<AtomicTraffic>,
    pub outbound: Option<Arc<AtomicTraffic>>,
    pub scene: Option<Arc<AtomicTraffic>>,
}

impl MetricHandle {
    #[inline]
    pub fn add_up(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.conn.add_up(n);
        self.proxy_total.add_up(n);
        self.proxy_origin.add_up(n);
        if let Some(ob) = &self.outbound {
            ob.add_up(n);
        }
        if let Some(sc) = &self.scene {
            sc.add_up(n);
        }
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.conn.add_down(n);
        self.proxy_total.add_down(n);
        self.proxy_origin.add_down(n);
        if let Some(ob) = &self.outbound {
            ob.add_down(n);
        }
        if let Some(sc) = &self.scene {
            sc.add_down(n);
        }
    }
}

/// 1 秒粒度的速率采样点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedPoint {
    pub ts: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

/// 某层级的实时速率 + 累计字节摘要。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTrafficSummary {
    pub up_bps: u64,
    pub down_bps: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub peak_up_bps: u64,
    pub peak_down_bps: u64,
}

/// DNS 实时统计摘要。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMetricsSnapshot {
    pub queries: u64,
    pub fake_ip_hits: u64,
    pub cache_hits: u64,
    pub failures: u64,
    pub nxdomain: u64,
    pub qps: u64,
    pub avg_latency_ms: u64,
}

/// `metrics-overview` 响应快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewSnapshot {
    pub ts: u64,
    pub enabled: bool,
    pub host_physical: LayerTrafficSummary,
    pub proxy_total: LayerTrafficSummary,
    pub proxy_local: LayerTrafficSummary,
    pub proxy_shared: LayerTrafficSummary,
    pub easytier: LayerTrafficSummary,
    pub active_connections: usize,
    pub closed_connections_buffered: usize,
    pub dns: DnsMetricsSnapshot,
    pub series_host: Vec<SpeedPoint>,
    pub series_proxy: Vec<SpeedPoint>,
    pub series_easytier: Vec<SpeedPoint>,
    pub db_size_bytes: u64,
    pub db_max_bytes: u64,
    pub retention: RetentionSummary,
}

/// 保留策略与隐私开关摘要（供 UI 设置页展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionSummary {
    pub minutely_retention_hours: u64,
    pub hourly_retention_days: u64,
    pub daily_retention_days: u64,
    pub max_db_size_mb: u64,
    pub record_domains: bool,
    pub record_processes: bool,
}

/// `metrics-breakdown` 查询参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownQuery {
    pub dim: MetricDimension,
    pub range: TimeRange,
    pub origin: Option<TrafficOrigin>,
    pub outbound: Option<String>,
    pub limit: usize,
    pub sort: BreakdownSort,
}

/// 单个维度排行条目。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BreakdownItem {
    pub key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub total_bytes: u64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub peak_up_bps: u64,
    pub peak_down_bps: u64,
    /// 占当前查询总流量的百分比（0.0 ~ 100.0）。
    pub share_pct: f64,
    pub active_conns: usize,
    pub total_conns: u64,
    pub fail_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_dial_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<u32>,
    /// 仅 `outbound` 维度：可重置计费周期内的累计字节数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_bytes_up: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_bytes_down: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_reset_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_outbound: Option<String>,
}

/// `metrics-breakdown` 响应体。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BreakdownResponse {
    pub dim: MetricDimension,
    pub range: TimeRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub items: Vec<BreakdownItem>,
}

/// `metrics-history` 查询参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryQuery {
    pub scope_type: String,
    pub scope_key: String,
    pub range: TimeRange,
}

/// 历史时间分桶点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub bucket_ts: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub peak_up_bps: u64,
    pub peak_down_bps: u64,
    pub conn_count: u64,
}

/// `metrics-history` 响应体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryResponse {
    pub scope_type: String,
    pub scope_key: String,
    pub range: TimeRange,
    pub bucket_secs: u64,
    pub points: Vec<HistoryPoint>,
}

/// `metrics-reset` 响应体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetReport {
    pub target: ResetTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub db_size_bytes: u64,
}

/// 已关闭连接的历史摘要记录（保存在内存固定长度 RingBuffer 中）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedConnectionRecord {
    pub id: u64,
    pub protocol: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub origin: TrafficOrigin,
    pub opened_millis: u64,
    pub closed_millis: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// 从完整域名提取轻量 eTLD+1 根域名（用于两级域名聚合）。
///
/// 常见双段后缀（`.co.uk` / `.com.cn` / `.org.cn` / `.net.cn` / `.com.hk` / `.co.jp` 等）
/// 保留最后 3 段，其余标准域名保留最后 2 段；IP 或单段主机名原样返回。
pub fn root_domain_of(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed;
    }
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return trimmed;
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const MULTI_PART_TLDS: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "ac.uk", "co.jp",
        "ne.jp", "or.jp", "com.hk", "com.tw", "com.sg", "com.au", "co.kr", "com.br",
    ];
    let keep = if MULTI_PART_TLDS.contains(&last_two.as_str()) && parts.len() >= 3 {
        3
    } else {
        2
    };
    parts[parts.len() - keep..].join(".")
}

/// 从 `host:port` 或 `[ipv6]:port` 中拆出 host 字符串。
pub fn extract_host_from_target(target: &str) -> String {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_ascii_lowercase();
        }
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            return host.to_ascii_lowercase();
        }
    }
    trimmed.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_domain_handles_standard_and_multipart_tlds() {
        assert_eq!(root_domain_of("api.openai.com"), "openai.com");
        assert_eq!(root_domain_of("a.b.c.github.com."), "github.com");
        assert_eq!(root_domain_of("news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(root_domain_of("cdn.example.com.cn"), "example.com.cn");
        assert_eq!(root_domain_of("1.1.1.1"), "1.1.1.1");
        assert_eq!(root_domain_of("localhost"), "localhost");
    }

    #[test]
    fn extract_host_parses_ipv4_ipv6_and_domain() {
        assert_eq!(
            extract_host_from_target("API.OpenAI.com:443"),
            "api.openai.com"
        );
        assert_eq!(extract_host_from_target("1.2.3.4:80"), "1.2.3.4");
        assert_eq!(extract_host_from_target("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(extract_host_from_target("example.com"), "example.com");
    }
}
