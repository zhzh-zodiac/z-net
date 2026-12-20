//! L0/L1 实时监控引擎：1s 采样、有界环形缓冲、高基数 `_other` 熔断、30s 刷盘与多维查询。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use znet_platform::LayeredInterfaceBytes;

use super::store::{
    align_hour, align_minute, FlushBatch, HourlyDelta, MetricsStore, MinutelyDelta,
    OutboundBillingCounter, OutboundBillingDelta,
};
use super::{
    extract_host_from_target, root_domain_of, AtomicTraffic, BreakdownItem, BreakdownQuery,
    BreakdownResponse, BreakdownSort, ClosedConnectionRecord, ConnTraffic, DnsMetricsSnapshot,
    HistoryPoint, HistoryQuery, HistoryResponse, LayerTrafficSummary, MetricDimension,
    MetricHandle, MetricsConfig, OverviewSnapshot, ResetReport, ResetTarget, RetentionSummary,
    SpeedPoint, TimeRange, TrafficOrigin, DEFAULT_HOURLY_TOP_N, DEFAULT_SPEED_RING_LEN,
    OTHER_BUCKET_KEY,
};

const DOMAIN_MEM_CAP: usize = 2_000;
const IP_MEM_CAP: usize = 1_000;
const PROCESS_MEM_CAP: usize = 200;
const PEER_MEM_CAP: usize = 100;
const LIVE_IDLE_SECS: u64 = 300;
const MEMORY_HOURLY_CAP: usize = 65_536;
const MEMORY_BILLING_CAP: usize = 4096;
const DIM_CAPS: [(MetricDimension, usize); 5] = [
    (MetricDimension::Domain, DOMAIN_MEM_CAP),
    (MetricDimension::RootDomain, DOMAIN_MEM_CAP),
    (MetricDimension::Ip, IP_MEM_CAP),
    (MetricDimension::Process, PROCESS_MEM_CAP),
    (MetricDimension::Peer, PEER_MEM_CAP),
];

/// 当前各维度的活跃连接数（由 `ConnectionRegistry` 提供，避免重复维护）。
#[derive(Debug, Default, Clone)]
pub struct ActiveDimCounts {
    pub total: usize,
    pub outbound: HashMap<String, usize>,
    pub scene: HashMap<String, usize>,
    pub domain: HashMap<String, usize>,
    pub root_domain: HashMap<String, usize>,
    pub ip: HashMap<String, usize>,
    pub process: HashMap<String, usize>,
    pub peer: HashMap<String, usize>,
}

impl ActiveDimCounts {
    fn get(&self, dim: MetricDimension, key: &str) -> usize {
        let map = match dim {
            MetricDimension::Outbound => &self.outbound,
            MetricDimension::Scene => &self.scene,
            MetricDimension::Domain => &self.domain,
            MetricDimension::RootDomain => &self.root_domain,
            MetricDimension::Ip => &self.ip,
            MetricDimension::Process => &self.process,
            MetricDimension::Peer => &self.peer,
        };
        map.get(key).copied().unwrap_or(0)
    }
}

/// 单条连接的维度元数据（用于把增量归档到 Domain/IP/Process/Peer）。
#[derive(Debug, Clone, Default)]
pub struct ConnDimMeta {
    pub target: String,
    pub domain: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub outbound: Option<String>,
    pub scene: Option<String>,
    pub process_name: Option<String>,
    pub peer: Option<String>,
    pub origin: TrafficOrigin,
}

#[derive(Debug, Default)]
struct DnsAtomics {
    queries: AtomicU64,
    fake_ip_hits: AtomicU64,
    cache_hits: AtomicU64,
    failures: AtomicU64,
    nxdomain: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    last_queries: AtomicU64,
    last_qps: AtomicU64,
}

impl DnsAtomics {
    fn sample_qps(&self) {
        let cur = self.queries.load(Ordering::Relaxed);
        let prev = self.last_queries.swap(cur, Ordering::Relaxed);
        self.last_qps
            .store(cur.saturating_sub(prev), Ordering::Relaxed);
    }

    fn snapshot(&self) -> DnsMetricsSnapshot {
        let count = self.latency_count.load(Ordering::Relaxed);
        let sum_us = self.latency_sum_us.load(Ordering::Relaxed);
        let avg_ms = sum_us.checked_div(count).unwrap_or_default() / 1000;
        DnsMetricsSnapshot {
            queries: self.queries.load(Ordering::Relaxed),
            fake_ip_hits: self.fake_ip_hits.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            nxdomain: self.nxdomain.load(Ordering::Relaxed),
            qps: self.last_qps.load(Ordering::Relaxed),
            avg_latency_ms: avg_ms,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SpeedRing {
    points: VecDeque<SpeedPoint>,
    cap: usize,
}

impl SpeedRing {
    fn new(cap: usize) -> Self {
        Self {
            points: VecDeque::with_capacity(cap),
            cap: cap.max(1),
        }
    }

    fn push(&mut self, pt: SpeedPoint) {
        if self.points.len() >= self.cap {
            self.points.pop_front();
        }
        self.points.push_back(pt);
    }

    fn tail(&self, n: usize) -> Vec<SpeedPoint> {
        let take = n.min(self.points.len());
        let skip = self.points.len().saturating_sub(take);
        self.points.iter().skip(skip).copied().collect()
    }

    fn clear(&mut self) {
        self.points.clear();
    }
}

#[derive(Debug, Clone, Default)]
struct DimCounters {
    bytes_up: u64,
    bytes_down: u64,
    conn_count: u64,
    fail_count: u64,
    primary_outbound: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct OutboundHealth {
    dial_ok: u64,
    dial_fail: u64,
    ewma_dial_ms: Option<f64>,
    last_rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct MinutelyAcc {
    bytes_up: u64,
    bytes_down: u64,
    peak_up_bps: u64,
    peak_down_bps: u64,
    conn_count: u64,
}

#[derive(Debug, Clone, Default)]
struct HourlyAcc {
    bytes_up: u64,
    bytes_down: u64,
    conn_count: u64,
    fail_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HourlyKey {
    bucket_ts: u64,
    dim_type: MetricDimension,
    dim_key: String,
    outbound: String,
    origin: TrafficOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionDimKey {
    dim_type: MetricDimension,
    dim_key: String,
    outbound: String,
    origin: TrafficOrigin,
}

#[derive(Default)]
struct LiveSpeed {
    rates: (u64, u64, u64, u64),
    last_active: u64,
}

type LiveDimSpeeds = HashMap<(MetricDimension, String, String), LiveSpeed>;

struct StateInner {
    last_if: Option<LayeredInterfaceBytes>,
    host_physical: LayerTrafficSummary,
    proxy_total: LayerTrafficSummary,
    proxy_local: LayerTrafficSummary,
    proxy_shared: LayerTrafficSummary,
    easytier: LayerTrafficSummary,

    ring_host: SpeedRing,
    ring_proxy: SpeedRing,
    ring_easytier: SpeedRing,

    /// 本次会话维度统计（按 dim + key + outbound + origin）。
    session_dims: HashMap<SessionDimKey, DimCounters>,
    /// 本周期（1s）各维度流量累加，供 1s tick 刷新瞬时速度。
    tick_dim_deltas: HashMap<(MetricDimension, String, String), (u64, u64)>,
    /// 各维度实时速率（1s 刷新）。
    live_dim_speeds: LiveDimSpeeds,
    // Upper bounds between compactions. Only new keys increment them.
    dim_counts: HashMap<MetricDimension, (usize, usize)>,

    /// 线路健康度。
    outbound_health: HashMap<String, OutboundHealth>,

    /// 尚未刷盘的分钟级增量。
    pending_minutely: HashMap<(u64, String, String), MinutelyAcc>,
    /// 尚未刷盘的小时级增量。
    pending_hourly: HashMap<HourlyKey, HourlyAcc>,
    /// 尚未刷盘的线路计费增量。
    pending_billing: HashMap<String, (u64, u64)>,

    /// 已关闭连接环形缓冲。
    closed_conns: VecDeque<ClosedConnectionRecord>,
    /// 当前活跃小时桶时间戳。
    current_hour_ts: u64,
    last_prune_hour: u64,
}

impl StateInner {
    fn new(now_ts: u64, closed_cap: usize) -> Self {
        Self {
            last_if: None,
            host_physical: LayerTrafficSummary::default(),
            proxy_total: LayerTrafficSummary::default(),
            proxy_local: LayerTrafficSummary::default(),
            proxy_shared: LayerTrafficSummary::default(),
            easytier: LayerTrafficSummary::default(),
            ring_host: SpeedRing::new(DEFAULT_SPEED_RING_LEN),
            ring_proxy: SpeedRing::new(DEFAULT_SPEED_RING_LEN),
            ring_easytier: SpeedRing::new(DEFAULT_SPEED_RING_LEN),
            session_dims: HashMap::new(),
            tick_dim_deltas: HashMap::new(),
            live_dim_speeds: HashMap::new(),
            dim_counts: HashMap::new(),
            outbound_health: HashMap::new(),
            pending_minutely: HashMap::new(),
            pending_hourly: HashMap::new(),
            pending_billing: HashMap::new(),
            closed_conns: VecDeque::with_capacity(closed_cap.min(1024)),
            current_hour_ts: align_hour(now_ts),
            last_prune_hour: 0,
        }
    }
}

/// 监控聚合引擎（挂载在 `DaemonState` 中，线程安全）。
pub struct MetricsEngine {
    cfg: RwLock<MetricsConfig>,
    store: Option<Arc<MetricsStore>>,

    // L0 无锁热路径桶
    l0_proxy_total: Arc<AtomicTraffic>,
    l0_proxy_local: Arc<AtomicTraffic>,
    l0_proxy_shared: Arc<AtomicTraffic>,
    l0_outbounds: RwLock<HashMap<String, Arc<AtomicTraffic>>>,
    l0_scenes: RwLock<HashMap<String, Arc<AtomicTraffic>>>,
    dns: DnsAtomics,

    // L1 有界内存聚合态
    inner: Mutex<StateInner>,
    // Lock order: flush_lock, then inner. Never hold inner across SQLite operations.
    flush_lock: Mutex<()>,
}

impl MetricsEngine {
    /// 构造监控引擎；`store` 为 `None` 时仅以纯内存模式运行。
    pub fn new(cfg: MetricsConfig, store: Option<Arc<MetricsStore>>) -> Self {
        let now_ts = now_unix_secs();
        let closed_cap = cfg.closed_conns_limit;
        Self {
            cfg: RwLock::new(cfg),
            store,
            l0_proxy_total: Arc::new(AtomicTraffic::new()),
            l0_proxy_local: Arc::new(AtomicTraffic::new()),
            l0_proxy_shared: Arc::new(AtomicTraffic::new()),
            l0_outbounds: RwLock::new(HashMap::new()),
            l0_scenes: RwLock::new(HashMap::new()),
            dns: DnsAtomics::default(),
            inner: Mutex::new(StateInner::new(now_ts, closed_cap)),
            flush_lock: Mutex::new(()),
        }
    }

    pub fn config(&self) -> MetricsConfig {
        self.cfg.read().unwrap().clone()
    }

    pub fn update_config(&self, cfg: MetricsConfig) {
        let closed_limit = cfg.closed_conns_limit;
        *self.cfg.write().unwrap() = cfg;
        let mut inner = self.inner.lock().unwrap();
        while inner.closed_conns.len() > closed_limit {
            inner.closed_conns.pop_front();
        }
    }

    pub fn store(&self) -> Option<&Arc<MetricsStore>> {
        self.store.as_ref()
    }

    /// 为单条连接分配无锁热路径归属句柄。
    pub fn handle_for(
        &self,
        conn: Arc<ConnTraffic>,
        outbound: Option<&str>,
        scene: Option<&str>,
        origin: TrafficOrigin,
    ) -> MetricHandle {
        let ob = outbound
            .filter(|s| !s.trim().is_empty())
            .map(|name| self.get_or_create_l0(&self.l0_outbounds, name));
        let sc = scene
            .filter(|s| !s.trim().is_empty())
            .map(|name| self.get_or_create_l0(&self.l0_scenes, name));
        let proxy_origin = match origin {
            TrafficOrigin::Local => Arc::clone(&self.l0_proxy_local),
            TrafficOrigin::Shared => Arc::clone(&self.l0_proxy_shared),
        };
        MetricHandle {
            conn,
            proxy_total: Arc::clone(&self.l0_proxy_total),
            proxy_origin,
            outbound: ob,
            scene: sc,
        }
    }

    fn get_or_create_l0(
        &self,
        map: &RwLock<HashMap<String, Arc<AtomicTraffic>>>,
        name: &str,
    ) -> Arc<AtomicTraffic> {
        if let Some(existing) = map.read().unwrap().get(name) {
            return Arc::clone(existing);
        }
        let mut guard = map.write().unwrap();
        Arc::clone(
            guard
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(AtomicTraffic::new())),
        )
    }

    /// 记录连接建立事件（递增各维度 `conn_count`）。
    pub fn record_connection_opened(&self, meta: &ConnDimMeta, now_ts: u64) {
        let cfg = self.config();
        if !cfg.enabled {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        let hour_ts = align_hour(now_ts);
        let min_ts = align_minute(now_ts);
        let outbound_str = meta.outbound.clone().unwrap_or_default();

        // 分钟表连接数
        if self.store.is_some() {
            inner
                .pending_minutely
                .entry((min_ts, "proxy_total".into(), "all".into()))
                .or_default()
                .conn_count += 1;
        }
        if let Some(ob) = meta.outbound.as_deref().filter(|s| !s.is_empty()) {
            if self.store.is_some() {
                inner
                    .pending_minutely
                    .entry((min_ts, "outbound".into(), ob.to_owned()))
                    .or_default()
                    .conn_count += 1;
            }
            Self::add_dim_conn(
                &mut inner,
                hour_ts,
                MetricDimension::Outbound,
                ob,
                "",
                meta.origin,
            );
        }
        if let Some(sc) = meta.scene.as_deref().filter(|s| !s.is_empty()) {
            if self.store.is_some() {
                inner
                    .pending_minutely
                    .entry((min_ts, "scene".into(), sc.to_owned()))
                    .or_default()
                    .conn_count += 1;
            }
            Self::add_dim_conn(
                &mut inner,
                hour_ts,
                MetricDimension::Scene,
                sc,
                "",
                meta.origin,
            );
        }
        if cfg.record_domains {
            let (domain_key, ip_key) = resolve_domain_and_ip(meta);
            if let Some(dom) = domain_key {
                let root = root_domain_of(&dom);
                Self::add_dim_conn(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Domain,
                    &dom,
                    &outbound_str,
                    meta.origin,
                );
                if !root.is_empty() {
                    Self::add_dim_conn(
                        &mut inner,
                        hour_ts,
                        MetricDimension::RootDomain,
                        &root,
                        &outbound_str,
                        meta.origin,
                    );
                }
            }
            if let Some(ip) = ip_key {
                Self::add_dim_conn(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Ip,
                    &ip,
                    &outbound_str,
                    meta.origin,
                );
            }
        }
        if cfg.record_processes {
            if let Some(proc_name) = meta.process_name.as_deref().filter(|s| !s.is_empty()) {
                Self::add_dim_conn(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Process,
                    proc_name,
                    &outbound_str,
                    meta.origin,
                );
            }
        }
        if let Some(peer) = meta.peer.as_deref().filter(|s| !s.is_empty()) {
            Self::add_dim_conn(
                &mut inner,
                hour_ts,
                MetricDimension::Peer,
                peer,
                &outbound_str,
                meta.origin,
            );
        }
        Self::enforce_memory_caps(&mut inner);
    }

    /// 归档单条连接的维度流量增量（在 1s 采样或连接关闭时调用，保证短连接零漏记）。
    pub fn record_connection_bytes(
        &self,
        meta: &ConnDimMeta,
        bytes_up: u64,
        bytes_down: u64,
        now_ts: u64,
    ) {
        self.record_connection_batch(std::iter::once((meta, bytes_up, bytes_down)), now_ts);
    }

    /// One configuration snapshot, one aggregation lock and one capacity check per sample.
    pub fn record_connection_batch<'a>(
        &self,
        deltas: impl IntoIterator<Item = (&'a ConnDimMeta, u64, u64)>,
        now_ts: u64,
    ) {
        let cfg = self.config();
        if !cfg.enabled {
            return;
        }
        let hour_ts = align_hour(now_ts);
        let mut inner = self.inner.lock().unwrap();
        for (meta, bytes_up, bytes_down) in deltas {
            if bytes_up == 0 && bytes_down == 0 {
                continue;
            }
            let outbound_str = meta.outbound.as_deref().unwrap_or_default();

            if cfg.record_domains {
                let (domain_key, ip_key) = resolve_domain_and_ip(meta);
                if let Some(dom) = domain_key {
                    let root = root_domain_of(&dom);
                    Self::add_dim_bytes(
                        &mut inner,
                        hour_ts,
                        MetricDimension::Domain,
                        &dom,
                        outbound_str,
                        meta.origin,
                        bytes_up,
                        bytes_down,
                    );
                    if !root.is_empty() {
                        Self::add_dim_bytes(
                            &mut inner,
                            hour_ts,
                            MetricDimension::RootDomain,
                            &root,
                            outbound_str,
                            meta.origin,
                            bytes_up,
                            bytes_down,
                        );
                    }
                }
                if let Some(ip) = ip_key {
                    Self::add_dim_bytes(
                        &mut inner,
                        hour_ts,
                        MetricDimension::Ip,
                        &ip,
                        outbound_str,
                        meta.origin,
                        bytes_up,
                        bytes_down,
                    );
                }
            }
            if cfg.record_processes {
                if let Some(proc_name) = meta.process_name.as_deref().filter(|s| !s.is_empty()) {
                    Self::add_dim_bytes(
                        &mut inner,
                        hour_ts,
                        MetricDimension::Process,
                        proc_name,
                        outbound_str,
                        meta.origin,
                        bytes_up,
                        bytes_down,
                    );
                }
            }
            if let Some(peer) = meta.peer.as_deref().filter(|s| !s.is_empty()) {
                Self::add_dim_bytes(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Peer,
                    peer,
                    outbound_str,
                    meta.origin,
                    bytes_up,
                    bytes_down,
                );
            }
        }
        Self::enforce_memory_caps(&mut inner);
    }

    /// 记录出口拨号结果与握手耗时。
    pub fn record_dial_result(
        &self,
        outbound: &str,
        ok: bool,
        dial_latency_ms: Option<u32>,
        now_ts: u64,
    ) {
        if outbound.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        let health = inner
            .outbound_health
            .entry(outbound.to_owned())
            .or_default();
        if ok {
            health.dial_ok += 1;
            if let Some(ms) = dial_latency_ms {
                let v = f64::from(ms);
                health.ewma_dial_ms = Some(match health.ewma_dial_ms {
                    Some(prev) => prev * 0.7 + v * 0.3,
                    None => v,
                });
            }
        } else {
            health.dial_fail += 1;
            let hour_ts = align_hour(now_ts);
            inner
                .pending_hourly
                .entry(HourlyKey {
                    bucket_ts: hour_ts,
                    dim_type: MetricDimension::Outbound,
                    dim_key: outbound.to_owned(),
                    outbound: String::new(),
                    origin: TrafficOrigin::Local,
                })
                .or_default()
                .fail_count += 1;
            inner
                .session_dims
                .entry(SessionDimKey {
                    dim_type: MetricDimension::Outbound,
                    dim_key: outbound.to_owned(),
                    outbound: String::new(),
                    origin: TrafficOrigin::Local,
                })
                .or_default()
                .fail_count += 1;
        }
    }

    /// 更新出口线路最近一次探测 RTT（ms）。
    pub fn record_outbound_rtt(&self, outbound: &str, rtt_ms: u32) {
        if outbound.trim().is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner
            .outbound_health
            .entry(outbound.to_owned())
            .or_default()
            .last_rtt_ms = Some(rtt_ms);
    }

    /// 记录一次 DNS 查询事件。
    pub fn record_dns_query(
        &self,
        fake_ip_hit: bool,
        cache_hit: bool,
        failed: bool,
        nxdomain: bool,
        latency_us: u64,
    ) {
        self.dns.queries.fetch_add(1, Ordering::Relaxed);
        if fake_ip_hit {
            self.dns.fake_ip_hits.fetch_add(1, Ordering::Relaxed);
        }
        if cache_hit {
            self.dns.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        if failed {
            self.dns.failures.fetch_add(1, Ordering::Relaxed);
        }
        if nxdomain {
            self.dns.nxdomain.fetch_add(1, Ordering::Relaxed);
        }
        if latency_us > 0 {
            self.dns
                .latency_sum_us
                .fetch_add(latency_us, Ordering::Relaxed);
            self.dns.latency_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 将已关闭连接写入内存固定长度环形缓冲（FIFO 淘汰）。
    pub fn record_closed_connection(&self, rec: ClosedConnectionRecord) {
        let cap = self.cfg.read().unwrap().closed_conns_limit;
        if cap == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        while inner.closed_conns.len() >= cap {
            inner.closed_conns.pop_front();
        }
        inner.closed_conns.push_back(rec);
    }

    /// 读取最近已关闭连接（倒序：最新关闭在前）。
    pub fn closed_connections(&self, limit: usize) -> Vec<ClosedConnectionRecord> {
        let inner = self.inner.lock().unwrap();
        inner
            .closed_conns
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// 1 秒采样驱动：计算各层与各维度实时速率、推进波形环、处理跨小时 Top-N 压缩。
    pub fn tick_1s(&self, now_ts: u64, layered_if: Option<LayeredInterfaceBytes>) {
        if !self.cfg.read().unwrap().enabled {
            return;
        }
        self.dns.sample_qps();

        // 1. 原子取出 L0 增量。
        let (pt_up, pt_down) = self.l0_proxy_total.take();
        let (pl_up, pl_down) = self.l0_proxy_local.take();
        let (ps_up, ps_down) = self.l0_proxy_shared.take();

        let ob_deltas: Vec<(String, u64, u64)> = {
            let guard = self.l0_outbounds.read().unwrap();
            guard
                .iter()
                .map(|(k, v)| {
                    let (u, d) = v.take();
                    (k.clone(), u, d)
                })
                .collect()
        };
        let sc_deltas: Vec<(String, u64, u64)> = {
            let guard = self.l0_scenes.read().unwrap();
            guard
                .iter()
                .map(|(k, v)| {
                    let (u, d) = v.take();
                    (k.clone(), u, d)
                })
                .collect()
        };

        let mut inner = self.inner.lock().unwrap();
        let min_ts = align_minute(now_ts);
        let hour_ts = align_hour(now_ts);

        // 2. 网卡字节差分（带计数器重置/切网防下溢保护）。
        let (phys_up, phys_down, et_up, et_down) = match (inner.last_if, layered_if) {
            (Some(prev), Some(cur)) => {
                let p_tx = safe_counter_delta(prev.physical_tx, cur.physical_tx);
                let p_rx = safe_counter_delta(prev.physical_rx, cur.physical_rx);
                let e_tx = safe_counter_delta(prev.easytier_tun_tx, cur.easytier_tun_tx);
                let e_rx = safe_counter_delta(prev.easytier_tun_rx, cur.easytier_tun_rx);
                inner.last_if = Some(cur);
                (p_tx, p_rx, e_tx, e_rx)
            }
            (None, Some(cur)) => {
                inner.last_if = Some(cur);
                (0, 0, 0, 0)
            }
            (_, None) => (0, 0, 0, 0),
        };

        // 3. 更新总览层汇总与波形环。
        apply_layer_tick(&mut inner.host_physical, phys_up, phys_down);
        apply_layer_tick(&mut inner.proxy_total, pt_up, pt_down);
        apply_layer_tick(&mut inner.proxy_local, pl_up, pl_down);
        apply_layer_tick(&mut inner.proxy_shared, ps_up, ps_down);
        apply_layer_tick(&mut inner.easytier, et_up, et_down);

        inner.ring_host.push(SpeedPoint {
            ts: now_ts,
            up_bps: phys_up,
            down_bps: phys_down,
        });
        inner.ring_proxy.push(SpeedPoint {
            ts: now_ts,
            up_bps: pt_up,
            down_bps: pt_down,
        });
        inner.ring_easytier.push(SpeedPoint {
            ts: now_ts,
            up_bps: et_up,
            down_bps: et_down,
        });

        for speed in inner.live_dim_speeds.values_mut() {
            speed.rates.0 = 0;
            speed.rates.1 = 0;
        }

        // 分钟表写入低基数总览层。
        if self.store.is_some() {
            record_minutely(&mut inner, min_ts, "host_phys", "all", phys_up, phys_down);
            record_minutely(&mut inner, min_ts, "proxy_total", "all", pt_up, pt_down);
            record_minutely(&mut inner, min_ts, "easytier", "all", et_up, et_down);
        }
        // 4. 更新 Outbound & Scene L0 增量。
        for (ob, u, d) in ob_deltas {
            update_live_speed(
                &mut inner.live_dim_speeds,
                MetricDimension::Outbound,
                &ob,
                "",
                u,
                d,
                now_ts,
            );
            if u > 0 || d > 0 {
                if self.store.is_some() {
                    record_minutely(&mut inner, min_ts, "outbound", &ob, u, d);
                }
                Self::add_dim_bytes(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Outbound,
                    &ob,
                    "",
                    TrafficOrigin::Local,
                    u,
                    d,
                );
                let bill_key = if self.store.is_none()
                    && inner.pending_billing.len() >= MEMORY_BILLING_CAP - 1
                    && !inner.pending_billing.contains_key(&ob)
                {
                    OTHER_BUCKET_KEY.to_owned()
                } else {
                    ob
                };
                let bill = inner.pending_billing.entry(bill_key).or_default();
                bill.0 = bill.0.saturating_add(u);
                bill.1 = bill.1.saturating_add(d);
            }
        }
        for (sc, u, d) in sc_deltas {
            update_live_speed(
                &mut inner.live_dim_speeds,
                MetricDimension::Scene,
                &sc,
                "",
                u,
                d,
                now_ts,
            );
            if u > 0 || d > 0 {
                if self.store.is_some() {
                    record_minutely(&mut inner, min_ts, "scene", &sc, u, d);
                }
                Self::add_dim_bytes(
                    &mut inner,
                    hour_ts,
                    MetricDimension::Scene,
                    &sc,
                    "",
                    TrafficOrigin::Local,
                    u,
                    d,
                );
            }
        }

        // 5. 刷新其他维度（Domain / RootDomain / IP / Process / Peer）本秒瞬时速率。
        let tick_deltas = std::mem::take(&mut inner.tick_dim_deltas);
        for ((dim, key, outbound), (u, d)) in tick_deltas {
            if !matches!(dim, MetricDimension::Outbound | MetricDimension::Scene) {
                update_live_speed(
                    &mut inner.live_dim_speeds,
                    dim,
                    &key,
                    &outbound,
                    u,
                    d,
                    now_ts,
                );
            }
        }

        // 6. 跨小时切桶压缩：对刚结束小时的 Domain/RootDomain/IP 做 Top-200 + `_other` 归并。
        if hour_ts > inner.current_hour_ts {
            let prev_hour = inner.current_hour_ts;
            Self::compress_hour_top_n(&mut inner, prev_hour, DEFAULT_HOURLY_TOP_N);
            inner.current_hour_ts = hour_ts;
        }
        Self::trim_live(&mut inner.live_dim_speeds, now_ts);
        Self::enforce_memory_caps(&mut inner);
        if self.store.is_none() {
            // No queries span more than 30 days. Keep recent buckets when cardinality spikes.
            let oldest = align_hour(now_ts.saturating_sub(30 * 86400));
            if inner.last_prune_hour != hour_ts {
                inner
                    .pending_hourly
                    .retain(|key, _| key.bucket_ts >= oldest);
                inner.last_prune_hour = hour_ts;
            }
            if inner.pending_hourly.len() > MEMORY_HOURLY_CAP {
                let mut entries: Vec<_> = inner.pending_hourly.drain().collect();
                entries.select_nth_unstable_by_key(MEMORY_HOURLY_CAP, |(k, _)| {
                    std::cmp::Reverse(k.bucket_ts)
                });
                inner
                    .pending_hourly
                    .extend(entries.into_iter().take(MEMORY_HOURLY_CAP));
            }
        }
    }

    fn trim_live(map: &mut LiveDimSpeeds, now: u64) {
        map.retain(|_, v| now.saturating_sub(v.last_active) < LIVE_IDLE_SECS);
        let mut counts = HashMap::new();
        for (dim, _, _) in map.keys() {
            *counts.entry(*dim).or_insert(0usize) += 1;
        }
        for (dim, count) in counts {
            let cap = DIM_CAPS
                .iter()
                .find(|(d, _)| *d == dim)
                .map_or(MEMORY_BILLING_CAP, |x| x.1);
            if count <= cap {
                continue;
            }
            let mut keys: Vec<_> = map
                .iter()
                .filter(|(k, _)| k.0 == dim)
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.last_active,
                        v.rates.0.saturating_add(v.rates.1),
                    )
                })
                .collect();
            keys.select_nth_unstable_by_key(cap, |(_, ts, rate)| std::cmp::Reverse((*ts, *rate)));
            for (key, _, _) in keys.into_iter().skip(cap) {
                map.remove(&key);
            }
        }
    }

    /// 将内存中尚未落盘的分钟/小时/计费增量单事务刷入 SQLite。
    pub fn flush_to_store(&self, now_ts: u64) -> Result<(), String> {
        let _guard = self.flush_lock.lock().unwrap();
        self.flush_locked(now_ts)
    }

    fn flush_locked(&self, now_ts: u64) -> Result<(), String> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let (minutes, hours, bills) = {
            let mut inner = self.inner.lock().unwrap();
            (
                std::mem::take(&mut inner.pending_minutely),
                std::mem::take(&mut inner.pending_hourly),
                std::mem::take(&mut inner.pending_billing),
            )
        };
        let batch = {
            let minutely = minutes.into_iter()
                .map(|((bucket_ts, scope_type, scope_key), acc)| MinutelyDelta {
                    bucket_ts,
                    scope_type,
                    scope_key,
                    bytes_up: acc.bytes_up,
                    bytes_down: acc.bytes_down,
                    peak_up_bps: acc.peak_up_bps,
                    peak_down_bps: acc.peak_down_bps,
                    conn_count: acc.conn_count,
                })
                .collect();
            let hourly = hours.into_iter()
                .map(|(k, acc)| HourlyDelta {
                    bucket_ts: k.bucket_ts,
                    dim_type: k.dim_type,
                    dim_key: k.dim_key,
                    outbound: k.outbound,
                    origin: k.origin,
                    bytes_up: acc.bytes_up,
                    bytes_down: acc.bytes_down,
                    conn_count: acc.conn_count,
                    fail_count: acc.fail_count,
                })
                .collect();
            let billing = bills.into_iter()
                .map(|(outbound, (bytes_up, bytes_down))| OutboundBillingDelta {
                    outbound,
                    bytes_up,
                    bytes_down,
                })
                .collect();
            FlushBatch {
                now_ts,
                minutely,
                hourly,
                billing,
            }
        };
        if let Err(error) = store.flush_batch(&batch) {
            // reset cannot interleave with the drain or rollback. New samples can.
            let mut inner = self.inner.lock().unwrap();
            for row in batch.minutely {
                let acc = inner
                    .pending_minutely
                    .entry((row.bucket_ts, row.scope_type, row.scope_key))
                    .or_default();
                acc.bytes_up = acc.bytes_up.saturating_add(row.bytes_up);
                acc.bytes_down = acc.bytes_down.saturating_add(row.bytes_down);
                acc.conn_count = acc.conn_count.saturating_add(row.conn_count);
                acc.peak_up_bps = acc.peak_up_bps.max(row.peak_up_bps);
                acc.peak_down_bps = acc.peak_down_bps.max(row.peak_down_bps);
            }
            for row in batch.hourly {
                let acc = inner
                    .pending_hourly
                    .entry(HourlyKey {
                        bucket_ts: row.bucket_ts,
                        dim_type: row.dim_type,
                        dim_key: row.dim_key,
                        outbound: row.outbound,
                        origin: row.origin,
                    })
                    .or_default();
                acc.bytes_up = acc.bytes_up.saturating_add(row.bytes_up);
                acc.bytes_down = acc.bytes_down.saturating_add(row.bytes_down);
                acc.conn_count = acc.conn_count.saturating_add(row.conn_count);
                acc.fail_count = acc.fail_count.saturating_add(row.fail_count);
            }
            for row in batch.billing {
                let bill = inner.pending_billing.entry(row.outbound).or_default();
                bill.0 = bill.0.saturating_add(row.bytes_up);
                bill.1 = bill.1.saturating_add(row.bytes_down);
            }
            Self::enforce_memory_caps(&mut inner);
            return Err(error.to_string());
        }
        Ok(())
    }

    /// 执行定时维护：先刷盘，再 Rollup + TTL 清理 + 磁盘硬配额保护 + 增量 Vacuum。
    pub fn run_maintenance(&self, now_ts: u64) -> Result<(), String> {
        let _guard = self.flush_lock.lock().unwrap();
        self.flush_locked(now_ts)?;
        let Some(store) = &self.store else {
            return Ok(());
        };
        let cfg = self.config();
        store
            .rollup_and_prune(now_ts, &cfg)
            .map_err(|e| e.to_string())
    }

    /// 总览快照（`metrics-overview`）。
    pub fn overview(
        &self,
        now_ts: u64,
        series_secs: usize,
        active_connections: usize,
    ) -> OverviewSnapshot {
        let cfg = self.config();
        let db_size_bytes = self.store.as_ref().map(|s| s.db_size_bytes()).unwrap_or(0);
        let inner = self.inner.lock().unwrap();
        OverviewSnapshot {
            ts: now_ts,
            enabled: cfg.enabled,
            host_physical: inner.host_physical,
            proxy_total: inner.proxy_total,
            proxy_local: inner.proxy_local,
            proxy_shared: inner.proxy_shared,
            easytier: inner.easytier,
            active_connections,
            closed_connections_buffered: inner.closed_conns.len(),
            dns: self.dns.snapshot(),
            series_host: inner.ring_host.tail(series_secs),
            series_proxy: inner.ring_proxy.tail(series_secs),
            series_easytier: inner.ring_easytier.tail(series_secs),
            db_size_bytes,
            db_max_bytes: cfg.max_db_size_mb.saturating_mul(1024 * 1024),
            retention: RetentionSummary {
                minutely_retention_hours: cfg.minutely_retention_hours,
                hourly_retention_days: cfg.hourly_retention_days,
                daily_retention_days: cfg.daily_retention_days,
                max_db_size_mb: cfg.max_db_size_mb,
                record_domains: cfg.record_domains,
                record_processes: cfg.record_processes,
            },
        }
    }

    /// 多维排行榜查询（`metrics-breakdown`）。
    pub fn breakdown(
        &self,
        query: &BreakdownQuery,
        now_ts: u64,
        active: &ActiveDimCounts,
    ) -> BreakdownResponse {
        // Read the persisted and pending halves of a flush consistently.
        let flush = (self.store.is_some()
            && (query.range != TimeRange::Session || query.dim == MetricDimension::Outbound))
            .then(|| self.flush_lock.lock().unwrap());
        let outbound_filter = query
            .outbound
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut merged: HashMap<String, DimCounters> = HashMap::new();

        // 1. 历史区间（非 Session）先读 SQLite，再叠加内存未刷盘增量，做到零延迟实时性。
        if !matches!(query.range, TimeRange::Session) {
            if let Some(store) = &self.store {
                if let Ok(rows) = store.query_breakdown(
                    query.dim,
                    query.range,
                    query.origin,
                    outbound_filter,
                    now_ts,
                ) {
                    for r in rows {
                        let e = merged.entry(r.key).or_default();
                        e.bytes_up = e.bytes_up.saturating_add(r.bytes_up);
                        e.bytes_down = e.bytes_down.saturating_add(r.bytes_down);
                        e.conn_count = e.conn_count.saturating_add(r.conn_count);
                        e.fail_count = e.fail_count.saturating_add(r.fail_count);
                        if e.primary_outbound.is_none() {
                            e.primary_outbound = r.primary_outbound;
                        }
                    }
                }
            }
            let inner = self.inner.lock().unwrap();
            let since = query.range.since(now_ts);
            for (k, acc) in &inner.pending_hourly {
                if k.bucket_ts < since || k.dim_type != query.dim {
                    continue;
                }
                if let Some(ob) = outbound_filter {
                    if (query.dim == MetricDimension::Outbound && k.dim_key != ob)
                        || (query.dim != MetricDimension::Outbound && k.outbound != ob)
                    {
                        continue;
                    }
                }
                if let Some(orig) = query.origin {
                    if k.origin != orig {
                        continue;
                    }
                }
                let e = merged.entry(k.dim_key.clone()).or_default();
                e.bytes_up = e.bytes_up.saturating_add(acc.bytes_up);
                e.bytes_down = e.bytes_down.saturating_add(acc.bytes_down);
                e.conn_count = e.conn_count.saturating_add(acc.conn_count);
                e.fail_count = e.fail_count.saturating_add(acc.fail_count);
                if e.primary_outbound.is_none() && !k.outbound.is_empty() {
                    e.primary_outbound = Some(k.outbound.clone());
                }
            }
        } else {
            let inner = self.inner.lock().unwrap();
            for (k, c) in &inner.session_dims {
                if k.dim_type != query.dim {
                    continue;
                }
                if let Some(ob) = outbound_filter {
                    if (query.dim == MetricDimension::Outbound && k.dim_key != ob)
                        || (query.dim != MetricDimension::Outbound && k.outbound != ob)
                    {
                        continue;
                    }
                }
                if let Some(orig) = query.origin {
                    if k.origin != orig {
                        continue;
                    }
                }
                let e = merged.entry(k.dim_key.clone()).or_default();
                e.bytes_up = e.bytes_up.saturating_add(c.bytes_up);
                e.bytes_down = e.bytes_down.saturating_add(c.bytes_down);
                e.conn_count = e.conn_count.saturating_add(c.conn_count);
                e.fail_count = e.fail_count.saturating_add(c.fail_count);
                if e.primary_outbound.is_none() {
                    e.primary_outbound = c.primary_outbound.clone();
                }
            }
        }

        // 2. 加载线路计费计数器（叠加内存未刷盘增量）。
        let mut billing_map: HashMap<String, OutboundBillingCounter> =
            if matches!(query.dim, MetricDimension::Outbound) {
                self.store
                    .as_ref()
                    .and_then(|s| s.load_billing_counters().ok())
                    .unwrap_or_default()
            } else {
                HashMap::new()
            };

        let inner = self.inner.lock().unwrap();
        if matches!(query.dim, MetricDimension::Outbound) {
            for (ob, (u, d)) in &inner.pending_billing {
                let entry = billing_map.entry(ob.clone()).or_default();
                entry.bytes_up = entry.bytes_up.saturating_add(*u);
                entry.bytes_down = entry.bytes_down.saturating_add(*d);
            }
        }

        drop(flush);
        // 3. 合成实时速率、活跃连接数、健康度与占比。
        let total_up: u64 = merged.values().map(|v| v.bytes_up).sum();
        let total_down: u64 = merged.values().map(|v| v.bytes_down).sum();
        let grand_total = total_up.saturating_add(total_down);

        // Aggregate once before building rows. Current speeds add across lines; historical
        // peaks are the maximum observed on any one line, not a sum of unrelated peaks.
        let mut all_speeds: HashMap<&str, (u64, u64, u64, u64)> = HashMap::new();
        if outbound_filter.is_none() || query.dim == MetricDimension::Outbound {
            for ((dim, key, _), speed) in &inner.live_dim_speeds {
                let (up, down, peak_up, peak_down) = speed.rates;
                if *dim != query.dim {
                    continue;
                }
                let entry = all_speeds.entry(key.as_str()).or_default();
                entry.0 = entry.0.saturating_add(up);
                entry.1 = entry.1.saturating_add(down);
                entry.2 = entry.2.max(peak_up);
                entry.3 = entry.3.max(peak_down);
            }
        }

        let mut items: Vec<BreakdownItem> = merged
            .into_iter()
            .map(|(key, c)| {
                let (up_bps, down_bps, peak_up_bps, peak_down_bps) =
                    if query.dim != MetricDimension::Outbound {
                        if let Some(ob) = outbound_filter {
                            inner
                                .live_dim_speeds
                                .get(&(query.dim, key.clone(), ob.to_owned()))
                                .map(|v| v.rates)
                                .unwrap_or_default()
                        } else {
                            all_speeds.get(key.as_str()).copied().unwrap_or_default()
                        }
                    } else {
                        all_speeds.get(key.as_str()).copied().unwrap_or_default()
                    };
                let total_bytes = c.bytes_up.saturating_add(c.bytes_down);
                let share_pct = if grand_total > 0 {
                    ((total_bytes as f64) * 100.0 / (grand_total as f64) * 10.0).round() / 10.0
                } else {
                    0.0
                };
                let (avg_dial_ms, last_rtt_ms) = if matches!(query.dim, MetricDimension::Outbound) {
                    inner
                        .outbound_health
                        .get(&key)
                        .map(|h| (h.ewma_dial_ms.map(|v| v.round() as u32), h.last_rtt_ms))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let billing = billing_map.get(&key);
                BreakdownItem {
                    active_conns: active.get(query.dim, &key),
                    key,
                    bytes_up: c.bytes_up,
                    bytes_down: c.bytes_down,
                    total_bytes,
                    up_bps,
                    down_bps,
                    peak_up_bps,
                    peak_down_bps,
                    share_pct,
                    total_conns: c.conn_count,
                    fail_count: c.fail_count,
                    avg_dial_ms,
                    last_rtt_ms,
                    billing_bytes_up: billing.map(|b| b.bytes_up),
                    billing_bytes_down: billing.map(|b| b.bytes_down),
                    billing_reset_at: billing.map(|b| b.reset_at),
                    primary_outbound: c.primary_outbound,
                }
            })
            .collect();

        drop(inner);
        items.sort_by(|a, b| match query.sort {
            BreakdownSort::Total => b.total_bytes.cmp(&a.total_bytes),
            BreakdownSort::Speed => (b.up_bps + b.down_bps).cmp(&(a.up_bps + a.down_bps)),
            BreakdownSort::Up => b.bytes_up.cmp(&a.bytes_up),
            BreakdownSort::Down => b.bytes_down.cmp(&a.bytes_down),
            BreakdownSort::Conns => b.total_conns.cmp(&a.total_conns),
        });
        if query.limit > 0 && items.len() > query.limit {
            items.truncate(query.limit);
        }

        BreakdownResponse {
            dim: query.dim,
            range: query.range,
            outbound: outbound_filter.map(str::to_owned),
            total_bytes_up: total_up,
            total_bytes_down: total_down,
            items,
        }
    }

    /// 历史趋势查询（`metrics-history`）。
    pub fn history(&self, query: &HistoryQuery, now_ts: u64) -> HistoryResponse {
        // 先尝试刷盘确保历史曲线包含最新数据。
        let _ = self.flush_to_store(now_ts);
        let (bucket_secs, points): (u64, Vec<HistoryPoint>) = self
            .store
            .as_ref()
            .and_then(|s| {
                s.query_history(&query.scope_type, &query.scope_key, query.range, now_ts)
                    .ok()
            })
            .unwrap_or((60, Vec::new()));
        HistoryResponse {
            scope_type: query.scope_type.clone(),
            scope_key: query.scope_key.clone(),
            range: query.range,
            bucket_secs,
            points,
        }
    }

    /// 手动重置或清空监控数据（`metrics-reset`）。
    pub fn reset(
        &self,
        target: ResetTarget,
        key: Option<&str>,
        now_ts: u64,
    ) -> Result<ResetReport, String> {
        let _guard = self.flush_lock.lock().unwrap();
        {
            let mut inner = self.inner.lock().unwrap();
            match target {
                ResetTarget::ClosedConns => {
                    inner.closed_conns.clear();
                }
                ResetTarget::OutboundCounter => {
                    if let Some(ob) = key {
                        inner.pending_billing.remove(ob);
                    }
                }
                ResetTarget::History => {
                    inner.pending_minutely.clear();
                    inner.pending_hourly.clear();
                }
                ResetTarget::All => {
                    inner.host_physical = LayerTrafficSummary::default();
                    inner.proxy_total = LayerTrafficSummary::default();
                    inner.proxy_local = LayerTrafficSummary::default();
                    inner.proxy_shared = LayerTrafficSummary::default();
                    inner.easytier = LayerTrafficSummary::default();
                    inner.ring_host.clear();
                    inner.ring_proxy.clear();
                    inner.ring_easytier.clear();
                    inner.session_dims.clear();
                    inner.dim_counts.clear();
                    inner.tick_dim_deltas.clear();
                    inner.live_dim_speeds.clear();
                    inner.outbound_health.clear();
                    inner.pending_minutely.clear();
                    inner.pending_hourly.clear();
                    inner.pending_billing.clear();
                    inner.closed_conns.clear();
                }
            }
        }
        if let Some(store) = &self.store {
            store
                .reset(target, key, now_ts)
                .map_err(|e| e.to_string())?;
        }
        let db_size_bytes = self.store.as_ref().map(|s| s.db_size_bytes()).unwrap_or(0);
        Ok(ResetReport {
            target,
            key: key.map(ToOwned::to_owned),
            db_size_bytes,
        })
    }

    // ---- 内部聚合与防爆辅助 ----

    fn add_dim_conn(
        inner: &mut StateInner,
        hour_ts: u64,
        dim: MetricDimension,
        key: &str,
        outbound: &str,
        origin: TrafficOrigin,
    ) {
        let s = inner
            .session_dims
            .entry(SessionDimKey {
                dim_type: dim,
                dim_key: key.to_owned(),
                outbound: outbound.to_owned(),
                origin,
            })
            .or_insert_with(|| {
                inner.dim_counts.entry(dim).or_default().0 += 1;
                Default::default()
            });
        s.conn_count = s.conn_count.saturating_add(1);
        if s.primary_outbound.is_none() && !outbound.is_empty() {
            s.primary_outbound = Some(outbound.to_owned());
        }

        inner
            .pending_hourly
            .entry(HourlyKey {
                bucket_ts: hour_ts,
                dim_type: dim,
                dim_key: key.to_owned(),
                outbound: outbound.to_owned(),
                origin,
            })
            .or_insert_with(|| {
                inner.dim_counts.entry(dim).or_default().1 += 1;
                Default::default()
            })
            .conn_count += 1;
    }

    #[allow(clippy::too_many_arguments)]
    fn add_dim_bytes(
        inner: &mut StateInner,
        hour_ts: u64,
        dim: MetricDimension,
        key: &str,
        outbound: &str,
        origin: TrafficOrigin,
        bytes_up: u64,
        bytes_down: u64,
    ) {
        let s = inner
            .session_dims
            .entry(SessionDimKey {
                dim_type: dim,
                dim_key: key.to_owned(),
                outbound: outbound.to_owned(),
                origin,
            })
            .or_insert_with(|| {
                inner.dim_counts.entry(dim).or_default().0 += 1;
                Default::default()
            });
        s.bytes_up = s.bytes_up.saturating_add(bytes_up);
        s.bytes_down = s.bytes_down.saturating_add(bytes_down);
        if s.primary_outbound.is_none() && !outbound.is_empty() {
            s.primary_outbound = Some(outbound.to_owned());
        }

        let td = inner
            .tick_dim_deltas
            .entry((dim, key.to_owned(), outbound.to_owned()))
            .or_default();
        td.0 = td.0.saturating_add(bytes_up);
        td.1 = td.1.saturating_add(bytes_down);

        let h = inner
            .pending_hourly
            .entry(HourlyKey {
                bucket_ts: hour_ts,
                dim_type: dim,
                dim_key: key.to_owned(),
                outbound: outbound.to_owned(),
                origin,
            })
            .or_insert_with(|| {
                inner.dim_counts.entry(dim).or_default().1 += 1;
                Default::default()
            });
        h.bytes_up = h.bytes_up.saturating_add(bytes_up);
        h.bytes_down = h.bytes_down.saturating_add(bytes_down);
    }

    /// 高基数内存熔断：超过软上限时将低流量尾部 25% 合并至 `_other`，保证内存恒定有界。
    fn enforce_memory_caps(inner: &mut StateInner) {
        for (dim, cap) in DIM_CAPS {
            let Some(counts) = inner.dim_counts.get_mut(&dim) else {
                continue;
            };
            if counts.0 > cap {
                Self::evict_session_dim_if_needed(&mut inner.session_dims, dim, cap);
                counts.0 = inner
                    .session_dims
                    .keys()
                    .filter(|k| k.dim_type == dim && k.dim_key != OTHER_BUCKET_KEY)
                    .count();
            }
            if counts.1 > cap {
                Self::evict_hourly_dim_if_needed(&mut inner.pending_hourly, dim, cap);
                counts.1 = inner
                    .pending_hourly
                    .keys()
                    .filter(|k| k.dim_type == dim && k.dim_key != OTHER_BUCKET_KEY)
                    .count();
            }
        }
    }

    fn evict_session_dim_if_needed(
        map: &mut HashMap<SessionDimKey, DimCounters>,
        dim: MetricDimension,
        cap: usize,
    ) {
        let count = map.keys().filter(|k| k.dim_type == dim).count();
        if count <= cap {
            return;
        }
        let target_keep = cap * 3 / 4;
        let mut entries: Vec<(SessionDimKey, u64)> = map
            .iter()
            .filter(|(k, _)| k.dim_type == dim && k.dim_key != OTHER_BUCKET_KEY)
            .map(|(k, v)| (k.clone(), v.bytes_up.saturating_add(v.bytes_down)))
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        for (k, _) in entries.into_iter().skip(target_keep) {
            if let Some(removed) = map.remove(&k) {
                let other = map
                    .entry(SessionDimKey {
                        dim_type: dim,
                        dim_key: OTHER_BUCKET_KEY.to_owned(),
                        outbound: k.outbound,
                        origin: k.origin,
                    })
                    .or_default();
                other.bytes_up = other.bytes_up.saturating_add(removed.bytes_up);
                other.bytes_down = other.bytes_down.saturating_add(removed.bytes_down);
                other.conn_count = other.conn_count.saturating_add(removed.conn_count);
                other.fail_count = other.fail_count.saturating_add(removed.fail_count);
            }
        }
    }

    fn evict_hourly_dim_if_needed(
        map: &mut HashMap<HourlyKey, HourlyAcc>,
        dim: MetricDimension,
        cap: usize,
    ) {
        let count = map.keys().filter(|k| k.dim_type == dim).count();
        if count <= cap {
            return;
        }
        let target_keep = cap * 3 / 4;
        let mut entries: Vec<(HourlyKey, u64)> = map
            .iter()
            .filter(|(k, _)| k.dim_type == dim && k.dim_key != OTHER_BUCKET_KEY)
            .map(|(k, v)| (k.clone(), v.bytes_up.saturating_add(v.bytes_down)))
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        for (k, _) in entries.into_iter().skip(target_keep) {
            if let Some(removed) = map.remove(&k) {
                let other = map
                    .entry(HourlyKey {
                        bucket_ts: k.bucket_ts,
                        dim_type: dim,
                        dim_key: OTHER_BUCKET_KEY.to_owned(),
                        outbound: k.outbound.clone(),
                        origin: k.origin,
                    })
                    .or_default();
                other.bytes_up = other.bytes_up.saturating_add(removed.bytes_up);
                other.bytes_down = other.bytes_down.saturating_add(removed.bytes_down);
                other.conn_count = other.conn_count.saturating_add(removed.conn_count);
                other.fail_count = other.fail_count.saturating_add(removed.fail_count);
            }
        }
    }

    /// 跨整点时对刚结束小时的 Domain / RootDomain / IP 压缩为 Top-N + `_other`。
    fn compress_hour_top_n(inner: &mut StateInner, prev_hour_ts: u64, top_n: usize) {
        for dim in [
            MetricDimension::Domain,
            MetricDimension::RootDomain,
            MetricDimension::Ip,
        ] {
            let mut entries: Vec<(HourlyKey, u64)> = inner
                .pending_hourly
                .iter()
                .filter(|(k, _)| {
                    k.bucket_ts == prev_hour_ts
                        && k.dim_type == dim
                        && k.dim_key != OTHER_BUCKET_KEY
                })
                .map(|(k, v)| (k.clone(), v.bytes_up.saturating_add(v.bytes_down)))
                .collect();
            if entries.len() <= top_n {
                continue;
            }
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.1));
            for (k, _) in entries.into_iter().skip(top_n) {
                if let Some(removed) = inner.pending_hourly.remove(&k) {
                    let other = inner
                        .pending_hourly
                        .entry(HourlyKey {
                            bucket_ts: prev_hour_ts,
                            dim_type: dim,
                            dim_key: OTHER_BUCKET_KEY.to_owned(),
                            outbound: k.outbound.clone(),
                            origin: k.origin,
                        })
                        .or_default();
                    other.bytes_up = other.bytes_up.saturating_add(removed.bytes_up);
                    other.bytes_down = other.bytes_down.saturating_add(removed.bytes_down);
                    other.conn_count = other.conn_count.saturating_add(removed.conn_count);
                    other.fail_count = other.fail_count.saturating_add(removed.fail_count);
                }
            }
        }
    }
}

fn resolve_domain_and_ip(meta: &ConnDimMeta) -> (Option<String>, Option<String>) {
    let mut domain = meta
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut ip = meta.dst_ip.map(|ip| ip.to_string());

    if domain.is_none() || ip.is_none() {
        let host = extract_host_from_target(&meta.target);
        if !host.is_empty() {
            if host.parse::<IpAddr>().is_ok() {
                if ip.is_none() {
                    ip = Some(host);
                }
            } else if domain.is_none() {
                domain = Some(host);
            }
        }
    }
    (domain, ip)
}

#[inline]
fn safe_counter_delta(prev: u64, cur: u64) -> u64 {
    cur.saturating_sub(prev)
}

fn apply_layer_tick(layer: &mut LayerTrafficSummary, up: u64, down: u64) {
    layer.up_bps = up;
    layer.down_bps = down;
    layer.bytes_up = layer.bytes_up.saturating_add(up);
    layer.bytes_down = layer.bytes_down.saturating_add(down);
    layer.peak_up_bps = layer.peak_up_bps.max(up);
    layer.peak_down_bps = layer.peak_down_bps.max(down);
}

fn record_minutely(
    inner: &mut StateInner,
    min_ts: u64,
    scope_type: &str,
    scope_key: &str,
    up: u64,
    down: u64,
) {
    if up == 0 && down == 0 {
        return;
    }
    let e = inner
        .pending_minutely
        .entry((min_ts, scope_type.to_owned(), scope_key.to_owned()))
        .or_default();
    e.bytes_up = e.bytes_up.saturating_add(up);
    e.bytes_down = e.bytes_down.saturating_add(down);
    e.peak_up_bps = e.peak_up_bps.max(up);
    e.peak_down_bps = e.peak_down_bps.max(down);
}

fn update_live_speed(
    map: &mut LiveDimSpeeds,
    dim: MetricDimension,
    key: &str,
    outbound: &str,
    up: u64,
    down: u64,
    now_ts: u64,
) {
    if up == 0 && down == 0 {
        return;
    }
    let e = map
        .entry((dim, key.to_owned(), outbound.to_owned()))
        .or_default();
    e.last_active = now_ts;
    let e = &mut e.rates;
    e.0 = up;
    e.1 = down;
    e.2 = e.2.max(up);
    e.3 = e.3.max(down);
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bd(
        engine: &MetricsEngine,
        dim: MetricDimension,
        range: TimeRange,
        ob: Option<&str>,
        now: u64,
    ) -> BreakdownResponse {
        engine.breakdown(
            &BreakdownQuery {
                dim,
                range,
                origin: None,
                outbound: ob.map(str::to_owned),
                limit: 0,
                sort: BreakdownSort::Total,
            },
            now,
            &ActiveDimCounts::default(),
        )
    }

    #[test]
    fn outbound_filters_session_bytes_connections_share_and_live_speeds() {
        let engine = MetricsEngine::new(MetricsConfig::default(), None);
        let now = 1_700_000_000;
        for (ob, up, down) in [("A", 100, 20), ("B", 40, 10)] {
            let meta = ConnDimMeta {
                target: "same.example:443".into(),
                domain: Some("same.example".into()),
                process_name: Some("Browser".into()),
                outbound: Some(ob.into()),
                origin: TrafficOrigin::Local,
                ..Default::default()
            };
            engine.record_connection_opened(&meta, now);
            engine.record_connection_bytes(&meta, up, down, now);
        }
        engine.tick_1s(now, None);
        for dim in [MetricDimension::Domain, MetricDimension::Process] {
            let a = bd(&engine, dim, TimeRange::Session, Some(" A "), now);
            assert_eq!(a.outbound.as_deref(), Some("A"));
            assert_eq!((a.total_bytes_up, a.total_bytes_down), (100, 20));
            assert_eq!((a.items[0].total_conns, a.items[0].share_pct), (1, 100.0));
            assert_eq!((a.items[0].up_bps, a.items[0].down_bps), (100, 20));
            let b = bd(&engine, dim, TimeRange::Session, Some("B"), now);
            assert_eq!(
                (
                    b.items[0].bytes_up,
                    b.items[0].up_bps,
                    b.items[0].total_conns
                ),
                (40, 40, 1)
            );
            let all = bd(&engine, dim, TimeRange::Session, None, now);
            assert_eq!(all.outbound, None);
            assert_eq!((all.items[0].up_bps, all.items[0].down_bps), (140, 30));
            assert_eq!(
                (all.items[0].peak_up_bps, all.items[0].peak_down_bps),
                (100, 20)
            );
        }
        assert_eq!(
            bd(
                &engine,
                MetricDimension::Domain,
                TimeRange::Session,
                Some("  "),
                now
            )
            .outbound,
            None
        );
    }

    #[test]
    fn outbound_filter_combines_stored_and_pending_today_rows() {
        let store = Arc::new(MetricsStore::open_in_memory().unwrap());
        let engine = MetricsEngine::new(MetricsConfig::default(), Some(store));
        let now = 1_700_000_000;
        for (ob, up) in [("A", 10), ("B", 20)] {
            let meta = ConnDimMeta {
                target: "same.example:443".into(),
                domain: Some("same.example".into()),
                outbound: Some(ob.into()),
                ..Default::default()
            };
            engine.record_connection_bytes(&meta, up, 0, now);
        }
        {
            let mut inner = engine.inner.lock().unwrap();
            for (ob, up) in [("A", 3), ("B", 4)] {
                inner
                    .pending_hourly
                    .entry(HourlyKey {
                        bucket_ts: align_hour(now),
                        dim_type: MetricDimension::Outbound,
                        dim_key: ob.into(),
                        outbound: String::new(),
                        origin: TrafficOrigin::Local,
                    })
                    .or_default()
                    .bytes_up = up;
            }
        }
        engine.flush_to_store(now).unwrap();
        let meta = ConnDimMeta {
            target: "same.example:443".into(),
            domain: Some("same.example".into()),
            outbound: Some("A".into()),
            ..Default::default()
        };
        engine.record_connection_bytes(&meta, 5, 0, now);
        assert_eq!(
            bd(
                &engine,
                MetricDimension::Domain,
                TimeRange::Today,
                Some("A"),
                now
            )
            .total_bytes_up,
            15
        );
        assert_eq!(
            bd(
                &engine,
                MetricDimension::Domain,
                TimeRange::Today,
                Some("B"),
                now
            )
            .total_bytes_up,
            20
        );
        {
            let mut inner = engine.inner.lock().unwrap();
            for (ob, up) in [("A", 7), ("B", 9)] {
                inner
                    .pending_hourly
                    .entry(HourlyKey {
                        bucket_ts: align_hour(now),
                        dim_type: MetricDimension::Outbound,
                        dim_key: ob.into(),
                        outbound: String::new(),
                        origin: TrafficOrigin::Local,
                    })
                    .or_default()
                    .bytes_up = up;
            }
        }
        assert_eq!(
            bd(
                &engine,
                MetricDimension::Outbound,
                TimeRange::Today,
                Some("A"),
                now
            )
            .total_bytes_up,
            10
        );
        assert_eq!(
            bd(
                &engine,
                MetricDimension::Outbound,
                TimeRange::Today,
                Some("B"),
                now
            )
            .total_bytes_up,
            13
        );
    }

    #[test]
    fn all_other_bucket_compactions_preserve_outbound_and_flush() {
        let store = Arc::new(MetricsStore::open_in_memory().unwrap());
        let engine = MetricsEngine::new(MetricsConfig::default(), Some(store));
        let now = 1_700_000_000;
        let hour = align_hour(now);
        let mut inner = engine.inner.lock().unwrap();
        for ob in ["A", "B"] {
            for i in 0..3 {
                let key = format!("{ob}-{i}");
                inner.session_dims.insert(
                    SessionDimKey {
                        dim_type: MetricDimension::Domain,
                        dim_key: key.clone(),
                        outbound: ob.into(),
                        origin: TrafficOrigin::Local,
                    },
                    DimCounters {
                        bytes_up: 1,
                        ..Default::default()
                    },
                );
                inner.pending_hourly.insert(
                    HourlyKey {
                        bucket_ts: hour,
                        dim_type: MetricDimension::Domain,
                        dim_key: key,
                        outbound: ob.into(),
                        origin: TrafficOrigin::Local,
                    },
                    HourlyAcc {
                        bytes_up: 1,
                        ..Default::default()
                    },
                );
            }
        }
        MetricsEngine::evict_session_dim_if_needed(
            &mut inner.session_dims,
            MetricDimension::Domain,
            2,
        );
        MetricsEngine::evict_hourly_dim_if_needed(
            &mut inner.pending_hourly,
            MetricDimension::Domain,
            2,
        );
        for ob in ["A", "B"] {
            assert!(inner
                .session_dims
                .keys()
                .any(|k| k.dim_key == OTHER_BUCKET_KEY && k.outbound == ob));
            assert!(inner
                .pending_hourly
                .keys()
                .any(|k| k.dim_key == OTHER_BUCKET_KEY && k.outbound == ob));
        }
        // Separate keys force the cross-hour Top-N path as well.
        for ob in ["A", "B"] {
            inner.pending_hourly.insert(
                HourlyKey {
                    bucket_ts: hour,
                    dim_type: MetricDimension::Ip,
                    dim_key: ob.into(),
                    outbound: ob.into(),
                    origin: TrafficOrigin::Local,
                },
                HourlyAcc {
                    bytes_up: 2,
                    ..Default::default()
                },
            );
        }
        MetricsEngine::compress_hour_top_n(&mut inner, hour, 0);
        for ob in ["A", "B"] {
            assert!(inner
                .pending_hourly
                .keys()
                .any(|k| k.dim_type == MetricDimension::Ip
                    && k.dim_key == OTHER_BUCKET_KEY
                    && k.outbound == ob));
        }
        drop(inner);
        engine.flush_to_store(now).unwrap();
        for ob in ["A", "B"] {
            assert!(
                bd(
                    &engine,
                    MetricDimension::Domain,
                    TimeRange::Today,
                    Some(ob),
                    now
                )
                .total_bytes_up
                    > 0
            );
            assert_eq!(
                bd(
                    &engine,
                    MetricDimension::Ip,
                    TimeRange::Today,
                    Some(ob),
                    now
                )
                .total_bytes_up,
                2
            );
        }
    }

    #[test]
    fn tick_computes_speeds_and_protects_counter_reset() {
        let engine = MetricsEngine::new(MetricsConfig::default(), None);
        let t0 = 1_700_000_000;

        // First sample establishes baseline -> 0 delta.
        engine.tick_1s(
            t0,
            Some(LayeredInterfaceBytes {
                physical_rx: 10_000,
                physical_tx: 5_000,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 1_000,
                easytier_tun_tx: 500,
            }),
        );
        let ov0 = engine.overview(t0, 60, 0);
        assert_eq!(ov0.host_physical.down_bps, 0);

        // Second sample computes positive delta.
        let handle = engine.handle_for(
            ConnTraffic::new(),
            Some("OpenClash"),
            Some("ai"),
            TrafficOrigin::Local,
        );
        handle.add_up(1_500);
        handle.add_down(8_000);

        engine.tick_1s(
            t0 + 1,
            Some(LayeredInterfaceBytes {
                physical_rx: 20_000,
                physical_tx: 8_000,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 2_500,
                easytier_tun_tx: 1_000,
            }),
        );
        let ov1 = engine.overview(t0 + 1, 60, 1);
        assert_eq!(ov1.host_physical.down_bps, 10_000);
        assert_eq!(ov1.host_physical.up_bps, 3_000);
        assert_eq!(ov1.proxy_total.up_bps, 1_500);
        assert_eq!(ov1.proxy_total.down_bps, 8_000);
        assert_eq!(ov1.easytier.down_bps, 1_500);

        // Counter reset (new < prev) should produce 0 delta, never underflow.
        engine.tick_1s(
            t0 + 2,
            Some(LayeredInterfaceBytes {
                physical_rx: 100,
                physical_tx: 50,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 10,
                easytier_tun_tx: 5,
            }),
        );
        let ov2 = engine.overview(t0 + 2, 60, 1);
        assert_eq!(ov2.host_physical.down_bps, 0);
        assert_eq!(ov2.host_physical.bytes_down, 10_000);
    }

    #[test]
    fn live_speeds_are_bounded_zeroed_and_expired() {
        let engine = MetricsEngine::new(MetricsConfig::default(), None);
        let now = now_unix_secs();
        let metas: Vec<_> = (0..DOMAIN_MEM_CAP * 2)
            .map(|i| ConnDimMeta {
                domain: Some(format!("{i}.example.org")),
                ..Default::default()
            })
            .collect();
        engine.record_connection_batch(metas.iter().map(|m| (m, 1, 2)), now);
        engine.tick_1s(now, None);
        let count = || {
            engine
                .inner
                .lock()
                .unwrap()
                .live_dim_speeds
                .keys()
                .filter(|k| k.0 == MetricDimension::Domain)
                .count()
        };
        assert_eq!(count(), DOMAIN_MEM_CAP);
        engine.tick_1s(now + 1, None);
        assert!(engine
            .inner
            .lock()
            .unwrap()
            .live_dim_speeds
            .values()
            .all(|v| v.rates.0 == 0 && v.rates.1 == 0 && v.rates.2 > 0));
        engine.tick_1s(now + LIVE_IDLE_SECS, None);
        assert_eq!(count(), 0);
    }

    #[test]
    fn memory_only_keeps_billing_and_recent_hours_without_minute_rows() {
        let engine = MetricsEngine::new(MetricsConfig::default(), None);
        let start = super::super::store::align_day(now_unix_secs());
        let meta = ConnDimMeta {
            outbound: Some("line".into()),
            scene: Some("scene".into()),
            ..Default::default()
        };
        let handle = engine.handle_for(
            ConnTraffic::new(),
            Some("line"),
            Some("scene"),
            TrafficOrigin::Local,
        );
        for i in 0..(24 * 40) {
            let now = start + i * 3600;
            engine.record_connection_opened(&meta, now);
            handle.add_up(1);
            engine.tick_1s(now, None);
        }
        let inner = engine.inner.lock().unwrap();
        assert!(inner.pending_minutely.is_empty());
        assert!(inner.pending_hourly.len() <= 2 * (30 * 24 + 1));
        assert_eq!(inner.pending_billing["line"], (960, 0));
        drop(inner);
        let today = bd(
            &engine,
            MetricDimension::Outbound,
            TimeRange::Today,
            None,
            start + 959 * 3600,
        );
        assert_eq!(today.total_bytes_up, 24);
        assert_eq!(today.items[0].billing_bytes_up, Some(960));
    }

    #[test]
    fn failed_transaction_merges_concurrent_samples_and_serializes_reset() {
        use std::time::{Duration, Instant};
        for reset in [false, true] {
            let store = Arc::new(MetricsStore::open_in_memory().unwrap());
            let engine = Arc::new(MetricsEngine::new(
                MetricsConfig::default(),
                Some(store.clone()),
            ));
            let now = align_minute(now_unix_secs());
            let meta = ConnDimMeta {
                outbound: Some("A".into()),
                ..Default::default()
            };
            let handle =
                engine.handle_for(ConnTraffic::new(), Some("A"), None, TrafficOrigin::Local);
            engine.record_connection_opened(&meta, now);
            handle.add_up(10);
            handle.add_down(2);
            engine.tick_1s(now, None);
            // Block after draining, then fail the final statement of the SQLite transaction.
            let conn = store.test_connection();
            conn.execute_batch(
                "CREATE TRIGGER fail_bill BEFORE INSERT ON outbound_billing_counters
                BEGIN SELECT RAISE(ABORT, 'test rollback'); END;",
            )
            .unwrap();
            std::thread::scope(|scope| {
                let flush = scope.spawn(|| engine.flush_to_store(now));
                let start = Instant::now();
                while !engine.inner.lock().unwrap().pending_billing.is_empty() {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    std::thread::yield_now();
                }
                assert!(engine.flush_lock.try_lock().is_err());
                engine.record_connection_opened(&meta, now);
                handle.add_up(4);
                handle.add_down(6);
                engine.tick_1s(now + 1, None);
                let concurrent =
                    reset.then(|| scope.spawn(|| engine.reset(ResetTarget::All, None, now)));
                drop(conn);
                assert!(flush.join().unwrap().is_err());
                if let Some(task) = concurrent {
                    task.join().unwrap().unwrap();
                }
            });
            let inner = engine.inner.lock().unwrap();
            if reset {
                assert!(
                    inner.pending_billing.is_empty()
                        && inner.pending_hourly.is_empty()
                        && inner.pending_minutely.is_empty()
                );
            } else {
                assert_eq!(inner.pending_billing["A"], (14, 8));
                let m = &inner.pending_minutely[&(now, "outbound".into(), "A".into())];
                assert_eq!(
                    (
                        m.bytes_up,
                        m.bytes_down,
                        m.peak_up_bps,
                        m.peak_down_bps,
                        m.conn_count
                    ),
                    (14, 8, 10, 6, 2)
                );
                let h = inner.pending_hourly.values().next().unwrap();
                assert_eq!((h.bytes_up, h.bytes_down, h.conn_count), (14, 8, 2));
            }
            drop(inner);
            store
                .test_connection()
                .execute_batch("DROP TRIGGER fail_bill")
                .unwrap();
            engine.flush_to_store(now).unwrap();
            let billing = store.load_billing_counters().unwrap();
            if reset {
                assert!(billing.is_empty());
            } else {
                assert_eq!(billing["A"].bytes_up, 14);
            }
        }
    }

    #[test]
    fn high_cardinality_domains_are_capped_into_other_bucket() {
        let store = Arc::new(MetricsStore::open_in_memory().unwrap());
        let engine = MetricsEngine::new(MetricsConfig::default(), Some(store));
        let now = 1_700_000_000;

        // Simulate 5,000 random domains (far above DOMAIN_MEM_CAP = 2,000).
        for i in 0..5_000u64 {
            let meta = ConnDimMeta {
                target: format!("sub-{i}.rand-{i}.example.net:443"),
                domain: Some(format!("sub-{i}.rand-{i}.example.net")),
                outbound: Some("DIRECT".into()),
                origin: TrafficOrigin::Local,
                ..Default::default()
            };
            engine.record_connection_bytes(&meta, 100, 1_000 + i, now);
        }

        let bd = engine.breakdown(
            &BreakdownQuery {
                dim: MetricDimension::Domain,
                range: TimeRange::Session,
                origin: None,
                outbound: None,
                limit: 0,
                sort: BreakdownSort::Total,
            },
            now,
            &ActiveDimCounts::default(),
        );
        // Must remain strictly bounded under DOMAIN_MEM_CAP + 1 (_other).
        assert!(bd.items.len() <= DOMAIN_MEM_CAP + 1);
        assert!(
            bd.items.iter().any(|item| item.key == OTHER_BUCKET_KEY),
            "tail domains must be folded into _other"
        );
        // Total bytes must be conserved (zero traffic lost during eviction).
        let expected_up = 5_000 * 100;
        assert_eq!(bd.total_bytes_up, expected_up);
    }

    #[test]
    fn closed_connections_ring_enforces_limit_and_returns_newest_first() {
        let cfg = MetricsConfig {
            closed_conns_limit: 3,
            ..Default::default()
        };
        let engine = MetricsEngine::new(cfg, None);
        for id in 1..=5 {
            engine.record_closed_connection(ClosedConnectionRecord {
                id,
                protocol: "tcp".into(),
                target: format!("h{id}.com:443"),
                domain: Some(format!("h{id}.com")),
                dst_ip: None,
                scene: None,
                outbound: Some("DIRECT".into()),
                peer: None,
                process_name: None,
                rule: None,
                origin: TrafficOrigin::Local,
                opened_millis: id * 1000,
                closed_millis: id * 1000 + 500,
                bytes_up: 10,
                bytes_down: 20,
                dial_latency_ms: Some(12),
                close_reason: None,
            });
        }
        let closed = engine.closed_connections(10);
        let ids: Vec<u64> = closed.iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![5, 4, 3]);
    }
}
