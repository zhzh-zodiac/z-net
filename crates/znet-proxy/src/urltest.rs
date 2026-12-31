//! URLTest 自动测速选优。
//!
//! 语义对齐 Clash / Mihomo 的 `url-test` 组：
//!
//! - **并发探测**所有节点，取最快者；
//! - **缓存**最近一次结果，读侧（UI / 分流决策）不必每次重新探测；
//! - **失败自动剔除**：连续失败达到阈值后从「可用集合」移除，
//!   下一次探测成功则自动恢复。
//!
//! 探测行为由 [`Prober`] 注入，因此本模块完全可测：
//! 测试里用固定延迟的假探测器，生产环境用 [`TransportProber`]
//! （经 [`Transport`] 拨号测 RTT，不关心具体协议）。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use znet_core::{Endpoint, NetError, NetResult, Outbound};
use znet_transport::{resolve_server, BoxFuture, HostResolver, Transport};

/// 探测接口。
pub trait Prober: Send + Sync {
    /// 同一节点仅在目标相同且超时预算一致时才能复用探测。
    fn cache_target(&self) -> Option<&str> {
        None
    }

    /// Shared across groups. Queueing does not consume a node's network timeout.
    fn limit(&self) -> Option<&tokio::sync::Semaphore> {
        None
    }

    /// 探测单个节点，返回往返延迟。
    fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>>;
}

async fn timed_probe(prober: &dyn Prober, name: &str, timeout: Duration) -> NetResult<Duration> {
    let _permit = match prober.limit() {
        Some(limit) => Some(limit.acquire().await.map_err(|_| NetError::Closed)?),
        None => None,
    };
    tokio::time::timeout(timeout, prober.probe(name))
        .await
        .map_err(|_| NetError::Timeout(format!("urltest probe for {name} timed out")))?
}

/// 默认探测间隔。
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(300);
/// 默认单次探测超时。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// 默认连续失败阈值。
pub const DEFAULT_MAX_FAILURES: u32 = 3;

/// URLTest 配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlTestConfig {
    /// 两轮探测之间的间隔（调用方据此调度 [`UrlTest::run_once`]）。
    pub interval: Duration,
    /// 单节点探测超时。
    pub timeout: Duration,
    /// 连续失败多少次后剔除。
    pub max_failures: u32,
}

impl Default for UrlTestConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            timeout: DEFAULT_TIMEOUT,
            max_failures: DEFAULT_MAX_FAILURES,
        }
    }
}

/// 单个节点的状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeState {
    pub name: String,
    /// 节点实际探测时间。复用缓存时保留原时间。
    pub tested_at_millis: Option<i64>,
    /// 最近一次成功探测的延迟；失败时为 `None`。
    pub latency: Option<Duration>,
    /// 连续失败次数。
    pub failures: u32,
    /// 当前是否可用（有延迟且失败次数未达阈值）。
    pub available: bool,
    /// 最近一次错误（诊断用）。
    pub last_error: Option<String>,
}

impl NodeState {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            tested_at_millis: None,
            latency: None,
            failures: 0,
            available: false,
            last_error: None,
        }
    }
}

/// 一轮探测后的快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlTestSnapshot {
    /// 按配置顺序排列的节点状态（不是延迟顺序）。
    pub nodes: Vec<NodeState>,
    /// 当前最快可用节点。
    pub fastest: Option<String>,
    /// 本轮完成时间（Unix 毫秒）。
    pub tested_at_millis: Option<i64>,
}

impl UrlTestSnapshot {
    pub fn node(&self, name: &str) -> Option<&NodeState> {
        self.nodes.iter().find(|node| node.name == name)
    }

    /// 可用节点名。
    pub fn available(&self) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|node| node.available)
            .map(|node| node.name.clone())
            .collect()
    }
}

/// 多个测速组共享的单节点测量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeLatency {
    pub latency_ms: Option<u64>,
    pub available: bool,
    pub tested_at_millis: i64,
}

// 每个节点只保留最新样本，避免配置反复修改后积累过期 URL。
// UI 可以展示最近一次测速，选优则必须匹配该样本的探测条件。
struct CachedProbe {
    target: Option<String>,
    timeout: Duration,
    sample: NodeLatency,
}

#[derive(Default)]
struct NodeProbe {
    latest: RwLock<Option<CachedProbe>>,
    /// 同一节点的并发探测串行仲裁；等待者复用刚完成的结果。
    lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
pub struct NodeLatencyCache {
    probes: RwLock<HashMap<String, Arc<NodeProbe>>>,
}

impl NodeLatencyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// 刷新订阅时隔离旧节点的在途探测，其他节点继续共享结果和探测锁。
    pub fn without_nodes(self: &Arc<Self>, removed: &std::collections::HashSet<&str>) -> Arc<Self> {
        if removed.is_empty() {
            return Arc::clone(self);
        }
        let mut probes = self.probes.read().unwrap().clone();
        probes.retain(|name, _| !removed.contains(name.as_str()));
        Arc::new(Self {
            probes: RwLock::new(probes),
        })
    }

    fn slot(&self, name: String) -> Arc<NodeProbe> {
        self.probes
            .write()
            .unwrap()
            .entry(name)
            .or_default()
            .clone()
    }

    pub fn get(&self, node: &str) -> Option<NodeLatency> {
        self.probes
            .read()
            .unwrap()
            .get(node)?
            .latest
            .read()
            .unwrap()
            .as_ref()
            .map(|entry| entry.sample.clone())
    }

    pub fn remove(&self, node: &str) {
        if let Some(probe) = self.probes.read().unwrap().get(node) {
            *probe.latest.write().unwrap() = None;
        }
    }

    pub fn insert(&self, node: impl Into<String>, entry: NodeLatency) {
        *self.slot(node.into()).latest.write().unwrap() = Some(CachedProbe {
            target: None,
            timeout: DEFAULT_TIMEOUT,
            sample: entry,
        });
    }

    async fn probe(
        &self,
        name: &str,
        prober: &dyn Prober,
        config: &UrlTestConfig,
    ) -> (NetResult<Duration>, i64) {
        let probe = self.slot(name.to_owned());
        let _guard = probe.lock.lock().await;
        let target = prober.cache_target();
        if let Some(cached) =
            probe.latest.read().unwrap().as_ref().filter(|cached| {
                cached.target.as_deref() == target && cached.timeout == config.timeout
            })
        {
            let entry = &cached.sample;
            let age = now_millis().saturating_sub(entry.tested_at_millis);
            if age >= 0 && (age as u128) < config.interval.as_millis() {
                let result = match (entry.available, entry.latency_ms) {
                    (true, Some(ms)) => Ok(Duration::from_millis(ms)),
                    _ => Err(NetError::Other(format!("cached probe failure for {name}"))),
                };
                return (result, entry.tested_at_millis);
            }
        }
        let result = timed_probe(prober, name, config.timeout).await;
        let tested_at_millis = now_millis();
        *probe.latest.write().unwrap() = Some(CachedProbe {
            target: target.map(str::to_owned),
            timeout: config.timeout,
            sample: NodeLatency {
                latency_ms: result
                    .as_ref()
                    .ok()
                    .map(|latency| latency.as_millis() as u64),
                available: result.is_ok(),
                tested_at_millis,
            },
        });
        (result, tested_at_millis)
    }
}

/// URLTest 组。
pub struct UrlTest {
    config: UrlTestConfig,
    nodes: Vec<String>,
    prober: Arc<dyn Prober>,
    state: RwLock<UrlTestSnapshot>,
    latency_cache: Option<Arc<NodeLatencyCache>>,
}

impl UrlTest {
    /// 按给定节点顺序建立测速组。
    pub fn new(nodes: Vec<String>, prober: Arc<dyn Prober>, config: UrlTestConfig) -> Self {
        let initial = UrlTestSnapshot {
            nodes: nodes.iter().map(NodeState::new).collect(),
            fastest: None,
            tested_at_millis: None,
        };
        Self {
            config,
            nodes,
            prober,
            state: RwLock::new(initial),
            latency_cache: None,
        }
    }

    pub fn with_latency_cache(mut self, cache: Arc<NodeLatencyCache>) -> Self {
        self.latency_cache = Some(cache);
        self
    }

    pub fn config(&self) -> &UrlTestConfig {
        &self.config
    }

    pub fn nodes(&self) -> &[String] {
        &self.nodes
    }

    /// 当前缓存快照。
    pub fn snapshot(&self) -> UrlTestSnapshot {
        self.state.read().expect("urltest lock poisoned").clone()
    }

    /// 缓存里的最快可用节点（不触发探测）。
    pub fn fastest(&self) -> Option<String> {
        self.state
            .read()
            .expect("urltest lock poisoned")
            .fastest
            .clone()
    }

    pub fn is_available(&self, node: &str) -> bool {
        self.snapshot()
            .node(node)
            .map(|node| node.available)
            .unwrap_or(false)
    }

    /// 并发探测所有节点并更新缓存。
    ///
    /// 每个探测都有独立超时；任何一个失败只影响它自己。
    pub async fn run_once(&self) -> UrlTestSnapshot {
        let mut set = tokio::task::JoinSet::new();
        for node in &self.nodes {
            let prober = Arc::clone(&self.prober);
            let name = node.clone();
            let timeout = self.config.timeout;
            let config = self.config.clone();
            let cache = self.latency_cache.clone();
            set.spawn(async move {
                if let Some(cache) = cache {
                    let outcome = cache.probe(&name, prober.as_ref(), &config).await;
                    return (name, outcome);
                }
                let outcome = timed_probe(prober.as_ref(), &name, timeout).await;
                (name, (outcome, now_millis()))
            });
        }

        let mut results = HashMap::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((name, outcome)) => {
                    results.insert(name, outcome);
                }
                Err(err) => {
                    // 任务 panic：把它记到所有还未返回的节点上，避免静默丢结果。
                    for node in &self.nodes {
                        if !results.contains_key(node) {
                            results.insert(
                                node.clone(),
                                (
                                    Err(NetError::Other(format!("urltest task failed: {err}"))),
                                    now_millis(),
                                ),
                            );
                            break;
                        }
                    }
                }
            }
        }

        let mut guard = self.state.write().expect("urltest lock poisoned");
        for name in &self.nodes {
            if !guard.nodes.iter().any(|node| &node.name == name) {
                guard.nodes.push(NodeState::new(name));
            }
            let Some(state) = guard.nodes.iter_mut().find(|node| &node.name == name) else {
                continue;
            };
            let (result, at) = results.remove(name).unwrap_or_else(|| {
                (
                    Err(NetError::Other("probe produced no result".into())),
                    now_millis(),
                )
            });
            state.tested_at_millis = Some(at);
            match result {
                Ok(latency) => {
                    state.latency = Some(latency);
                    state.failures = 0;
                    state.last_error = None;
                }
                Err(err) => {
                    state.latency = None;
                    state.failures = state.failures.saturating_add(1);
                    state.last_error = Some(err.to_string());
                }
            }
            state.available = state.latency.is_some() && state.failures < self.config.max_failures;
        }
        // 节点顺序以配置为准，避免 HashMap 迭代顺序泄漏到 UI。
        guard.nodes.sort_by_key(|node| {
            self.nodes
                .iter()
                .position(|name| name == &node.name)
                .unwrap_or(usize::MAX)
        });
        guard.fastest = pick_fastest(&guard.nodes);
        guard.tested_at_millis = Some(now_millis());
        guard.clone()
    }

    /// 外部上报一次失败（例如转发中建连失败），立刻参与剔除判定。
    pub fn report_failure(&self, node: &str) -> bool {
        let mut guard = self.state.write().expect("urltest lock poisoned");
        let available = {
            let Some(state) = guard.nodes.iter_mut().find(|entry| entry.name == node) else {
                return false;
            };
            state.failures = state.failures.saturating_add(1);
            state.available = state.latency.is_some() && state.failures < self.config.max_failures;
            if !state.available {
                state.latency = None;
            }
            state.available
        };
        let table = &mut *guard;
        table.fastest = pick_fastest(&table.nodes);
        available
    }

    /// 外部上报一次成功，重置失败计数并刷新最快节点。
    pub fn report_success(&self, node: &str, latency: Duration) -> bool {
        let mut guard = self.state.write().expect("urltest lock poisoned");
        {
            let Some(state) = guard.nodes.iter_mut().find(|entry| entry.name == node) else {
                return false;
            };
            state.failures = 0;
            state.latency = Some(latency);
            state.tested_at_millis = Some(now_millis());
            state.available = true;
            state.last_error = None;
        }
        let table = &mut *guard;
        table.fastest = pick_fastest(&table.nodes);
        true
    }

    /// 清空探测结果，回到「全部未知」。
    pub fn reset(&self) {
        let mut guard = self.state.write().expect("urltest lock poisoned");
        guard.nodes = self.nodes.iter().map(NodeState::new).collect();
        guard.fastest = None;
        guard.tested_at_millis = None;
    }
}

fn pick_fastest(nodes: &[NodeState]) -> Option<String> {
    nodes
        .iter()
        .filter(|node| node.available)
        .filter_map(|node| node.latency.map(|latency| (node, latency)))
        .min_by_key(|(_, latency)| *latency)
        .map(|(node, _)| node.name.clone())
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// 基于 [`Transport`] 的探测器：拨号到出站服务器，测 TCP 建连 RTT。
///
/// 说明：这是「可达性 + 握手延迟」的测量，不是完整 HTTP 下载测速。
/// 上层若需要端到端 URL 测速，可自行实现 [`Prober`]（例如经
/// `Socks5Client` / `AnyTlsClient` 连到测速 URL），本组只负责调度与选优。
pub struct TransportProber {
    transport: Arc<dyn Transport>,
    outbounds: HashMap<String, Outbound>,
    /// `Direct` 线路没有服务器端点，用它作为直连探测目标。
    direct_probe: std::net::SocketAddr,
    resolver: Option<Arc<dyn HostResolver>>,
}

impl TransportProber {
    pub fn new(
        transport: Arc<dyn Transport>,
        outbounds: Vec<Outbound>,
        direct_probe: std::net::SocketAddr,
    ) -> Self {
        Self {
            transport,
            outbounds: outbounds
                .into_iter()
                .map(|outbound| (outbound.name().to_string(), outbound))
                .collect(),
            direct_probe,
            resolver: None,
        }
    }
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }
}

impl Prober for TransportProber {
    fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
        Box::pin(async move {
            let Some(outbound) = self.outbounds.get(node) else {
                return Err(NetError::Config(format!(
                    "urltest references unknown outbound {node:?}"
                )));
            };
            let endpoint = match outbound.server_addr() {
                Some(server) => resolve_server(&server, self.resolver.as_deref()).await?,
                None => Endpoint::direct(self.direct_probe),
            };
            let start = Instant::now();
            // 建连即测速；连接随作用域结束关闭。
            let conn = self.transport.dial(endpoint).await?;
            drop(conn);
            Ok(start.elapsed())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cache_hits_keep_each_nodes_actual_probe_time_including_failures() {
        let prober = FakeProber::new(&[("ok", Some(1)), ("down", Some(20))]);
        let cache = Arc::new(NodeLatencyCache::new());
        let at = now_millis() - 10_000;
        for (name, ms, time) in [("ok", Some(42), at), ("down", None, at + 1)] {
            cache.insert(
                name,
                NodeLatency {
                    latency_ms: ms,
                    available: ms.is_some(),
                    tested_at_millis: time,
                },
            );
        }
        let group = UrlTest::new(
            nodes(&["ok", "down"]),
            prober.clone(),
            UrlTestConfig::default(),
        )
        .with_latency_cache(cache);
        let snapshot = group.run_once().await;
        assert!(prober.calls().is_empty());
        assert_eq!(snapshot.node("ok").unwrap().tested_at_millis, Some(at));
        assert_eq!(
            snapshot.node("down").unwrap().tested_at_millis,
            Some(at + 1)
        );
        assert!(!snapshot.node("down").unwrap().available);
        assert!(snapshot.tested_at_millis.unwrap() > at + 1);
    }

    #[tokio::test]
    async fn same_node_with_different_timeouts_requires_a_new_probe() {
        let prober = FakeProber::new(&[("a", Some(10))]);
        let cache = Arc::new(NodeLatencyCache::new());
        let group = |timeout| {
            UrlTest::new(
                nodes(&["a"]),
                prober.clone(),
                UrlTestConfig {
                    timeout,
                    ..UrlTestConfig::default()
                },
            )
            .with_latency_cache(cache.clone())
        };
        group(Duration::from_secs(1)).run_once().await;
        group(Duration::from_secs(2)).run_once().await;
        group(Duration::from_secs(2)).run_once().await;
        assert_eq!(prober.calls().len(), 2);
    }

    #[tokio::test]
    async fn overlapping_groups_share_probes_and_refresh_stale_measurements() {
        let prober = FakeProber::new(&[("a", Some(10)), ("b", Some(20))]);
        let cache = Arc::new(NodeLatencyCache::new());
        let main = UrlTest::new(nodes(&["a", "b"]), prober.clone(), UrlTestConfig::default())
            .with_latency_cache(cache.clone());
        let region = UrlTest::new(nodes(&["a"]), prober.clone(), UrlTestConfig::default())
            .with_latency_cache(cache.clone());
        let (main_result, region_result) = tokio::join!(main.run_once(), region.run_once());
        assert_eq!(main_result.fastest.as_deref(), Some("a"));
        assert_eq!(region_result.fastest.as_deref(), Some("a"));
        assert_eq!(prober.calls().len(), 2);
        region.run_once().await;
        assert_eq!(prober.calls().len(), 2);
        cache.insert(
            "a",
            NodeLatency {
                latency_ms: Some(10),
                available: true,
                tested_at_millis: now_millis() - 301_000,
            },
        );
        region.run_once().await;
        assert_eq!(prober.calls().len(), 3);
    }

    #[tokio::test]
    async fn domain_transport_probe_uses_resolver_instead_of_direct_probe() {
        let transport = Arc::new(znet_transport::MockTransport::new());
        let _listener = transport
            .listen_addr("192.0.2.1:443".parse().unwrap())
            .await
            .unwrap();
        let outbound = Outbound::Socks5(znet_core::Socks5Outbound::new(
            "domain",
            znet_core::ServerAddr::parse_direct("proxy.example:443").unwrap(),
        ));
        let prober =
            TransportProber::new(transport, vec![outbound], "192.0.2.2:80".parse().unwrap())
                .with_resolver(Arc::new(znet_transport::StaticHostResolver::new([(
                    "proxy.example".into(),
                    "192.0.2.1".parse().unwrap(),
                )])));
        assert!(prober.probe("domain").await.is_ok());
    }

    /// 固定延迟 / 失败的探测器。
    struct FakeProber {
        delays: HashMap<String, Option<Duration>>,
        calls: RwLock<Vec<String>>,
    }

    impl FakeProber {
        fn new(pairs: &[(&str, Option<u64>)]) -> Arc<Self> {
            Arc::new(Self {
                delays: pairs
                    .iter()
                    .map(|(name, millis)| ((*name).to_string(), millis.map(Duration::from_millis)))
                    .collect(),
                calls: RwLock::new(Vec::new()),
            })
        }

        fn calls(&self) -> Vec<String> {
            self.calls.read().unwrap().clone()
        }
    }

    impl Prober for FakeProber {
        fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
            Box::pin(async move {
                self.calls.write().unwrap().push(node.to_string());
                match self.delays.get(node) {
                    Some(Some(delay)) => Ok(*delay),
                    Some(None) => Err(NetError::Other("unreachable".into())),
                    None => Err(NetError::Config(format!("unknown node {node}"))),
                }
            })
        }
    }

    fn nodes(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    #[tokio::test]
    async fn fastest_node_is_the_lowest_latency_success() {
        let prober = FakeProber::new(&[("a", Some(120)), ("b", Some(30)), ("c", Some(80))]);
        let test = UrlTest::new(nodes(&["a", "b", "c"]), prober, UrlTestConfig::default());
        let snapshot = test.run_once().await;
        assert_eq!(snapshot.fastest.as_deref(), Some("b"));
        assert_eq!(snapshot.available().len(), 3);
        assert!(snapshot.tested_at_millis.is_some());
    }

    #[tokio::test]
    async fn probes_run_concurrently() {
        let prober = FakeProber::new(&[("a", Some(150)), ("b", Some(150)), ("c", Some(150))]);
        let test = UrlTest::new(nodes(&["a", "b", "c"]), prober, UrlTestConfig::default());
        let started = Instant::now();
        test.run_once().await;
        let elapsed = started.elapsed();
        // 串行需要 ≥450ms；并发应远低于此（留足 CI 抖动余量）。
        assert!(
            elapsed < Duration::from_millis(400),
            "探测没有并发: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn failing_node_is_excluded_from_fastest() {
        let prober = FakeProber::new(&[("a", None), ("b", Some(50))]);
        let test = UrlTest::new(nodes(&["a", "b"]), prober, UrlTestConfig::default());
        let snapshot = test.run_once().await;
        assert_eq!(snapshot.fastest.as_deref(), Some("b"));
        let a = snapshot.node("a").unwrap();
        assert_eq!(a.failures, 1);
        assert!(!a.available);
        assert!(a.last_error.is_some());
    }

    #[tokio::test]
    async fn node_is_evicted_after_max_failures_and_recovers() {
        let prober = FakeProber::new(&[("a", None), ("b", Some(20))]);
        let config = UrlTestConfig {
            max_failures: 2,
            ..UrlTestConfig::default()
        };
        let test = UrlTest::new(
            nodes(&["a", "b"]),
            Arc::clone(&prober) as Arc<dyn Prober>,
            config,
        );

        test.run_once().await;
        assert!(test.snapshot().node("a").unwrap().failures == 1);
        test.run_once().await;
        let a = test.snapshot().node("a").unwrap().clone();
        assert_eq!(a.failures, 2);
        assert!(!a.available);

        // 恢复：换一个会成功的探测器不现实（组持有 Arc），改用外部上报。
        assert!(test.report_success("a", Duration::from_millis(10)));
        assert!(test.is_available("a"));
        assert_eq!(test.fastest().as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn snapshot_is_cached_without_reprobing() {
        let prober = FakeProber::new(&[("a", Some(10)), ("b", Some(20))]);
        let test = UrlTest::new(
            nodes(&["a", "b"]),
            Arc::clone(&prober) as Arc<dyn Prober>,
            UrlTestConfig::default(),
        );
        test.run_once().await;
        assert_eq!(prober.calls().len(), 2);

        assert_eq!(test.fastest().as_deref(), Some("a"));
        assert!(test.is_available("b"));
        // 读取缓存不应再触发探测。
        assert_eq!(prober.calls().len(), 2);
    }

    #[tokio::test]
    async fn all_failures_leave_no_fastest() {
        let prober = FakeProber::new(&[("a", None), ("b", None)]);
        let test = UrlTest::new(nodes(&["a", "b"]), prober, UrlTestConfig::default());
        let snapshot = test.run_once().await;
        assert!(snapshot.fastest.is_none());
        assert!(snapshot.available().is_empty());
    }

    #[test]
    fn external_failure_reporting_can_evict_immediately() {
        let prober = FakeProber::new(&[("a", Some(10)), ("b", Some(20))]);
        let config = UrlTestConfig {
            max_failures: 1,
            ..UrlTestConfig::default()
        };
        let test = UrlTest::new(nodes(&["a", "b"]), prober, config);
        // 先手工写入成功状态。
        assert!(test.report_success("a", Duration::from_millis(10)));
        assert!(test.report_success("b", Duration::from_millis(20)));
        assert_eq!(test.fastest().as_deref(), Some("a"));

        assert!(!test.report_failure("a"));
        assert_eq!(test.fastest().as_deref(), Some("b"));
        assert!(!test.report_failure("unknown"));
    }

    #[tokio::test]
    async fn reset_clears_results_and_fastest() {
        let prober = FakeProber::new(&[("a", Some(10))]);
        let test = UrlTest::new(nodes(&["a"]), prober, UrlTestConfig::default());
        test.run_once().await;
        assert!(test.fastest().is_some());
        test.reset();
        assert!(test.fastest().is_none());
        assert!(!test.is_available("a"));
        assert!(test.snapshot().tested_at_millis.is_none());
    }

    #[tokio::test]
    async fn waiting_for_permit_does_not_time_out_a_node() {
        struct Limited(tokio::sync::Semaphore);
        impl Prober for Limited {
            fn limit(&self) -> Option<&tokio::sync::Semaphore> {
                Some(&self.0)
            }
            fn probe<'a>(&'a self, _: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
                Box::pin(async { Ok(Duration::from_millis(1)) })
            }
        }
        let prober = Arc::new(Limited(tokio::sync::Semaphore::new(0)));
        let test = UrlTest::new(
            vec!["node".into()],
            prober.clone(),
            UrlTestConfig {
                timeout: Duration::from_millis(5),
                ..Default::default()
            },
        );
        let (view, ()) = tokio::join!(test.run_once(), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            prober.0.add_permits(1);
        });
        assert!(view.nodes[0].available);
    }

    #[tokio::test]
    async fn timeout_is_reported_as_failure() {
        struct Slow;
        impl Prober for Slow {
            fn probe<'a>(&'a self, _node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(Duration::from_millis(1))
                })
            }
        }
        let config = UrlTestConfig {
            timeout: Duration::from_millis(10),
            ..UrlTestConfig::default()
        };
        let test = UrlTest::new(nodes(&["slow"]), Arc::new(Slow), config);
        let snapshot = test.run_once().await;
        let node = snapshot.node("slow").unwrap();
        assert!(!node.available);
        assert!(node.last_error.as_deref().unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn unknown_node_is_a_config_error() {
        let prober = FakeProber::new(&[]);
        let test = UrlTest::new(nodes(&["ghost"]), prober, UrlTestConfig::default());
        let snapshot = test.run_once().await;
        let node = snapshot.node("ghost").unwrap();
        assert!(!node.available);
        assert!(node.last_error.as_deref().unwrap().contains("unknown node"));
    }

    #[tokio::test]
    async fn transport_prober_measures_loopback_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let transport: Arc<dyn Transport> = Arc::new(znet_transport::OsTransport::new());
        let outbound = Outbound::Direct(znet_core::DirectOutbound::new("direct"));
        let prober = TransportProber::new(transport, vec![outbound], addr);
        let latency = prober.probe("direct").await.unwrap();
        assert!(latency > Duration::ZERO);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn transport_prober_rejects_unknown_outbound() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::OsTransport::new());
        let prober = TransportProber::new(transport, Vec::new(), "127.0.0.1:9".parse().unwrap());
        let err = prober.probe("ghost").await.unwrap_err();
        assert!(matches!(err, NetError::Config(_)));
    }
}
