//! Wave 2.5 数据面合流层。
//!
//! 把 Wave 2 已经完成的模块真正串成一条链路，而不是各自躺在 crate 里：
//!
//! ```text
//! TUN 报文
//!    ├─ UDP:53 ──> DnsInterceptor(FakeIpDns + fake-ip-filter)
//!    │                └─ 假 IP 写回；反查表供后续还原域名
//!    └─ 其他 ────> SceneRouter(RuleEngine + ProcessResolver + 反查域名)
//!                     └─ 命中场景 -> LineRouter(AnyTLS / URLTest / SOCKS5 / HTTP)
//! ```
//!
//! 本模块只做**纯编排 + 可注入依赖**：DNS、规则引擎、进程查询都是 trait 或
//! `Arc` 注入，因此端到端测试可以用 `MockTransport` / `MockProcessResolver`
//! 完整跑通「内网域名 -> fake-ip -> 反查 -> 公司内网场景 -> SOCKS5 ATYP=3」。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use znet_core::Target;
use znet_platform::{
    PhysicalInterface, ProcessMatch, ProcessResolver, RecoverySink, SocketKey, SocketProto,
};
use znet_proxy::rules::{FastEval, MatchContext, RouteDecision, RuleEngine, RuleTable};
use znet_stack::dns::{DnsDecision, FakeIpDns, FakeIpFilter};
use znet_stack::{build_udp, parse_udp, StackError};

use crate::config::DnsConfig;
use crate::conns::DnsCachePurge;

/// 当前 Unix 毫秒时间戳（测试可注入固定值给需要精确时间的 API）。
pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// 可共享的 `fake-ip` DNS。
///
/// 内部用 `Mutex` 包住 [`FakeIpDns`]（地址池是可变状态），外部同时实现
/// [`DnsCachePurge`]，因此场景开关 / 切出口时连接注册表能直接清空它。
pub struct SharedDns {
    dns: Mutex<FakeIpDns>,
}

impl SharedDns {
    /// 按配置构造共享 DNS。
    pub fn from_config(config: &DnsConfig) -> Self {
        let patterns = config.effective_fake_ip_filter();
        let mut filter = FakeIpFilter::empty();
        filter.extend(patterns.iter().map(String::as_str));
        Self::with_filter(config.ttl_secs, config.capacity, filter)
    }

    /// 直接指定 TTL / 容量 / 追加白名单。
    pub fn with_settings(ttl_secs: u8, capacity: usize, patterns: &[String]) -> Self {
        let mut filter = FakeIpFilter::defaults();
        filter.extend(patterns.iter().map(String::as_str));
        Self::with_filter(ttl_secs, capacity, filter)
    }

    fn with_filter(ttl_secs: u8, capacity: usize, filter: FakeIpFilter) -> Self {
        let mut dns = FakeIpDns::with_filter(filter, capacity.max(1));
        dns.set_ttl_secs(ttl_secs);
        Self {
            dns: Mutex::new(dns),
        }
    }

    /// 处理一条 DNS 查询报文。
    pub fn handle_query(&self, packet: &[u8], now_millis: i64) -> Result<DnsDecision, StackError> {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .handle_query(packet, now_millis)
    }

    /// 假 IP -> 域名（反查）。这是「ATYP=3 透传域名」的关键一步。
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .lookup_domain(ip)
            .map(str::to_owned)
    }

    pub fn lookup_flow_domain(
        &self,
        client: SocketAddr,
        remote: SocketAddr,
        is_udp: bool,
        observer: Option<&crate::diagnostics::Observer>,
    ) -> Option<String> {
        let (domain, observation) = {
            let dns = self.dns.lock().expect("fake-ip dns lock poisoned");
            let domain = dns.lookup_domain(remote.ip()).map(str::to_owned);
            let observation = match remote.ip() {
                IpAddr::V4(ip)
                    if observer.is_some()
                        && domain.is_none()
                        && !(is_udp && remote.port() == 443)
                        && znet_stack::dns::is_fake_ip(remote.ip())
                        && ip > Ipv4Addr::new(198, 18, 0, 1)
                        && ip < Ipv4Addr::new(198, 19, 255, 255) =>
                {
                    Some(crate::diagnostics::Observation::FakeIpMissing {
                        client,
                        port: remote.port(),
                        is_udp,
                        recently_removed: dns.pool().recently_removed(ip, now_millis()),
                    })
                }
                _ => None,
            };
            (domain, observation)
        };
        if let (Some(observer), Some(observation)) = (observer, observation) {
            observer.record(observation);
        }
        domain
    }

    /// 域名 -> 假 IP（诊断 / 测试）。
    pub fn lookup_ip(&self, domain: &str, now_millis: i64) -> Option<IpAddr> {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .lookup_ip(domain, now_millis)
            .map(IpAddr::V4)
    }

    /// 更新白名单并保留现有 Fake-IP 地址池。
    pub(crate) fn replace_filter(&self, patterns: &[String]) {
        let mut filter = FakeIpFilter::empty();
        filter.extend(patterns.iter().map(String::as_str));
        let mut dns = self.dns.lock().expect("fake-ip dns lock poisoned");
        *dns.filter_mut() = filter;
    }

    /// 追加运行时白名单（例如场景开关打开后该组专属的 `fake_ip_filter`）。
    pub fn extend_filter(&self, patterns: &[String]) -> usize {
        let mut dns = self.dns.lock().expect("fake-ip dns lock poisoned");
        dns.filter_mut().extend(patterns.iter().map(String::as_str))
    }

    /// 清空地址池，返回被清理条目数。
    pub fn clear(&self) -> usize {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .clear_cache_at(now_millis())
    }

    /// 回收过期条目。
    pub fn purge_expired(&self, now_millis: i64) -> usize {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .purge_expired(now_millis)
    }
}

impl DnsCachePurge for SharedDns {
    fn purge(&self, _reason: &str) {
        self.clear();
    }
}

/// `UDP:53` 拦截结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAction {
    /// 已由内置 DNS 应答，需要把该 IP 报文写回 TUN。
    Respond(Vec<u8>),
    /// 不是 DNS、未启用、或命中 `fake-ip-filter`：交给正常 UDP NAT。
    PassThrough,
}

/// 内置 DNS 拦截器：只处理「发往 53 端口的 UDP」。
pub struct DnsInterceptor {
    dns: Arc<SharedDns>,
    enabled: bool,
}

impl DnsInterceptor {
    /// 构造。
    pub fn new(dns: Arc<SharedDns>, enabled: bool) -> Self {
        Self { dns, enabled }
    }

    /// 处理一个完整 IP 报文。
    pub fn handle(&self, packet: &[u8], now_millis: i64) -> DnsAction {
        if !self.enabled {
            return DnsAction::PassThrough;
        }
        let datagram = match parse_udp(packet) {
            Ok(datagram) => datagram,
            // 非 UDP / 畸形报文都交给正常分流：这里不是「错误」，只是不归 DNS 管。
            Err(_) => return DnsAction::PassThrough,
        };
        self.handle_udp(&datagram, now_millis)
    }

    pub fn handle_udp(&self, datagram: &znet_stack::UdpDatagram, now_millis: i64) -> DnsAction {
        if !self.enabled || datagram.dst.port() != DNS_PORT {
            return DnsAction::PassThrough;
        }
        let decision = match self.dns.handle_query(&datagram.payload, now_millis) {
            Ok(decision) => decision,
            Err(_) => return DnsAction::PassThrough,
        };
        let Some(response) = decision.response() else {
            return DnsAction::PassThrough;
        };
        // 回程方向：源是原查询的目的（DNS 服务器），目的是原客户端。
        match build_udp(datagram.dst, datagram.src, response) {
            Ok(packet) => DnsAction::Respond(packet),
            Err(_) => DnsAction::PassThrough,
        }
    }
}

/// 标准 DNS 端口。
pub const DNS_PORT: u16 = 53;

/// 规则引擎给出的分流决议（含回显给连接记录的域名 / 场景）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneRoute {
    pub outbound: String,
    pub scene: Option<String>,
    pub rule: Option<String>,
    /// 反查还原出的域名（假 IP 目标才会有）。
    pub domain: Option<String>,
    /// 命中时归类的进程展示名。
    pub process: Option<String>,
}

/// 场景路由：把「目标 + 源 + 反查域名 + 进程」组合成规则上下文。
#[derive(Clone)]
pub struct SceneRouter {
    engine: Arc<RuleEngine>,
    process: Option<Arc<dyn ProcessResolver>>,
    dns: Arc<SharedDns>,
    process_diagnostics: Arc<ProcessLookupDiagnostics>,
    process_slots: Arc<tokio::sync::Semaphore>,
    process_queries: Arc<Mutex<ProcessQueries>>,
}

type ProcessQueries = HashMap<SocketKey, watch::Receiver<Option<ProcessMatch>>>;

struct PendingProcessQuery {
    queries: Arc<Mutex<ProcessQueries>>,
    key: Option<SocketKey>,
}

impl PendingProcessQuery {
    fn discard_if_unobserved(&mut self, sender: &watch::Sender<Option<ProcessMatch>>) -> bool {
        let mut queries = self.queries.lock().unwrap();
        // The registry itself holds one receiver. Check under the same lock used to join.
        if sender.receiver_count() > 1 {
            return false;
        }
        if let Some(key) = self.key.take() {
            queries.remove(&key);
        }
        true
    }
}

impl Drop for PendingProcessQuery {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            self.queries.lock().unwrap().remove(&key);
        }
    }
}

#[derive(Default)]
struct ProcessLookupDiagnostics {
    errors: AtomicU64,
    last_warning: Mutex<Option<Instant>>,
}

impl SceneRouter {
    /// 构造。
    pub fn new(
        engine: Arc<RuleEngine>,
        process: Arc<dyn ProcessResolver>,
        dns: Arc<SharedDns>,
    ) -> Self {
        Self::with_optional_process(engine, Some(process), dns)
    }

    pub(crate) fn with_optional_process(
        engine: Arc<RuleEngine>,
        process: Option<Arc<dyn ProcessResolver>>,
        dns: Arc<SharedDns>,
    ) -> Self {
        Self {
            engine,
            process,
            dns,
            process_diagnostics: Arc::new(ProcessLookupDiagnostics::default()),
            process_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            process_queries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 还原域名：`Target::Domain` 原样返回，假 IP 目标走反查表。
    pub fn resolve_domain(&self, target: &Target) -> Option<String> {
        match target {
            Target::Domain { host, .. } => Some(host.clone()),
            Target::Ip(addr) => self.dns.lookup_domain(addr.ip()),
        }
    }

    pub fn observe_tcp_fake_ip(
        &self,
        client: SocketAddr,
        remote: SocketAddr,
        observer: &crate::diagnostics::Observer,
    ) {
        if znet_stack::dns::is_fake_ip(remote.ip()) {
            self.dns
                .lookup_flow_domain(client, remote, false, Some(observer));
        }
    }

    /// 执行一次分流。
    ///
    /// `client` 是 TUN 侧源地址（进程归属查询用），`remote` 是原始目的地址
    /// （域名目标是假 IP 时仍然能查进程）。
    pub fn decide(
        &self,
        target: &Target,
        client: SocketAddr,
        remote: SocketAddr,
        proto: SocketProto,
    ) -> Option<SceneRoute> {
        let table = self.engine.snapshot();
        let (domain, ctx) = self.match_context(target, remote);
        if let FastEval::Resolved(decision) = self.fast_eval(&table, &ctx) {
            return Self::route(decision, domain, None);
        }
        let process = self.lookup_process(proto, client, remote);
        Self::evaluate(&table, ctx, domain, process)
    }

    /// 在阻塞线程上查询进程，限制同时进行的系统查询数量。
    pub async fn decide_async(
        &self,
        target: &Target,
        client: SocketAddr,
        remote: SocketAddr,
        proto: SocketProto,
    ) -> Option<SceneRoute> {
        self.decide_with_process_timeout(target, client, remote, proto, None)
            .await
    }

    pub(crate) async fn decide_with_process_timeout(
        &self,
        target: &Target,
        client: SocketAddr,
        remote: SocketAddr,
        proto: SocketProto,
        timeout: Option<Duration>,
    ) -> Option<SceneRoute> {
        let table = self.engine.snapshot();
        let (domain, ctx) = self.match_context(target, remote);
        if let FastEval::Resolved(decision) = self.fast_eval(&table, &ctx) {
            return Self::route(decision, domain, None);
        }
        let lookup = self.lookup_process_async(proto, client, remote);
        let process = match timeout {
            Some(timeout) => match tokio::time::timeout(timeout, lookup).await {
                Ok(process) => process,
                Err(err) => {
                    self.record_process_error(proto, client, remote, &err);
                    None
                }
            },
            None => lookup.await,
        };
        Self::evaluate(&table, ctx, domain, process)
    }

    async fn lookup_process_async(
        &self,
        proto: SocketProto,
        client: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ProcessMatch> {
        let key = SocketKey::connection(proto, client, remote);
        let mut result = {
            let mut queries = self.process_queries.lock().unwrap();
            if let Some(result) = queries.get(&key) {
                result.clone()
            } else {
                let (sender, result) = watch::channel(None);
                queries.insert(key, result.clone());
                let mut pending = PendingProcessQuery {
                    queries: Arc::clone(&self.process_queries),
                    key: Some(key),
                };
                let router = self.clone();
                // The worker owns the lookup independently of any individual waiter.
                tokio::spawn(async move {
                    let Ok(slot) = Arc::clone(&router.process_slots).acquire_owned().await else {
                        return;
                    };
                    if pending.discard_if_unobserved(&sender) {
                        return;
                    }
                    let worker = router.clone();
                    let process = match tokio::task::spawn_blocking(move || {
                        let _slot = slot;
                        worker.lookup_process(proto, client, remote)
                    })
                    .await
                    {
                        Ok(process) => process,
                        Err(err) => {
                            router.record_process_error(proto, client, remote, &err);
                            None
                        }
                    };
                    drop(pending);
                    sender.send_replace(process);
                });
                result
            }
        };
        result.changed().await.ok()?;
        let process = result.borrow_and_update().clone();
        process
    }

    /// 返回无需查询进程即可完成的决策。外层 `None` 表示需要异步查询。
    pub fn decide_without_process(
        &self,
        target: &Target,
        remote: SocketAddr,
    ) -> Option<Option<SceneRoute>> {
        let table = self.engine.snapshot();
        let (domain, ctx) = self.match_context(target, remote);
        match self.fast_eval(&table, &ctx) {
            FastEval::Resolved(decision) => Some(Self::route(decision, domain, None)),
            FastEval::NeedsProcess => None,
        }
    }

    fn fast_eval(&self, table: &RuleTable, ctx: &MatchContext) -> FastEval {
        if self.process.is_some() {
            table.evaluate_without_process(ctx)
        } else {
            FastEval::Resolved(table.evaluate(ctx))
        }
    }

    fn match_context(&self, target: &Target, remote: SocketAddr) -> (Option<String>, MatchContext) {
        let ip = match target {
            Target::Ip(addr) => addr.ip(),
            Target::Domain { .. } => remote.ip(),
        };
        let domain = self.resolve_domain(target);
        let ctx = match &domain {
            Some(host) => MatchContext::domain_with_ips(host.clone(), Vec::new()),
            None => MatchContext::ip(ip),
        };
        (domain, ctx)
    }

    fn evaluate(
        table: &RuleTable,
        mut ctx: MatchContext,
        domain: Option<String>,
        process: Option<ProcessMatch>,
    ) -> Option<SceneRoute> {
        if let Some(process) = &process {
            ctx = ctx
                .with_process_name(process.display_name())
                .with_process_path(process.executable.to_string_lossy());
        }
        Self::route(table.evaluate(&ctx), domain, process)
    }

    fn route(
        decision: Option<RouteDecision>,
        domain: Option<String>,
        process: Option<ProcessMatch>,
    ) -> Option<SceneRoute> {
        let decision = decision?;
        Some(SceneRoute {
            outbound: decision.outbound,
            scene: decision.group_id,
            rule: decision.rule,
            domain,
            process: process.map(|process| process.display_name()),
        })
    }

    fn lookup_process(
        &self,
        proto: SocketProto,
        client: SocketAddr,
        remote: SocketAddr,
    ) -> Option<ProcessMatch> {
        match self
            .process
            .as_ref()?
            .resolve(&SocketKey::connection(proto, client, remote))
        {
            Ok(process) => process,
            Err(err) => {
                self.record_process_error(proto, client, remote, &err);
                None
            }
        }
    }

    /// 进程归属查询失败次数（普通未命中不计入）。
    pub fn process_lookup_errors(&self) -> u64 {
        self.process_diagnostics.errors.load(Ordering::Relaxed)
    }

    fn record_process_error(
        &self,
        proto: SocketProto,
        client: SocketAddr,
        remote: SocketAddr,
        err: &impl std::fmt::Display,
    ) {
        let errors = self
            .process_diagnostics
            .errors
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        {
            let mut last = self.process_diagnostics.last_warning.lock().unwrap();
            if last.is_some_and(|last| last.elapsed() < Duration::from_secs(10)) {
                return;
            }
            *last = Some(Instant::now());
        }
        crate::logging::warn(
            "process",
            format!("{proto:?} {client} -> {remote}: lookup failed ({errors} total): {err}"),
        );
    }
}

/// 恢复回调：把切网 / 唤醒事件落到可观测状态，并可挂一个真实刷新钩子。
pub trait RecoveryHook: Send + Sync {
    /// 物理接口已变化（`None` 表示当前没有默认路由）。
    fn refresh_interface(&self, interface: Option<&PhysicalInterface>);
    /// 需要重探对端 / 清理失效会话。
    fn reprobe(&self, reason: &str);
}

/// 恢复记录（诊断 / `status` 用）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryTrace {
    pub interface: Option<String>,
    pub refreshes: u64,
    pub reprobes: u64,
    pub last_reason: Option<String>,
}

struct TraceState {
    interface: Option<String>,
    refreshes: u64,
    reprobes: u64,
    last_reason: Option<String>,
}

/// 接到 [`znet_platform::RecoverySupervisor`] 的桥。
///
/// `RecoverySupervisor` 的构造需要一个 `RecoverySink`；本类型把回调转给
/// 可选的 [`RecoveryHook`]，同时保留一份可断言 / 可展示的轨迹。
pub struct RecoveryBridge {
    hook: Option<Arc<dyn RecoveryHook>>,
    state: Mutex<TraceState>,
}

impl Default for RecoveryBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl RecoveryBridge {
    /// 只记录，不触发真实刷新。
    pub fn new() -> Self {
        Self {
            hook: None,
            state: Mutex::new(TraceState {
                interface: None,
                refreshes: 0,
                reprobes: 0,
                last_reason: None,
            }),
        }
    }

    /// 挂一个真实刷新钩子（重绑 `IP_BOUND_IF`、清理会话等）。
    pub fn with_hook(mut self, hook: Arc<dyn RecoveryHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// 当前轨迹。
    pub fn trace(&self) -> RecoveryTrace {
        let state = self.state.lock().expect("recovery state lock poisoned");
        RecoveryTrace {
            interface: state.interface.clone(),
            refreshes: state.refreshes,
            reprobes: state.reprobes,
            last_reason: state.last_reason.clone(),
        }
    }
}

impl RecoverySink for RecoveryBridge {
    fn on_interface_refresh(&self, interface: Option<&PhysicalInterface>) {
        let name = interface.map(|interface| interface.name.clone());
        {
            let mut state = self.state.lock().expect("recovery state lock poisoned");
            state.interface = name;
            state.refreshes += 1;
            state.last_reason = Some("interface-changed".to_owned());
        }
        if let Some(hook) = &self.hook {
            hook.refresh_interface(interface);
        }
    }

    fn on_reprobe(&self, reason: &str) {
        {
            let mut state = self.state.lock().expect("recovery state lock poisoned");
            state.reprobes += 1;
            state.last_reason = Some(reason.to_owned());
        }
        if let Some(hook) = &self.hook {
            hook.reprobe(reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use znet_core::SceneRuleGroup;
    use znet_platform::MockProcessResolver;
    use znet_proxy::rules::RuleTable;
    use znet_stack::dns::build_a_query;

    fn dns() -> SharedDns {
        SharedDns::with_settings(3, 64, &["*.local".to_owned()])
    }

    fn router(dns: Arc<SharedDns>) -> SceneRouter {
        let groups = vec![SceneRuleGroup::enabled("company", "公司内网", "atrust")
            .with_rules(["DOMAIN-SUFFIX,corp.example.com"])];
        let engine = Arc::new(RuleEngine::new(
            RuleTable::compile(&groups, Some("direct".to_owned())).unwrap(),
        ));
        SceneRouter::new(engine, Arc::new(MockProcessResolver::new()), dns)
    }

    #[test]
    fn dns_query_allocates_fake_ip_and_reverse_lookup_restores_domain() {
        let dns = Arc::new(dns());
        let interceptor = DnsInterceptor::new(Arc::clone(&dns), true);
        let query = build_a_query(7, "intranet.corp.example.com");
        let packet = build_udp(
            "10.0.0.2:5353".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &query,
        )
        .unwrap();

        let DnsAction::Respond(reply) = interceptor.handle(&packet, 1_000) else {
            panic!("expected a fake-ip response");
        };
        let datagram = parse_udp(&reply).unwrap();
        assert_eq!(datagram.src.port(), DNS_PORT);
        assert_eq!(datagram.dst, "10.0.0.2:5353".parse().unwrap());
        // 应答里带的是假 IP，池内反查得到原域名。
        let fake_ip = dns
            .lookup_ip("intranet.corp.example.com", 1_000)
            .expect("domain should be in the fake-ip pool");
        assert!(fake_ip.is_ipv4());
        assert_eq!(
            dns.lookup_domain(fake_ip).as_deref(),
            Some("intranet.corp.example.com")
        );
    }

    #[test]
    fn filtered_domain_passes_through_instead_of_getting_fake_ip() {
        let dns = Arc::new(dns());
        let interceptor = DnsInterceptor::new(dns, true);
        let query = build_a_query(9, "printer.local");
        let packet = build_udp(
            "10.0.0.2:5353".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &query,
        )
        .unwrap();
        assert_eq!(interceptor.handle(&packet, 1_000), DnsAction::PassThrough);
    }

    #[test]
    fn reverse_lookup_and_rules_select_the_scene() {
        let dns = Arc::new(dns());
        let interceptor = DnsInterceptor::new(Arc::clone(&dns), true);
        let query = build_a_query(11, "intranet.corp.example.com");
        let packet = build_udp(
            "10.0.0.2:40000".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &query,
        )
        .unwrap();
        assert!(matches!(
            interceptor.handle(&packet, 1_000),
            DnsAction::Respond(_)
        ));

        let fake_ip = dns.lookup_ip("intranet.corp.example.com", 1_000).unwrap();
        let router = router(Arc::clone(&dns));
        let target = Target::ip(SocketAddr::new(fake_ip, 443));
        let route = router
            .decide(
                &target,
                "10.0.0.2:40000".parse().unwrap(),
                SocketAddr::new(fake_ip, 443),
                SocketProto::Tcp,
            )
            .expect("rule should match");
        assert_eq!(route.outbound, "atrust");
        assert_eq!(route.scene.as_deref(), Some("company"));
        assert_eq!(route.domain.as_deref(), Some("intranet.corp.example.com"));
    }

    #[test]
    fn disabled_scene_falls_back_to_default_outbound() {
        let dns = Arc::new(dns());
        let groups = vec![SceneRuleGroup::new("company", "公司内网", "atrust")
            .with_rules(["DOMAIN-SUFFIX,corp.example.com"])];
        let engine = Arc::new(RuleEngine::new(
            RuleTable::compile(&groups, Some("direct".to_owned())).unwrap(),
        ));
        let router = SceneRouter::new(engine, Arc::new(MockProcessResolver::new()), dns);
        let target = Target::domain("intranet.corp.example.com", 443).unwrap();
        let route = router
            .decide(
                &target,
                "10.0.0.2:40000".parse().unwrap(),
                "1.1.1.1:443".parse().unwrap(),
                SocketProto::Tcp,
            )
            .unwrap();
        assert_eq!(route.outbound, "direct");
        assert!(route.scene.is_none());
    }

    #[test]
    fn inactive_process_rules_skip_resolver() {
        struct Unused;
        impl ProcessResolver for Unused {
            fn resolve(
                &self,
                _: &SocketKey,
            ) -> Result<Option<ProcessMatch>, znet_platform::PlatformError> {
                panic!("inactive process rule queried the OS")
            }
        }
        let groups = [
            SceneRuleGroup::new("off", "off", "proxy").with_rules(["PROCESS-PATH-REGEX,browser"]),
            SceneRuleGroup::enabled("on", "on", "direct").with_rules(["DOMAIN,example.test"]),
        ];
        let engine = RuleEngine::new(RuleTable::compile(&groups, Some("direct".into())).unwrap());
        assert!(!engine.has_active_process_rules());
        let router = SceneRouter::new(Arc::new(engine), Arc::new(Unused), Arc::new(dns()));
        let addr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(
            router
                .decide(&Target::Ip(addr), addr, addr, SocketProto::Udp)
                .unwrap()
                .outbound,
            "direct"
        );
    }

    #[tokio::test]
    async fn earlier_domain_and_ip_rules_skip_process_lookup() {
        #[derive(Default)]
        struct CountingResolver(AtomicU64);
        impl ProcessResolver for CountingResolver {
            fn resolve(
                &self,
                _: &SocketKey,
            ) -> Result<Option<ProcessMatch>, znet_platform::PlatformError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        }

        let groups = [
            SceneRuleGroup::enabled("early", "Early", "direct")
                .with_rules(["DOMAIN,early.test", "IP-CIDR,192.0.2.0/24"]),
            SceneRuleGroup::enabled("app", "App", "proxy").with_rules(["PROCESS-NAME,Browser"]),
        ];
        let table = RuleTable::compile(&groups, None).unwrap();
        let resolver = Arc::new(CountingResolver::default());
        let router = SceneRouter::new(
            Arc::new(RuleEngine::new(table)),
            resolver.clone(),
            Arc::new(dns()),
        );
        let client = "10.0.0.2:40000".parse().unwrap();
        let remote = "192.0.2.1:443".parse().unwrap();
        // Even with every slot held, these decisions must complete immediately.
        let _slots = router.process_slots.acquire_many(4).await.unwrap();
        for target in [
            Target::domain("early.test", 443).unwrap(),
            Target::Ip(remote),
        ] {
            let fast = router.decide_without_process(&target, remote).unwrap();
            assert_eq!(fast.as_ref().unwrap().outbound, "direct");
            assert_eq!(
                router.decide(&target, client, remote, SocketProto::Udp),
                fast
            );
            let route = tokio::time::timeout(
                Duration::from_secs(1),
                router.decide_async(&target, client, remote, SocketProto::Udp),
            )
            .await
            .expect("fast route must not queue for a process slot");
            assert_eq!(route, fast);
        }
        assert_eq!(resolver.0.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn concurrent_process_lookups_share_one_query_after_first_caller_cancels() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;

        #[derive(Default)]
        struct CountingResolver(AtomicU64);
        impl ProcessResolver for CountingResolver {
            fn resolve(
                &self,
                _: &SocketKey,
            ) -> Result<Option<ProcessMatch>, znet_platform::PlatformError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(Some(ProcessMatch::new(42, "Browser", "/bin/browser")))
            }
        }

        let groups =
            [SceneRuleGroup::enabled("app", "App", "proxy").with_rules(["PROCESS-NAME,Browser"])];
        let table = RuleTable::compile(&groups, Some("direct".into())).unwrap();
        let resolver = Arc::new(CountingResolver::default());
        let router = SceneRouter::new(
            Arc::new(RuleEngine::new(table)),
            resolver.clone(),
            Arc::new(dns()),
        );
        let client = "10.0.0.2:40000".parse().unwrap();
        let remote = "192.0.2.1:443".parse().unwrap();
        let target = Target::Ip(remote);
        let slots = router.process_slots.acquire_many(4).await.unwrap();
        let mut requests: Vec<_> = (0..11)
            .map(|_| Box::pin(router.decide_async(&target, client, remote, SocketProto::Udp)))
            .collect();
        poll_fn(|cx| {
            for request in &mut requests {
                assert!(request.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
        drop(requests.remove(0));
        drop(slots);

        let mut expected = None;
        for request in requests {
            let route = tokio::time::timeout(Duration::from_secs(1), request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(route.outbound, "proxy");
            assert_eq!(route.process.as_deref(), Some("Browser"));
            assert_eq!(expected.get_or_insert_with(|| route.clone()), &route);
        }
        assert_eq!(resolver.0.load(Ordering::Relaxed), 1);
        assert!(router.process_queries.lock().unwrap().is_empty());
    }

    #[test]
    fn process_lookup_errors_are_counted_and_routing_falls_back() {
        struct Failing;
        impl ProcessResolver for Failing {
            fn resolve(
                &self,
                _: &SocketKey,
            ) -> Result<Option<ProcessMatch>, znet_platform::PlatformError> {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
            }
        }

        let groups =
            [SceneRuleGroup::enabled("app", "App", "proxy").with_rules(["PROCESS-NAME,App"])];
        let table = RuleTable::compile(&groups, Some("direct".into())).unwrap();
        let router = SceneRouter::new(
            Arc::new(RuleEngine::new(table)),
            Arc::new(Failing),
            Arc::new(dns()),
        );
        let cloned = router.clone();
        let local = "10.0.0.2:40000".parse().unwrap();
        let remote = "1.1.1.1:443".parse().unwrap();
        assert_eq!(router.process_lookup_errors(), 0);
        let decide = || {
            cloned
                .decide(&Target::Ip(remote), local, remote, SocketProto::Tcp)
                .unwrap()
        };
        assert_eq!(decide().outbound, "direct");
        assert_eq!(router.process_lookup_errors(), 1);
        let first_warning = router
            .process_diagnostics
            .last_warning
            .lock()
            .unwrap()
            .unwrap();
        assert_eq!(decide().outbound, "direct");
        assert_eq!(router.process_lookup_errors(), 2);
        assert_eq!(
            *router.process_diagnostics.last_warning.lock().unwrap(),
            Some(first_warning)
        );
    }

    #[test]
    fn process_rule_matches_through_the_resolver() {
        let dns = Arc::new(dns());
        let process = MockProcessResolver::new().with(
            SocketKey::connection(
                SocketProto::Tcp,
                "10.0.0.2:40000".parse().unwrap(),
                "1.1.1.1:443".parse().unwrap(),
            ),
            ProcessMatch::new(
                4711,
                "ChatGPT",
                "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            ),
        );
        let groups = vec![SceneRuleGroup::enabled("ai", "AI 专线", "openclash")
            .with_rules(["PROCESS-NAME,ChatGPT"])];
        let engine = Arc::new(RuleEngine::new(
            RuleTable::compile(&groups, Some("direct".to_owned())).unwrap(),
        ));
        let router = SceneRouter::new(engine, Arc::new(process), dns);
        let target = Target::ip("1.1.1.1:443".parse().unwrap());
        let route = router
            .decide(
                &target,
                "10.0.0.2:40000".parse().unwrap(),
                "1.1.1.1:443".parse().unwrap(),
                SocketProto::Tcp,
            )
            .unwrap();
        assert_eq!(route.outbound, "openclash");
        assert_eq!(route.process.as_deref(), Some("ChatGPT"));
    }

    #[test]
    fn recovery_bridge_records_and_forwards_events() {
        struct Hook(Mutex<Vec<String>>);
        impl RecoveryHook for Hook {
            fn refresh_interface(&self, interface: Option<&PhysicalInterface>) {
                self.0.lock().unwrap().push(format!(
                    "refresh:{}",
                    interface.map(|i| i.name.as_str()).unwrap_or("-")
                ));
            }
            fn reprobe(&self, reason: &str) {
                self.0.lock().unwrap().push(format!("reprobe:{reason}"));
            }
        }
        let hook = Arc::new(Hook(Mutex::new(Vec::new())));
        let bridge = RecoveryBridge::new().with_hook(hook.clone());
        let interface = PhysicalInterface::new("en1", 5, znet_platform::InterfaceKind::Wifi, None);
        bridge.on_interface_refresh(Some(&interface));
        bridge.on_reprobe("wake");
        let trace = bridge.trace();
        assert_eq!(trace.interface.as_deref(), Some("en1"));
        assert_eq!(trace.refreshes, 1);
        assert_eq!(trace.reprobes, 1);
        assert_eq!(hook.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn shared_dns_purge_clears_the_pool() {
        let dns = dns();
        dns.handle_query(&build_a_query(1, "a.example.com"), 1_000)
            .unwrap();
        assert!(dns
            .lookup_domain(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)))
            .is_some());
        DnsCachePurge::purge(&dns, "scene-toggle");
        assert!(dns
            .lookup_domain(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)))
            .is_none());
    }
}
