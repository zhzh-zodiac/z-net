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

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use znet_core::Target;
use znet_platform::{PhysicalInterface, ProcessResolver, RecoverySink, SocketKey, SocketProto};
use znet_proxy::rules::{MatchContext, RuleEngine};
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
    /// 按配置构造：内置默认白名单 + 配置追加项，TTL / 池容量同样来自配置。
    pub fn from_config(config: &DnsConfig) -> Self {
        Self::with_settings(config.ttl_secs, config.capacity, &config.fake_ip_filter)
    }

    /// 直接指定 TTL / 容量 / 追加白名单（测试与 `reload` 复用）。
    pub fn with_settings(ttl_secs: u8, capacity: usize, patterns: &[String]) -> Self {
        let mut filter = FakeIpFilter::defaults();
        filter.extend(patterns.iter().map(String::as_str));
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

    /// 域名 -> 假 IP（诊断 / 测试）。
    pub fn lookup_ip(&self, domain: &str, now_millis: i64) -> Option<IpAddr> {
        self.dns
            .lock()
            .expect("fake-ip dns lock poisoned")
            .lookup_ip(domain, now_millis)
            .map(IpAddr::V4)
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
            .clear_cache()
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
        if datagram.dst.port() != DNS_PORT {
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
pub struct SceneRouter {
    engine: Arc<RuleEngine>,
    process: Arc<dyn ProcessResolver>,
    dns: Arc<SharedDns>,
}

impl SceneRouter {
    /// 构造。
    pub fn new(
        engine: Arc<RuleEngine>,
        process: Arc<dyn ProcessResolver>,
        dns: Arc<SharedDns>,
    ) -> Self {
        Self {
            engine,
            process,
            dns,
        }
    }

    /// 还原域名：`Target::Domain` 原样返回，假 IP 目标走反查表。
    pub fn resolve_domain(&self, target: &Target) -> Option<String> {
        match target {
            Target::Domain { host, .. } => Some(host.clone()),
            Target::Ip(addr) => self.dns.lookup_domain(addr.ip()),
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
        let domain = self.resolve_domain(target);
        let ip = match target {
            Target::Ip(addr) => Some(addr.ip()),
            Target::Domain { .. } => remote.ip().into(),
        };
        let mut ctx = match (&domain, ip) {
            (Some(host), _) => MatchContext::domain_with_ips(host.clone(), Vec::new()),
            (None, Some(ip)) => MatchContext::ip(ip),
            (None, None) => return None,
        };

        let table = self.engine.snapshot();
        let matched_process = if table.has_active_process_rules() {
            self.lookup_process(proto, client, remote)
        } else { None };
        if let Some(process) = &matched_process {
            ctx = ctx
                .with_process_name(process.display_name())
                .with_process_path(process.executable.to_string_lossy());
        }

        let decision = table.evaluate(&ctx)?;
        Some(SceneRoute {
            outbound: decision.outbound,
            scene: decision.group_id,
            rule: decision.rule,
            domain,
            process: matched_process.map(|process| process.display_name()),
        })
    }

    fn lookup_process(
        &self,
        proto: SocketProto,
        client: SocketAddr,
        remote: SocketAddr,
    ) -> Option<znet_platform::ProcessMatch> {
        // 进程查询失败是常态（权限 / lsof 不可用），不能把整条分流打挂。
        self.process
            .resolve(&SocketKey::connection(proto, client, remote))
            .ok()
            .flatten()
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
    use znet_platform::{MockProcessResolver, ProcessMatch};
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
            fn resolve(&self, _: &SocketKey) -> Result<Option<ProcessMatch>, znet_platform::PlatformError> {
                panic!("inactive process rule queried the OS")
            }
        }
        let groups = [SceneRuleGroup::new("off","off","proxy").with_rules(["PROCESS-PATH-REGEX,browser"]),
                      SceneRuleGroup::enabled("on","on","direct").with_rules(["DOMAIN,example.test"])];
        let engine = RuleEngine::new(RuleTable::compile(&groups, Some("direct".into())).unwrap());
        assert!(!engine.has_active_process_rules());
        let router = SceneRouter::new(Arc::new(engine), Arc::new(Unused), Arc::new(dns()));
        let addr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(router.decide(&Target::Ip(addr),addr,addr,SocketProto::Udp).unwrap().outbound,"direct");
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
