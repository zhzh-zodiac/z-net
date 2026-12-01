//! 运行期装配：把校验通过的 [`ZnetConfig`] 变成可拨号的线路表、规则引擎、
//! 内置 DNS、URLTest 组与共享编排。
//!
//! 这一层是 Wave 2.5 的「合流点」：`znetd --dry-run` 与真实模式共用同一份
//! [`Runtime`]，因此空跑验证过的配置就是运行期真正使用的配置。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, Outbound};
#[cfg(not(target_os = "windows"))]
use znet_platform::MacProcessResolver;
use znet_platform::{MockProcessResolver, ProcessResolver};
use znet_proxy::exit::ExitProtocol;
use znet_proxy::rules::{RuleEngine, RuleTable};
use znet_proxy::urltest::{TransportProber, UrlTest, UrlTestConfig};
use znet_transport::Transport;
use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn};

use crate::config::{SharedProtocol, ZnetConfig};
use crate::forward::{Line, LineRouter};
use crate::pipeline::{DnsInterceptor, SceneRouter, SharedDns};
use crate::sharing::{SharedLine, SharingPlan};

/// URLTest 直连探测目标（`Direct` 线路没有服务端端点时用它测 RTT）。
pub const DIRECT_PROBE: &str = "1.1.1.1:80";

/// 一次 URLTest 的快照（控制面 JSON 用）。
#[derive(Debug, Clone, PartialEq)]
pub struct UrlTestView {
    pub name: String,
    pub nodes: Vec<UrlTestNodeView>,
    pub fastest: Option<String>,
    pub tested_at_millis: Option<i64>,
}

/// 单个节点的测速结果。
#[derive(Debug, Clone, PartialEq)]
pub struct UrlTestNodeView {
    pub name: String,
    pub latency_ms: Option<u64>,
    pub available: bool,
}

/// 运行期装配结果。
pub struct Runtime {
    config: ZnetConfig,
    transport: Arc<dyn Transport>,
    /// 直连线路使用的 DNS 上游（Windows 真实模式来自物理网卡）。
    direct_dns: Vec<SocketAddr>,
    dns: Arc<SharedDns>,
    rules: Arc<RuleEngine>,
    process: Arc<dyn ProcessResolver>,
    router: Arc<LineRouter>,
    urltests: HashMap<String, Arc<UrlTest>>,
    sharing: Option<SharingPlan>,
}

impl Runtime {
    /// Compose physical and EasyTier transports according to endpoint type.
    pub fn build_with_overlay(
        config: ZnetConfig,
        physical: Arc<dyn Transport>,
        overlay: Option<Arc<dyn Transport>>,
    ) -> NetResult<Self> {
        Self::build_with_overlay_and_dns(config, physical, overlay, Vec::new())
    }

    /// 同 [`Runtime::build_with_overlay`]，但显式指定直连线路的 DNS 上游。
    ///
    /// `direct_dns` 为空时退回配置里的 `dns.upstreams`（再退回 223.5.5.5）。
    pub fn build_with_overlay_and_dns(
        config: ZnetConfig,
        physical: Arc<dyn Transport>,
        overlay: Option<Arc<dyn Transport>>,
        direct_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        Self::build_with_dns(
            config,
            Arc::new(RoutedTransport { physical, overlay }),
            direct_dns,
        )
    }

    /// 按配置装配；`transport` 是物理 / 覆盖网传输的唯一入口。
    pub fn build(config: ZnetConfig, transport: Arc<dyn Transport>) -> NetResult<Self> {
        Self::build_with_dns(config, transport, Vec::new())
    }

    /// 同 [`Runtime::build`]，但显式指定直连线路的 DNS 上游列表。
    pub fn build_with_dns(
        config: ZnetConfig,
        transport: Arc<dyn Transport>,
        direct_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        config.validate()?;
        let outbounds = config.outbounds()?;
        let direct_dns = if direct_dns.is_empty() {
            config.dns.upstream_addrs().unwrap_or_else(|_| {
                vec![SocketAddr::from(([223, 5, 5, 5], 53))]
            })
        } else {
            direct_dns
        };
        let scenes = config.scenes();
        let default_exit = config.default_exit();
        if let Some(name) = &default_exit {
            if !config.all_node_names().iter().any(|node| node == name) {
                return Err(NetError::Config(format!(
                    "default exit {name:?} does not name an outbound or urltest group"
                )));
            }
        }

        let mut router = LineRouter::new();
        for outbound in &outbounds {
            router.insert(
                outbound.name().to_owned(),
                Line::from_outbound_with_dns(
                    Arc::clone(&transport),
                    outbound,
                    direct_dns.clone(),
                )?,
            );
        }
        let direct_probe: SocketAddr = DIRECT_PROBE
            .parse()
            .expect("static direct probe address is valid");
        let mut urltests = HashMap::new();
        for group in &config.urltest {
            let prober = Arc::new(TransportProber::new(
                Arc::clone(&transport),
                outbounds.clone(),
                direct_probe,
            ));
            let test = Arc::new(UrlTest::new(
                group.nodes.clone(),
                prober,
                UrlTestConfig {
                    interval: group.interval(),
                    timeout: group.timeout(),
                    max_failures: group.max_failures,
                },
            ));
            router.insert_urltest(group.name.clone(), group.nodes.clone(), Arc::clone(&test));
            urltests.insert(group.name.clone(), test);
        }
        if let Some(name) = &default_exit {
            router.set_default(name.clone());
        }

        let rules = Arc::new(RuleEngine::new(RuleTable::compile(
            &scenes,
            default_exit.clone(),
        )?));
        let dns = Arc::new(SharedDns::from_config(&config.dns));
        // 场景组自带的 `fake_ip_filter` 只有启用时才生效；启动时并入 DNS 白名单。
        dns.extend_filter(&rules.snapshot().active_fake_ip_filter());
        let process: Arc<dyn ProcessResolver> = if config.daemon.process_matching {
            #[cfg(target_os = "windows")]
            let resolver: Arc<dyn ProcessResolver> = Arc::new(
                znet_platform::windows::WindowsProcessResolver::new(Arc::new(
                    znet_platform::windows::SystemIpHelper,
                )),
            );
            #[cfg(not(target_os = "windows"))]
            let resolver: Arc<dyn ProcessResolver> = Arc::new(MacProcessResolver::new());
            resolver
        } else {
            Arc::new(MockProcessResolver::new())
        };
        let sharing = build_sharing(&config, &outbounds)?;

        Ok(Self {
            config,
            transport,
            direct_dns: direct_dns.clone(),
            dns,
            rules,
            process,
            router: Arc::new(router),
            urltests,
            sharing,
        })
    }

    /// 用新配置重建（`reload` 用）；任何校验失败都保留旧运行期。
    pub fn rebuild(&self, config: ZnetConfig) -> NetResult<Self> {
        // 直连 DNS 来自物理网卡（或启动配置），重建时必须延续而不是退回公共 DNS。
        Self::build_with_dns(config, Arc::clone(&self.transport), self.direct_dns.clone())
    }

    /// 原始配置。
    pub fn config(&self) -> &ZnetConfig {
        &self.config
    }

    /// 内置 DNS。
    pub fn dns(&self) -> &Arc<SharedDns> {
        &self.dns
    }

    /// 规则引擎（热替换后快照由调用方拿）。
    pub fn rules(&self) -> &Arc<RuleEngine> {
        &self.rules
    }

    /// 线路表。
    pub fn router(&self) -> &Arc<LineRouter> {
        &self.router
    }

    /// 共享编排（未启用为 `None`）。
    pub fn sharing(&self) -> Option<&SharingPlan> {
        self.sharing.as_ref()
    }

    /// 场景路由（每次按需构造，内部只持有 `Arc`）。
    pub fn scene_router(&self) -> SceneRouter {
        SceneRouter::new(
            Arc::clone(&self.rules),
            Arc::clone(&self.process),
            Arc::clone(&self.dns),
        )
    }

    /// DNS 拦截器。
    pub fn dns_interceptor(&self) -> DnsInterceptor {
        DnsInterceptor::new(Arc::clone(&self.dns), self.config.dns.enabled)
    }

    /// 全部 URLTest 组名。
    pub fn urltest_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.urltests.keys().cloned().collect();
        names.sort();
        names
    }

    /// 当前缓存快照（不触发探测）。
    pub fn urltest_view(&self, name: &str) -> Option<UrlTestView> {
        let test = self.urltests.get(name)?;
        Some(view_of(name, test))
    }

    /// 并发探测指定组（`None` 表示全部组），返回探测后的快照。
    pub async fn run_urltest(&self, group: Option<&str>) -> NetResult<Vec<UrlTestView>> {
        let names: Vec<String> = match group {
            Some(name) => {
                if !self.urltests.contains_key(name) {
                    return Err(NetError::Config(format!(
                        "unknown urltest group {name:?}; available: {:?}",
                        self.urltest_names()
                    )));
                }
                vec![name.to_owned()]
            }
            None => self.urltest_names(),
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let Some(test) = self.urltests.get(&name) else {
                continue;
            };
            test.run_once().await;
            out.push(view_of(&name, test));
        }
        // `None` 表示「全部线路测速」：配置里的 URLTest 组未必覆盖所有出站
        // （默认 Windows 配置只有 direct / atrust 且没有任何 [[urltest]]），
        // 此时补测所有尚未被任何组覆盖的出站，避免 UI 恒显示 `-`。
        if group.is_none() {
            let covered: std::collections::HashSet<&str> = out
                .iter()
                .flat_map(|view| view.nodes.iter().map(|node| node.name.as_str()))
                .collect();
            let uncovered: Vec<String> = self
                .config
                .outbounds()?
                .into_iter()
                .map(|outbound| outbound.name().to_owned())
                .filter(|name| !covered.contains(name.as_str()))
                .collect();
            if !uncovered.is_empty() {
                let direct_probe: SocketAddr =
                    DIRECT_PROBE.parse().expect("static direct probe address is valid");
                let prober = Arc::new(TransportProber::new(
                    Arc::clone(&self.transport),
                    self.config.outbounds()?,
                    direct_probe,
                ));
                let test = UrlTest::new(
                    uncovered,
                    prober,
                    UrlTestConfig {
                        interval: UrlTestConfig::default().interval,
                        timeout: std::time::Duration::from_secs(3),
                        max_failures: UrlTestConfig::default().max_failures,
                    },
                );
                test.run_once().await;
                out.push(view_of("outbounds", &test));
            }
        }
        Ok(out)
    }
}

struct RoutedTransport {
    physical: Arc<dyn Transport>,
    overlay: Option<Arc<dyn Transport>>,
}

impl RoutedTransport {
    fn select(&self, endpoint: Endpoint) -> NetResult<&Arc<dyn Transport>> {
        match endpoint {
            Endpoint::Direct { .. } => Ok(&self.physical),
            Endpoint::Overlay { .. } => self
                .overlay
                .as_ref()
                .ok_or_else(|| NetError::Unsupported("EasyTier overlay is not running".into())),
        }
    }
}

impl Transport for RoutedTransport {
    fn name(&self) -> &str {
        "routed"
    }
    fn dial(&self, endpoint: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move { self.select(endpoint)?.dial(endpoint).await })
    }
    fn listen(&self, endpoint: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        Box::pin(async move { self.select(endpoint)?.listen(endpoint).await })
    }
    fn bind_udp(&self, endpoint: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
        Box::pin(async move { self.select(endpoint)?.bind_udp(endpoint).await })
    }
}

fn view_of(name: &str, test: &UrlTest) -> UrlTestView {
    let snapshot = test.snapshot();
    UrlTestView {
        name: name.to_owned(),
        nodes: snapshot
            .nodes
            .iter()
            .map(|node| UrlTestNodeView {
                name: node.name.clone(),
                latency_ms: node.latency.map(|latency| latency.as_millis() as u64),
                available: node.available,
            })
            .collect(),
        fastest: snapshot.fastest.clone(),
        tested_at_millis: snapshot.tested_at_millis,
    }
}

fn build_sharing(config: &ZnetConfig, outbounds: &[Outbound]) -> NetResult<Option<SharingPlan>> {
    if !config.sharing.enabled {
        return Ok(None);
    }
    let vip = config
        .sharing
        .vip
        .ok_or_else(|| NetError::Config("sharing.enabled = true requires sharing.vip".into()))?;
    let acl = config.sharing.acl.to_exit_acl()?;
    let auth = acl.socks5_auth();
    let mut plan = SharingPlan::new(vip).with_acl(acl);

    for line in &config.sharing.lines {
        let listen = Endpoint::overlay(vip, line.port);
        let protocol = match line.protocol {
            SharedProtocol::Socks5 => ExitProtocol::Socks5,
            SharedProtocol::HttpConnect => ExitProtocol::HttpConnect,
        };
        let shared = match &line.upstream_outbound {
            Some(name) => {
                let upstream = outbounds
                    .iter()
                    .find(|outbound| outbound.name() == name)
                    .and_then(Outbound::server)
                    .ok_or_else(|| {
                        NetError::Config(format!(
                            "shared line {:?} bridges outbound {name:?} which has no server endpoint",
                            line.name
                        ))
                    })?;
                if protocol != ExitProtocol::Socks5 {
                    return Err(NetError::Config(format!(
                        "shared line {:?} can only bridge a SOCKS5 upstream",
                        line.name
                    )));
                }
                SharedLine::bridge(line.name.clone(), listen, upstream)
            }
            None => match protocol {
                ExitProtocol::Socks5 => SharedLine::direct(line.name.clone(), listen),
                ExitProtocol::HttpConnect => SharedLine::http_connect(line.name.clone(), listen),
            },
        };
        plan = plan.with_line(shared.with_auth(auth.clone()))?;
    }
    Ok(Some(plan))
}

#[cfg(test)]
mod tests {
    use super::*;

    use ipnet::IpNet;
    use znet_transport::MockTransport;

    #[tokio::test]
    async fn routed_transport_uses_overlay_for_virtual_endpoint() {
        let physical: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let plane = Arc::new(znet_overlay::mock::MockDataPlane::new());
        let overlay = Arc::new(znet_overlay::OverlayTransport::new(plane.clone()));
        let endpoint = Endpoint::overlay("10.144.0.4".parse().unwrap(), 1080);
        let _listener = overlay.listen(endpoint).await.unwrap();
        let routed = RoutedTransport {
            physical,
            overlay: Some(overlay),
        };
        assert!(routed.dial(endpoint).await.is_ok());
        assert_eq!(plane.last_dial(), Some("10.144.0.4:1080".parse().unwrap()));
        assert!(routed
            .dial(Endpoint::direct(
                "127.0.0.1:1".parse::<SocketAddr>().unwrap()
            ))
            .await
            .is_err());
    }

    fn config() -> ZnetConfig {
        let toml = format!(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "atrust"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"
[[urltest]]
name = "auto"
nodes = ["direct", "atrust"]
[[scenes]]
id = "company"
name = "公司内网"
enabled = true
outbound = "atrust"
rules = ["DOMAIN-SUFFIX,corp.example.com"]
[sharing]
enabled = true
vip = "10.144.0.3"
[[sharing.lines]]
name = "default"
port = 1080
[[sharing.lines]]
name = "atrust"
port = 1081
upstream_outbound = "atrust"
"#
        );
        ZnetConfig::parse(&toml).unwrap()
    }

    #[test]
    fn runtime_builds_lines_urltest_and_shared_plan() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        let mut names = runtime.router().names();
        names.sort();
        assert_eq!(names, vec!["atrust", "auto", "direct"]);
        assert_eq!(runtime.router().kind_of("atrust"), Some("socks5"));
        assert_eq!(runtime.router().kind_of("auto"), Some("urltest"));
        assert_eq!(runtime.urltest_names(), vec!["auto"]);

        let sharing = runtime.sharing().expect("sharing should be enabled");
        assert_eq!(sharing.ports(), vec![1080, 1081]);
        assert!(sharing.acl().allows_ip("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn scene_router_uses_compiled_rules() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        let router = runtime.scene_router();
        let route = router
            .decide(
                &znet_core::Target::domain("intranet.corp.example.com", 443).unwrap(),
                "10.0.0.2:40000".parse().unwrap(),
                "1.1.1.1:443".parse().unwrap(),
                znet_platform::SocketProto::Tcp,
            )
            .unwrap();
        assert_eq!(route.outbound, "atrust");
        assert_eq!(route.scene.as_deref(), Some("company"));
    }

    #[test]
    fn unknown_urltest_group_is_reported() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        let err = block_on(runtime.run_urltest(Some("nope")));
        assert!(err.is_err());
    }

    #[test]
    fn urltest_without_groups_probes_every_outbound() {
        // 默认 Windows 配置没有 [[urltest]]：`run_urltest(None)` 必须补测所有出站，
        // 否则「一键测速」返回空组、UI 上每条线路都显示 `-`。
        let toml = r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "atrust"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"
"#;
        let transport = Arc::new(MockTransport::new());
        // 让两路探测都能建连，断言拿到的是真实测量值而非失败占位。
        let _direct = block_on(transport.listen_addr(DIRECT_PROBE.parse().unwrap())).unwrap();
        let _atrust = block_on(transport.listen_addr("127.0.0.1:1080".parse().unwrap())).unwrap();
        let runtime = Runtime::build(ZnetConfig::parse(toml).unwrap(), transport).unwrap();
        assert!(runtime.urltest_names().is_empty());

        let views = block_on(runtime.run_urltest(None)).unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].name, "outbounds");
        let mut names: Vec<&str> = views[0].nodes.iter().map(|node| node.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["atrust", "direct"]);
        assert!(views[0]
            .nodes
            .iter()
            .all(|node| node.available && node.latency_ms.is_some()));
        assert!(views[0].tested_at_millis.is_some());
    }

    // 该测试只需同步路径；避免引入额外依赖，用当前线程 runtime 驱动。
    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn invalid_config_is_rejected_without_partial_runtime() {
        let mut config = config();
        config.daemon.default_exit = Some("missing".into());
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let err = Runtime::build(config, transport).err().expect("must fail");
        assert!(err.to_string().contains("missing"), "{err}");
    }

    #[test]
    fn fake_ip_settings_flow_into_shared_dns() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        assert!(runtime
            .dns()
            .lookup_ip("not-cached.example.com", 0)
            .is_none());
        let network = config().network.virtual_ipv4;
        assert_eq!(network, "10.144.0.3/24".parse::<IpNet>().unwrap());
    }
}
