//! 运行期装配：把校验通过的 [`ZnetConfig`] 变成可拨号的线路表、规则引擎、
//! 内置 DNS、URLTest 组与共享编排。
//!
//! 这一层是 Wave 2.5 的「合流点」：`znetd --dry-run` 与真实模式共用同一份
//! [`Runtime`]，因此空跑验证过的配置就是运行期真正使用的配置。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use znet_core::{Endpoint, NetError, NetResult, Outbound};
#[cfg(not(target_os = "windows"))]
use znet_platform::MacProcessResolver;
use znet_platform::ProcessResolver;
use znet_proxy::exit::ExitProtocol;
use znet_proxy::rules::{RuleEngine, RuleTable};
use znet_proxy::urltest::{NodeLatencyCache, Prober, UrlTest, UrlTestConfig};
use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn};
use znet_transport::{HostResolver, Transport};

use crate::config::{SharedProtocol, ZnetConfig};
use crate::dns_resolver::{
    build_direct_dns_upstreams, build_proxy_dns_tiers, DirectDnsResolver, SplitDnsResolver,
    DEFAULT_TIMEOUT,
};
use crate::forward::{Line, LineRouter};
use crate::pipeline::{DnsInterceptor, SceneRouter, SharedDns};
use crate::sharing::{SharedLine, SharingPlan};

/// URLTest 直连探测目标（`Direct` 线路没有服务端端点时用它测 RTT）。
pub const DIRECT_PROBE: &str = "1.1.1.1:80";
pub const DEFAULT_PROBE_CONCURRENCY: usize = 16;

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
    pub tested_at_millis: Option<i64>,
    pub latency_ms: Option<u64>,
    pub available: bool,
}

/// 运行期装配结果。
#[derive(Clone)]
pub struct Runtime {
    config: ZnetConfig,
    links: Arc<crate::desktop_links::Links>,
    early_dns: crate::desktop_links::EarlyDns,
    transport: Arc<dyn Transport>,
    dns: Arc<SharedDns>,
    direct_resolver: Arc<DirectDnsResolver>,
    proxy_resolver: Arc<DirectDnsResolver>,
    split_proxy_resolver: Arc<SplitDnsResolver>,
    physical_dns: Arc<RwLock<Vec<SocketAddr>>>,
    configured_dns: Vec<SocketAddr>,
    dns_filter_patterns: Vec<String>,
    latency_cache: Arc<NodeLatencyCache>,
    rules: Arc<RuleEngine>,
    scene_router: SceneRouter,
    router: Arc<LineRouter>,
    urltests: HashMap<String, Arc<UrlTest>>,
    sharing: Option<SharingPlan>,
    subscriptions: Arc<HashMap<String, znet_sub::SubscriptionCache>>,
    probe_limit: Arc<tokio::sync::Semaphore>,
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

    /// 同 [`Runtime::build_with_overlay`]，但显式指定原始物理网卡 DNS。
    ///
    /// `physical_dns` 为空时退回配置里的 `dns.upstreams`（再退回 223.5.5.5）。
    pub fn build_with_overlay_and_dns(
        config: ZnetConfig,
        physical: Arc<dyn Transport>,
        overlay: Option<Arc<dyn Transport>>,
        physical_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        Self::build_with_overlay_slot(
            config,
            physical,
            Arc::new(RwLock::new(overlay)),
            physical_dns,
        )
    }

    pub fn build_with_overlay_slot(
        config: ZnetConfig,
        physical: Arc<dyn Transport>,
        overlay: OverlaySlot,
        physical_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        Self::build_with_dns(
            config,
            Arc::new(RoutedTransport { physical, overlay }),
            physical_dns,
        )
    }

    /// 按配置装配；`transport` 是物理 / 覆盖网传输的唯一入口。
    pub fn build(config: ZnetConfig, transport: Arc<dyn Transport>) -> NetResult<Self> {
        Self::build_with_dns(config, transport, Vec::new())
    }

    /// 同 [`Runtime::build`]，但显式指定原始物理网卡 DNS。
    pub fn build_with_dns(
        config: ZnetConfig,
        transport: Arc<dyn Transport>,
        physical_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        let runtime = Self::build_inner(
            config,
            transport,
            Arc::new(RwLock::new(physical_dns)),
            Arc::new(tokio::sync::Semaphore::new(DEFAULT_PROBE_CONCURRENCY)),
            None,
        )?;
        runtime.apply_dns_filter();
        Ok(runtime)
    }

    /// `previous` 为 `Some` 时复用同一个 [`SharedDns`]（`reload` 路径），
    /// 只更新白名单，不再新建 `FakeIpPool`——否则存量
    /// 「假 IP -> 域名」映射会整体丢失，已建立的连接反查不到域名。
    fn build_inner(
        config: ZnetConfig,
        transport: Arc<dyn Transport>,
        physical_dns: Arc<RwLock<Vec<SocketAddr>>>,
        probe_limit: Arc<tokio::sync::Semaphore>,
        previous: Option<&Self>,
    ) -> NetResult<Self> {
        config.validate()?;
        let mut outbounds = config.outbounds()?;
        let mut subscriptions = HashMap::new();
        for sub in &config.subscriptions {
            let path = config
                .subscription_cache_dir()
                .join(format!("{}.json", sub.id));
            if path.exists() {
                let cache = znet_sub::SubscriptionCache::load(&path)?;
                if cache.id != sub.id || cache.nodes.len() > znet_sub::MAX_NODES {
                    return Err(NetError::Config(
                        "subscription cache identity or node limit mismatch".into(),
                    ));
                }
                for node in &cache.nodes {
                    if !node.outbound_name.starts_with(&format!("sub:{}/", sub.id))
                        || node.outbound.name() != node.outbound_name
                    {
                        return Err(NetError::Config(
                            "invalid cached subscription node name".into(),
                        ));
                    }
                }
                if sub.enabled {
                    outbounds.extend(cache.nodes.iter().map(|n| n.outbound.clone()));
                }
                subscriptions.insert(sub.id.clone(), cache);
            }
        }
        let latency_cache = match previous {
            None => Arc::new(NodeLatencyCache::new()),
            Some(old) => {
                // 旧运行时仍可能在测速，发布新运行时前就要隔离被替换的节点。
                let lines: HashMap<_, _> = config
                    .outbounds
                    .iter()
                    .map(|line| (line.name(), line))
                    .collect();
                let removed = old
                    .subscriptions
                    .iter()
                    .filter(|(id, before)| subscriptions.get(*id) != Some(*before))
                    .flat_map(|(_, cache)| cache.nodes.iter().map(|n| n.outbound_name.as_str()))
                    .chain(
                        old.config
                            .outbounds
                            .iter()
                            .filter(|line| lines.get(line.name()).copied() != Some(*line))
                            .map(|line| line.name()),
                    )
                    .collect();
                old.latency_cache.without_nodes(&removed)
            }
        };
        let configured_dns = config.dns.upstream_addrs().unwrap_or_default();
        let timeout = match config.dns.upstream_timeout_millis {
            0 => DEFAULT_TIMEOUT,
            millis => std::time::Duration::from_millis(millis),
        };
        let physical_dns_snapshot = physical_dns.read().unwrap().clone();
        let direct_dns = build_direct_dns_upstreams(&physical_dns_snapshot, &configured_dns);
        let direct_key = if config.outbounds.iter().any(|outbound| {
            outbound.name() == "direct"
                && !matches!(outbound, crate::config::OutboundConfig::Direct { .. })
        }) || config.urltest.iter().any(|group| group.name == "direct")
        {
            // Keep existing named routes intact when a legacy config uses this name for a proxy.
            "\0bypass-direct"
        } else {
            "direct"
        };
        let mut cidrs =
            crate::desktop_links::remaining_bypasses(&config, config.bypass.effective_cidrs())?;
        for cidr in crate::bypass::DEFAULT_BYPASS {
            let cidr = cidr.parse().expect("valid built-in bypass CIDR");
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
        let mut scenes =
            vec![
                znet_core::SceneRuleGroup::enabled("__bypass__", "旁路直连", direct_key)
                    .with_rules(cidrs.iter().map(|cidr| {
                        let kind = if cidr.addr().is_ipv6() {
                            "IP-CIDR6"
                        } else {
                            "IP-CIDR"
                        };
                        format!("{kind},{cidr},no-resolve")
                    })),
            ];
        scenes.extend(config.scenes());
        for subscription in [false, true] {
            for group in config
                .scene_groups
                .iter()
                .filter(|group| group.is_subscription() == subscription)
            {
                scenes.extend(group.effective_scenes().map(|scene| {
                    let mut scene = scene.clone();
                    scene.id = format!("{}/{}", group.id, scene.id);
                    scene.name = format!("{} · {}", group.name, scene.name);
                    if subscription && scene.outbound == "direct" {
                        scene.outbound = direct_key.into();
                    }
                    scene
                }));
            }
        }
        let default_exit = config.default_exit();

        let direct_resolver = Arc::new(DirectDnsResolver::new(
            Arc::clone(&transport),
            direct_dns,
            timeout,
        ));
        let (primary_dns, fallback_dns) =
            build_proxy_dns_tiers(&configured_dns, &physical_dns_snapshot);
        let proxy_resolver = Arc::new(
            DirectDnsResolver::new(Arc::clone(&transport), primary_dns, timeout)
                .with_fallback_upstreams(fallback_dns),
        );
        let mut dns_filter_patterns = config.dns.effective_fake_ip_filter();
        let split_proxy_resolver = Arc::new(SplitDnsResolver::new(
            Arc::clone(&direct_resolver),
            Arc::clone(&proxy_resolver),
            &dns_filter_patterns,
        ));
        let resolver: Arc<dyn HostResolver> = split_proxy_resolver.clone();
        let mut router = LineRouter::new();
        let links = previous.map(|old| old.links.clone()).unwrap_or_default();
        let bindings: HashMap<_, _> = crate::desktop_links::configured(&config).collect();
        for outbound in &outbounds {
            if let Some(id) = bindings.get(outbound.name()) {
                router.insert(
                    outbound.name().to_owned(),
                    Line::Interface {
                        links: Arc::clone(&links),
                        id: id.to_string(),
                    },
                );
                continue;
            }
            router.insert(
                outbound.name().to_owned(),
                Line::from_outbound_with_resolvers(
                    Arc::clone(&transport),
                    outbound,
                    Some(direct_resolver.clone()),
                    Arc::clone(&resolver),
                )?,
            );
        }
        if !outbounds
            .iter()
            .any(|outbound| outbound.name() == direct_key)
        {
            router.insert(
                direct_key.to_owned(),
                Line::from_outbound_with_resolvers(
                    Arc::clone(&transport),
                    &Outbound::Direct(znet_core::DirectOutbound::new(direct_key)),
                    Some(direct_resolver.clone()),
                    Arc::clone(&resolver),
                )?,
            );
        }
        let mut urltests = HashMap::new();
        for group in &config.urltest {
            let prober = Arc::new(ProxyHttpProber::new(
                Arc::clone(&transport),
                outbounds.clone(),
                Arc::clone(&resolver),
                &group.url,
                Arc::clone(&probe_limit),
            )?);
            let test = Arc::new(
                UrlTest::new(
                    group.nodes.clone(),
                    prober,
                    UrlTestConfig {
                        interval: group.interval(),
                        timeout: group.timeout(),
                        max_failures: group.max_failures,
                    },
                )
                .with_latency_cache(Arc::clone(&latency_cache)),
            );
            router.insert_urltest(group.name.clone(), group.nodes.clone(), Arc::clone(&test));
            urltests.insert(group.name.clone(), test);
        }
        let sub_prober = Arc::new(ProxyHttpProber::new(
            Arc::clone(&transport),
            outbounds.clone(),
            Arc::clone(&resolver),
            "http://www.gstatic.com/generate_204",
            Arc::clone(&probe_limit),
        )?);
        for sub in config.subscriptions.iter().filter(|s| s.enabled) {
            let Some(cache) = subscriptions.get(&sub.id) else {
                continue;
            };
            let mut groups = vec![(
                format!("sub:{}", sub.id),
                cache
                    .nodes
                    .iter()
                    .map(|n| n.outbound_name.clone())
                    .collect::<Vec<_>>(),
                if sub.select_mode == znet_sub::SelectMode::ManualSelect {
                    sub.selected_node
                        .clone()
                        .or_else(|| cache.nodes.first().map(|n| n.outbound_name.clone()))
                } else {
                    None
                },
            )];
            if sub.region_groups {
                for region in &cache.regions {
                    groups.push((
                        region.group_name.clone(),
                        region.nodes.clone(),
                        sub.region_selections.get(&region.code).cloned(),
                    ));
                }
            }
            for (name, nodes, selected) in groups {
                if nodes.is_empty() {
                    continue;
                }
                let test = Arc::new(
                    UrlTest::new(nodes.clone(), sub_prober.clone(), UrlTestConfig::default())
                        .with_latency_cache(Arc::clone(&latency_cache)),
                );
                urltests.insert(name.clone(), Arc::clone(&test));
                if let Some(selected) = selected {
                    let selected = if nodes.contains(&selected) {
                        selected
                    } else {
                        nodes[0].clone()
                    };
                    router.insert_select(name, nodes, selected);
                } else {
                    router.insert_urltest(name, nodes, test);
                }
            }
        }
        if let Some(name) = &default_exit {
            router.set_default(name.clone());
        }

        let rules = Arc::new(RuleEngine::new(RuleTable::compile(
            &scenes,
            default_exit.clone(),
        )?));
        let dns = previous
            .map(|old| Arc::clone(&old.dns))
            .unwrap_or_else(|| Arc::new(SharedDns::from_config(&config.dns)));
        dns_filter_patterns.extend(rules.snapshot().active_fake_ip_filter());
        let early_dns = crate::desktop_links::EarlyDns::compile(
            &config,
            &rules.snapshot(),
            &dns_filter_patterns,
        )?;
        // Endpoint resolution uses split_proxy_resolver on the underlay. The
        // same name in an application's query must still receive Fake-IP.
        let process = if config.daemon.process_matching {
            #[cfg(target_os = "windows")]
            let resolver: Arc<dyn ProcessResolver> =
                Arc::new(znet_platform::CachedProcessResolver::new(
                    Arc::new(znet_platform::windows::WindowsProcessResolver::new(
                        Arc::new(znet_platform::windows::SystemIpHelper),
                    )),
                    std::time::Duration::from_secs(3),
                    1024,
                ));
            #[cfg(not(target_os = "windows"))]
            let resolver: Arc<dyn ProcessResolver> = Arc::new(MacProcessResolver::new());
            Some(resolver)
        } else {
            None
        };
        let sharing = build_sharing(&config, &outbounds)?;

        let scene_router =
            SceneRouter::with_optional_process(Arc::clone(&rules), process, Arc::clone(&dns));
        Ok(Self {
            config,
            transport,
            dns,
            links,
            early_dns,
            direct_resolver,
            proxy_resolver,
            split_proxy_resolver,
            physical_dns,
            configured_dns,
            dns_filter_patterns,
            latency_cache,
            rules,
            scene_router,
            router: Arc::new(router),
            urltests,
            sharing,
            subscriptions: Arc::new(subscriptions),
            probe_limit,
        })
    }

    /// 用新配置重建（`reload` 用）；任何校验失败都保留旧运行期。
    pub fn rebuild(&self, config: ZnetConfig) -> NetResult<Self> {
        let runtime = self.prepare_rebuild(config)?;
        runtime.apply_dns_filter();
        Ok(runtime)
    }

    pub(crate) fn prepare_rebuild(&self, mut config: ZnetConfig) -> NetResult<Self> {
        if config.source_path.is_none() {
            config.source_path = self.config.source_path.clone();
        }
        Self::build_inner(
            config,
            Arc::clone(&self.transport),
            Arc::clone(&self.physical_dns),
            Arc::clone(&self.probe_limit),
            Some(self),
        )
    }

    pub fn subscriptions(&self) -> &HashMap<String, znet_sub::SubscriptionCache> {
        &self.subscriptions
    }
    pub fn all_outbounds(&self) -> NetResult<Vec<Outbound>> {
        let mut out = self.config.outbounds()?;
        out.extend(
            self.subscriptions
                .values()
                .filter(|c| {
                    self.config
                        .subscriptions
                        .iter()
                        .any(|s| s.id == c.id && s.enabled)
                })
                .flat_map(|c| c.nodes.iter().map(|n| n.outbound.clone())),
        );
        Ok(out)
    }
    pub fn subscription_fetcher(
        &self,
        routes: znet_overlay::OverlayRoutes,
    ) -> znet_sub::SubscriptionFetcher {
        let mut blocked = routes.home_subnets();
        blocked.extend(routes.virtual_ipv4());
        blocked.extend(&self.config.network.subnets);
        blocked.push(self.config.network.virtual_ipv4);
        let guard = Arc::new(FetchGuard {
            transport: self.transport.clone(),
            router: self.router.clone(),
            resolver: self.split_proxy_resolver.clone(),
            blocked,
        });
        znet_sub::SubscriptionFetcher::new(guard.clone(), self.split_proxy_resolver.clone())
            .with_proxy(guard, self.config.default_exit())
    }
    /// Resolve the concrete non-direct proxy node name for updater fallback dialing.
    /// Returns `None` if no line is registered, a group has no registered node, or
    /// the resolved node is a `Direct` outbound.
    pub fn resolve_proxy_exit(&self) -> Option<String> {
        let exit = self.config.default_exit();
        let requested = self.router.requested_name(exit.as_deref()).ok()?;
        let concrete = self.router.resolve_node(&requested)?;
        let is_direct = self.config.outbounds.iter().any(|outbound| {
            outbound.name() == concrete
                && matches!(
                    outbound,
                    crate::config::OutboundConfig::Direct { .. }
                        | crate::config::OutboundConfig::DirectInterface { .. }
                )
        });
        (!is_direct).then_some(concrete)
    }
    /// Whether the runtime currently has a concrete non-direct proxy exit available.
    pub fn has_proxy_exit(&self) -> bool {
        self.resolve_proxy_exit().is_some()
    }
    /// Dial a remote host:port via the active concrete proxy exit (used as updater fallback).
    pub async fn dial_proxy(&self, host: &str, port: u16) -> NetResult<BoxStreamConn> {
        let node = self
            .resolve_proxy_exit()
            .ok_or_else(|| NetError::Config("no proxy exit available".into()))?;
        let host = host.trim_matches(['[', ']']);
        let target = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => znet_core::Target::Ip(std::net::SocketAddr::new(ip, port)),
            Err(_) => znet_core::Target::domain(host, port)?,
        };
        self.router
            .dial(Some(&node), &target)
            .await
            .map(|(_, conn)| conn)
    }
    pub fn guards_early_dns(&self, host: &str) -> bool {
        self.early_dns.needs_guard(host)
    }

    pub async fn guarded_dns_reply(
        &self,
        q: &znet_stack::dns::DnsQuery,
    ) -> (Vec<u8>, Option<crate::desktop_links::DnsGuard>) {
        self.early_dns
            .answer(q, &self.links, &self.rules.snapshot())
            .await
    }

    pub fn links(&self) -> &Arc<crate::desktop_links::Links> {
        &self.links
    }

    /// 原始配置。
    pub fn config(&self) -> &ZnetConfig {
        &self.config
    }

    /// 绕过 TUN 的服务端域名解析器。
    pub fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    pub(crate) fn with_added_fake_ip_filter(&self, pattern: &str) -> NetResult<Self> {
        let mut runtime = self.clone();
        runtime.config.dns.fake_ip_filter.push(pattern.to_owned());
        runtime.dns_filter_patterns.push(pattern.to_owned());
        runtime.early_dns = crate::desktop_links::EarlyDns::compile(
            &runtime.config,
            &runtime.rules.snapshot(),
            &runtime.dns_filter_patterns,
        )?;
        Ok(runtime)
    }

    pub(crate) fn apply_dns_filter(&self) {
        self.dns.replace_filter(&self.dns_filter_patterns);
    }

    pub fn direct_dns(&self) -> Vec<SocketAddr> {
        self.direct_resolver.upstreams()
    }

    pub fn update_physical_dns(&self, servers: Vec<SocketAddr>) {
        let mut physical_dns = self.physical_dns.write().unwrap();
        *physical_dns = servers;
        self.direct_resolver
            .update_upstreams(build_direct_dns_upstreams(
                &physical_dns,
                &self.configured_dns,
            ));
        let (primary_dns, fallback_dns) =
            build_proxy_dns_tiers(&self.configured_dns, &physical_dns);
        self.proxy_resolver
            .update_tiered_upstreams(primary_dns, fallback_dns);
    }

    pub fn direct_line(&self) -> Line {
        Line::Direct {
            transport: Arc::clone(&self.transport),
            resolver: Some(self.direct_resolver.clone()),
        }
    }

    pub fn latency_cache(&self) -> &Arc<NodeLatencyCache> {
        &self.latency_cache
    }

    /// 内置 fake-ip DNS。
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

    /// 场景路由，共享进程查询的并发配额与诊断计数。
    pub fn scene_router(&self) -> SceneRouter {
        self.scene_router.clone()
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

    pub async fn run_urltest_selected(
        &self,
        group: Option<&str>,
        nodes: Option<&[String]>,
    ) -> NetResult<Vec<UrlTestView>> {
        let Some(nodes) = nodes.filter(|n| !n.is_empty()) else {
            return self.run_urltest(group).await;
        };
        let outbounds = self.all_outbounds()?;
        let known: std::collections::HashSet<_> = outbounds.iter().map(|o| o.name()).collect();
        let mut seen = std::collections::HashSet::new();
        let mut selected = Vec::new();
        for name in nodes {
            if crate::desktop_links::configured(&self.config).any(|(n, _)| n == name) {
                return Err(NetError::Unsupported(
                    "strict interface lines do not support the public speed test".into(),
                ));
            }
            if !known.contains(name.as_str()) {
                return Err(NetError::Config(format!("unknown outbound {name:?}")));
            }
            if seen.insert(name) {
                selected.push(name.clone());
            }
        }
        for name in &selected {
            self.latency_cache.remove(name);
        }
        Ok(vec![self.probe_nodes(selected, outbounds).await?])
    }

    async fn probe_nodes(
        &self,
        nodes: Vec<String>,
        outbounds: Vec<Outbound>,
    ) -> NetResult<UrlTestView> {
        let prober = Arc::new(ProxyHttpProber::new(
            Arc::clone(&self.transport),
            outbounds,
            self.split_proxy_resolver.clone(),
            "http://www.gstatic.com/generate_204",
            Arc::clone(&self.probe_limit),
        )?);
        let test = UrlTest::new(
            nodes,
            prober,
            UrlTestConfig {
                interval: UrlTestConfig::default().interval,
                timeout: std::time::Duration::from_secs(3),
                max_failures: UrlTestConfig::default().max_failures,
            },
        )
        .with_latency_cache(Arc::clone(&self.latency_cache));
        test.run_once().await;
        Ok(view_of("outbounds", &test))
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
            if group.is_some() {
                for node in test.snapshot().nodes {
                    self.latency_cache.remove(&node.name);
                }
            }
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
                .all_outbounds()?
                .into_iter()
                .map(|outbound| outbound.name().to_owned())
                .filter(|name| {
                    !covered.contains(name.as_str())
                        && !crate::desktop_links::configured(&self.config).any(|(n, _)| n == name)
                })
                .collect();
            if !uncovered.is_empty() {
                out.push(self.probe_nodes(uncovered, self.all_outbounds()?).await?);
            }
        }
        Ok(out)
    }
}

// Enforce the destination policy at the final IP dial, including every redirect.
// Proxy requests use the checked literal IP so the proxy cannot resolve it again.
struct FetchGuard {
    transport: Arc<dyn Transport>,
    router: Arc<LineRouter>,
    resolver: Arc<dyn HostResolver>,
    blocked: Vec<ipnet::IpNet>,
}
impl Transport for FetchGuard {
    fn name(&self) -> &str {
        "subscription"
    }
    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            crate::subscriptions::public_destination(dst.ip(), &self.blocked)?;
            self.transport.dial(dst).await
        })
    }
    fn listen(&self, _: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        Box::pin(async { Err(NetError::Unsupported("subscription listen".into())) })
    }
    fn bind_udp(&self, _: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
        Box::pin(async { Err(NetError::Unsupported("subscription UDP".into())) })
    }
}
impl znet_sub::ProxyDialer for FetchGuard {
    fn dial<'a>(
        &'a self,
        name: &'a str,
        target: &'a znet_core::Target,
    ) -> BoxFuture<'a, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            let ip = match target.as_socket_addr() {
                Some(a) => a.ip(),
                None => self.resolver.resolve(&target.host()).await?,
            };
            crate::subscriptions::public_destination(ip, &self.blocked)?;
            self.router
                .dial(
                    Some(name),
                    &znet_core::Target::Ip((ip, target.port()).into()),
                )
                .await
                .map(|(_, c)| c)
        })
    }
}

/// Measures an HTTP 204 round trip through the actual outbound protocol.
pub struct ProxyHttpProber {
    probe_url: String,
    lines: HashMap<String, Line>,
    target: znet_core::Target,
    host: String,
    path: String,
    tls: bool,
    limit: Arc<tokio::sync::Semaphore>,
}
impl ProxyHttpProber {
    pub fn new(
        transport: Arc<dyn Transport>,
        outbounds: Vec<Outbound>,
        resolver: Arc<dyn HostResolver>,
        probe_url: &str,
        limit: Arc<tokio::sync::Semaphore>,
    ) -> NetResult<Self> {
        let url =
            url::Url::parse(probe_url).map_err(|_| NetError::Config("invalid probe URL".into()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(NetError::Config("probe URL must be HTTP(S)".into()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| NetError::Config("probe URL missing host".into()))?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| NetError::Config("probe URL missing port".into()))?;
        let target = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => znet_core::Target::ip(SocketAddr::new(ip, port)),
            Err(_) => znet_core::Target::domain(&host, port)?,
        };
        let mut lines = HashMap::new();
        for outbound in outbounds {
            lines.insert(
                outbound.name().to_owned(),
                Line::from_outbound_with_resolvers(
                    Arc::clone(&transport),
                    &outbound,
                    Some(Arc::clone(&resolver)),
                    Arc::clone(&resolver),
                )?,
            );
        }
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        Ok(Self {
            probe_url: probe_url.to_owned(),
            lines,
            target,
            host,
            path,
            tls: url.scheme() == "https",
            limit,
        })
    }
}
impl Prober for ProxyHttpProber {
    fn cache_target(&self) -> Option<&str> {
        Some(&self.probe_url)
    }

    fn limit(&self) -> Option<&tokio::sync::Semaphore> {
        Some(&self.limit)
    }

    fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<std::time::Duration>> {
        Box::pin(async move {
            let line = self
                .lines
                .get(node)
                .ok_or_else(|| NetError::Config("unknown probe node".into()))?;
            let start = std::time::Instant::now();
            let conn = line.connect(&self.target).await?;
            znet_sub::probe_http_204(conn, &self.host, &self.path, self.tls).await?;
            Ok(start.elapsed())
        })
    }
}

pub type OverlaySlot = Arc<RwLock<Option<Arc<dyn Transport>>>>;

struct RoutedTransport {
    physical: Arc<dyn Transport>,
    overlay: OverlaySlot,
}

impl RoutedTransport {
    fn select(&self, endpoint: Endpoint) -> NetResult<Arc<dyn Transport>> {
        match endpoint {
            Endpoint::Direct { .. } => Ok(self.physical.clone()),
            Endpoint::Overlay { .. } => self
                .overlay
                .read()
                .expect("overlay lock poisoned")
                .clone()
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
    fn bind_std_udp(&self, local: SocketAddr) -> NetResult<std::net::UdpSocket> {
        self.physical.bind_std_udp(local)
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
                tested_at_millis: node.tested_at_millis,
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
            overlay: Default::default(),
        };
        assert!(routed.dial(endpoint).await.is_err());
        *routed.overlay.write().unwrap() = Some(overlay);
        assert!(routed.dial(endpoint).await.is_ok());
        *routed.overlay.write().unwrap() = None;
        assert!(routed.dial(endpoint).await.is_err());
        assert_eq!(plane.last_dial(), Some("10.144.0.4:1080".parse().unwrap()));
        assert!(routed
            .dial(Endpoint::direct(
                "127.0.0.1:1".parse::<SocketAddr>().unwrap()
            ))
            .await
            .is_err());
    }

    fn config() -> ZnetConfig {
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
"#;
        ZnetConfig::parse(toml).unwrap()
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

    #[tokio::test]
    async fn selected_node_does_not_probe_siblings() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        let views = rt
            .run_urltest_selected(Some("auto"), Some(&["atrust".into()]))
            .await
            .unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].nodes.len(), 1);
        assert_eq!(views[0].nodes[0].name, "atrust");
        assert!(rt.latency_cache().get("atrust").is_some());
        assert!(rt.latency_cache().get("direct").is_none());
    }

    #[tokio::test]
    async fn selected_nodes_are_deduplicated() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        let views = rt
            .run_urltest_selected(
                None,
                Some(&["direct".into(), "atrust".into(), "direct".into()]),
            )
            .await
            .unwrap();
        assert_eq!(views[0].nodes.len(), 2);
        for name in ["direct", "atrust"] {
            assert!(rt.latency_cache().get(name).is_some());
        }
    }

    #[tokio::test]
    async fn unknown_node_rejects_entire_batch() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        rt.latency_cache().insert(
            "atrust",
            znet_proxy::urltest::NodeLatency {
                latency_ms: Some(9999),
                available: true,
                tested_at_millis: crate::pipeline::now_millis(),
            },
        );
        assert!(rt
            .run_urltest_selected(None, Some(&["atrust".into(), "bad".into()]))
            .await
            .is_err());
        assert_eq!(
            rt.latency_cache().get("atrust").and_then(|e| e.latency_ms),
            Some(9999)
        );
    }

    #[tokio::test]
    async fn selected_node_bypasses_latency_cache() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        rt.latency_cache().insert(
            "atrust",
            znet_proxy::urltest::NodeLatency {
                latency_ms: Some(9999),
                available: true,
                tested_at_millis: crate::pipeline::now_millis(),
            },
        );
        let views = rt
            .run_urltest_selected(None, Some(&["atrust".into()]))
            .await
            .unwrap();
        assert_eq!(views[0].nodes[0].name, "atrust");
        assert_ne!(views[0].nodes[0].latency_ms, Some(9999));
        assert_ne!(
            rt.latency_cache().get("atrust").and_then(|e| e.latency_ms),
            Some(9999)
        );
    }

    #[tokio::test]
    async fn batch_urltest_isolates_targets_on_the_same_node_in_both_orders() {
        for targets in [["ok", "bad"], ["bad", "ok"]] {
            let mut cfg = config();
            let mut group = cfg.urltest[0].clone();
            group.nodes = vec!["direct".into()];
            // All outbounds are covered, so the batch issues no extra public probes.
            cfg.outbounds.retain(|line| line.name() == "direct");
            cfg.daemon.default_exit = Some("direct".into());
            cfg.scenes.clear();
            cfg.sharing = Default::default();
            cfg.urltest = ["a", "b"]
                .into_iter()
                .zip(targets)
                .map(|(name, target)| {
                    let mut test = group.clone();
                    test.name = name.into();
                    test.url = format!("http://192.0.2.1/probe?case={target}");
                    test
                })
                .collect();

            let transport = Arc::new(MockTransport::new());
            let mut listener = transport
                .listen_addr("192.0.2.1:80".parse().unwrap())
                .await
                .unwrap();
            let server = tokio::spawn(async move {
                for target in targets {
                    let (mut conn, _) = listener.accept().await.unwrap();
                    let request = read_probe_request(&mut conn).await;
                    assert!(request
                        .starts_with(format!("GET /probe?case={target} HTTP/1.1\r\n").as_bytes()));
                    let status = if target == "ok" {
                        "204 No Content"
                    } else {
                        "503 Unavailable"
                    };
                    conn.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                        .await
                        .unwrap();
                }
            });
            let rt = Runtime::build(cfg, transport).unwrap();
            let views = rt.run_urltest(None).await.unwrap();
            assert_eq!(views.len(), 2);
            for (view, target) in views.iter().zip(targets) {
                assert_eq!(view.nodes[0].available, target == "ok");
                assert_eq!(
                    view.fastest.as_deref(),
                    (target == "ok").then_some("direct")
                );
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn explicit_group_bypasses_latency_cache() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        rt.latency_cache().insert(
            "direct",
            znet_proxy::urltest::NodeLatency {
                latency_ms: Some(9999),
                available: true,
                tested_at_millis: crate::pipeline::now_millis(),
            },
        );
        let views = rt.run_urltest(Some("auto")).await.unwrap();
        let direct = views[0].nodes.iter().find(|n| n.name == "direct").unwrap();
        assert_ne!(direct.latency_ms, Some(9999));
    }

    #[test]
    fn unknown_urltest_group_is_reported() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        let err = block_on(runtime.run_urltest(Some("nope")));
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn urltest_without_groups_probes_every_outbound() {
        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"
"#,
        )
        .unwrap();
        let transport = Arc::new(MockTransport::new());
        // Exercise HTTP through the actual SOCKS5 handshake and the direct route.
        let mut proxy = transport
            .listen_addr("127.0.0.1:1080".parse().unwrap())
            .await
            .unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut conn, _) = proxy.accept().await.unwrap();
            let server = znet_proxy::Socks5Server::no_auth(Arc::new(MockTransport::new()));
            let request = server.negotiate(&mut conn).await.unwrap();
            assert_eq!(
                request.target,
                znet_core::Target::domain("www.gstatic.com", 80).unwrap()
            );
            conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            reply_204(conn).await;
        });
        let mut direct = transport
            .listen_addr("192.0.2.1:80".parse().unwrap())
            .await
            .unwrap();
        let direct_task = tokio::spawn(async move {
            let (conn, _) = direct.accept().await.unwrap();
            reply_204(conn).await;
        });
        let resolver = Arc::new(znet_transport::StaticHostResolver::new([(
            "www.gstatic.com".into(),
            "192.0.2.1".parse().unwrap(),
        )]));
        let probe = ProxyHttpProber::new(
            transport,
            config.outbounds().unwrap(),
            resolver,
            "http://www.gstatic.com/generate_204",
            Arc::new(tokio::sync::Semaphore::new(8)),
        )
        .unwrap();
        let test = UrlTest::new(
            vec!["direct".into(), "atrust".into()],
            Arc::new(probe),
            UrlTestConfig::default(),
        );
        let view = test.run_once().await;
        assert!(view
            .nodes
            .iter()
            .all(|n| n.available && n.latency.is_some()));
        proxy_task.await.unwrap();
        direct_task.await.unwrap();
    }

    async fn read_probe_request(conn: &mut BoxStreamConn) -> Vec<u8> {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            assert_eq!(conn.read(&mut b).await.unwrap(), 1);
            request.push(b[0]);
        }
        request
    }

    async fn reply_204(mut conn: BoxStreamConn) {
        let request = read_probe_request(&mut conn).await;
        assert!(request.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
        conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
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
    fn domain_servers_are_validated_without_overriding_application_fake_ip() {
        let source = r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "proxy"
type = "socks5"
server = "Proxy.Example:1080"
transport = "direct"
[[urltest]]
name = "region"
nodes = ["proxy"]
"#;
        let config = ZnetConfig::parse(source).unwrap();
        let runtime = Runtime::build(config, Arc::new(MockTransport::new())).unwrap();
        let query = crate::dns_resolver::dns_a_query("proxy.example").unwrap();
        assert!(matches!(
            runtime.dns().handle_query(&query, 0).unwrap(),
            znet_stack::dns::DnsDecision::FakeIp { .. }
        ));
        assert!(ZnetConfig::parse(
            &source.replace(r#"transport = "direct""#, r#"transport = "overlay""#)
        )
        .unwrap()
        .validate()
        .is_err());
        assert!(
            ZnetConfig::parse(&source.replace("Proxy.Example:1080", "bad..name:1080"))
                .unwrap()
                .validate()
                .is_err()
        );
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

    #[tokio::test]
    async fn reload_updates_dns_used_by_urltest_and_preserves_raw_physical_dns() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let physical: SocketAddr = "192.168.0.1:53".parse().unwrap();
        let first: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let second: SocketAddr = "192.0.2.54:53".parse().unwrap();
        let mut physical_socket = transport
            .bind_udp(Endpoint::direct(physical))
            .await
            .unwrap();

        let mut dns_tasks = Vec::new();
        for (server, last_octet) in [(first, 5), (second, 6)] {
            let mut dns_socket = transport.bind_udp(Endpoint::direct(server)).await.unwrap();
            let mut http = transport
                .listen(Endpoint::direct(SocketAddr::from((
                    [192, 0, 2, last_octet],
                    80,
                ))))
                .await
                .unwrap();
            dns_tasks.push(tokio::spawn(async move {
                let mut buf = [0; 512];
                let (len, client) = dns_socket.recv_from(&mut buf).await.unwrap();
                let mut reply = buf[..len].to_vec();
                reply[2] = 0x81;
                reply[7] = 1;
                reply.extend_from_slice(&[
                    0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last_octet,
                ]);
                dns_socket.send_to(&reply, client).await.unwrap();
                let (conn, _) = http.accept().await.unwrap();
                reply_204(conn).await;
            }));
        }

        let mut initial = config();
        initial.urltest[0].url = "http://public.example/generate_204".into();
        initial.urltest[0].nodes = vec!["direct".into()];
        initial.dns.upstream_timeout_millis = 800;
        initial.dns.upstreams = vec![first.to_string()];
        let runtime =
            Arc::new(Runtime::build_with_dns(initial.clone(), transport, vec![physical]).unwrap());
        assert_eq!(runtime.proxy_resolver.upstreams(), [first]);
        assert_eq!(runtime.proxy_resolver.fallback_upstreams(), [physical]);
        let state = crate::state::DaemonState::new().with_runtime(Arc::clone(&runtime));
        assert!(runtime.run_urltest(Some("auto")).await.unwrap()[0].nodes[0].available);

        let mut next = initial;
        next.dns.upstreams = vec![second.to_string()];
        state.reload_config(&next).unwrap();
        let rebuilt = state.runtime().unwrap();
        assert_eq!(rebuilt.direct_dns(), [physical, second]);
        assert_eq!(rebuilt.proxy_resolver.upstreams(), [second]);
        assert_eq!(rebuilt.proxy_resolver.fallback_upstreams(), [physical]);
        assert_eq!(runtime.direct_dns(), [physical, first]);
        // Force a probe through the new resolver despite the shared latency cache.
        rebuilt.latency_cache().remove("direct");
        assert!(rebuilt.run_urltest(Some("auto")).await.unwrap()[0].nodes[0].available);
        assert!(Arc::ptr_eq(runtime.dns(), rebuilt.dns()));
        for task in dns_tasks {
            tokio::time::timeout(std::time::Duration::from_secs(2), task)
                .await
                .expect("expected a DNS query and HTTP probe on each configured upstream")
                .unwrap();
        }
        let mut buf = [0; 512];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(30),
                physical_socket.recv_from(&mut buf),
            )
            .await
            .is_err(),
            "the public URLTest target reached physical DNS"
        );

        let new_physical: SocketAddr = "192.168.1.1:53".parse().unwrap();
        rebuilt.update_physical_dns(vec![new_physical]);
        assert_eq!(rebuilt.direct_dns(), [new_physical, second]);
        assert_eq!(rebuilt.proxy_resolver.upstreams(), [second]);
        assert_eq!(rebuilt.proxy_resolver.fallback_upstreams(), [new_physical]);

        rebuilt.update_physical_dns(Vec::new());
        assert_eq!(rebuilt.direct_dns(), [second]);
        assert_eq!(rebuilt.proxy_resolver.upstreams(), [second]);
        assert!(rebuilt.proxy_resolver.fallback_upstreams().is_empty());
        next.dns.upstreams.clear();
        let fallback = rebuilt.rebuild(next).unwrap();
        assert_eq!(
            fallback.direct_dns(),
            ["223.5.5.5:53".parse::<SocketAddr>().unwrap()]
        );
        assert!(fallback.proxy_resolver.upstreams().is_empty());
        assert_eq!(
            fallback.direct_dns(),
            fallback.proxy_resolver.fallback_upstreams()
        );
    }

    /// `rebuild` 必须复用同一个 `SharedDns`：已分配的假 IP 反查不能丢。
    #[test]
    fn rebuild_preserves_the_fake_ip_pool() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();

        let query = crate::dns_resolver::dns_a_query("intranet.corp.example").unwrap();
        let decision = runtime.dns().handle_query(&query, 0).unwrap();
        let ip = match decision {
            znet_stack::dns::DnsDecision::FakeIp { ip, .. } => ip,
            other => panic!("expected a fake-ip answer, got {other:?}"),
        };
        assert_eq!(
            runtime
                .dns()
                .lookup_domain(std::net::IpAddr::V4(ip))
                .as_deref(),
            Some("intranet.corp.example")
        );

        let rebuilt = runtime.rebuild(config()).unwrap();
        // 地址池与反查表都在同一份 `SharedDns` 里。
        assert_eq!(
            rebuilt
                .dns()
                .lookup_domain(std::net::IpAddr::V4(ip))
                .as_deref(),
            Some("intranet.corp.example"),
            "reload must not drop the fake-ip reverse table"
        );
        assert_eq!(
            runtime
                .dns()
                .lookup_domain(std::net::IpAddr::V4(ip))
                .as_deref(),
            Some("intranet.corp.example")
        );
        assert_eq!(
            rebuilt.dns().lookup_ip("intranet.corp.example", 0),
            Some(std::net::IpAddr::V4(ip))
        );
        assert!(
            Arc::ptr_eq(runtime.dns(), rebuilt.dns()),
            "rebuild should reuse the same SharedDns allocation"
        );
    }

    /// `rebuild` 也要复用延迟缓存，否则每次 reload 都会丢掉测速结果。
    #[test]
    fn rebuild_preserves_the_latency_cache() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        runtime.latency_cache().insert(
            "direct",
            znet_proxy::urltest::NodeLatency {
                latency_ms: Some(42),
                available: true,
                tested_at_millis: 1_700_000_000_000,
            },
        );

        let rebuilt = runtime.rebuild(config()).unwrap();
        assert!(Arc::ptr_eq(
            runtime.latency_cache(),
            rebuilt.latency_cache()
        ));
        assert_eq!(
            rebuilt
                .latency_cache()
                .get("direct")
                .and_then(|entry| entry.latency_ms),
            Some(42)
        );
    }

    #[test]
    fn rebuild_discards_old_measurements_when_a_server_changes_under_the_same_name() {
        let rt = Runtime::build(config(), Arc::new(MockTransport::new())).unwrap();
        let sample = znet_proxy::urltest::NodeLatency {
            latency_ms: Some(17),
            available: true,
            tested_at_millis: crate::pipeline::now_millis(),
        };
        rt.latency_cache().insert("atrust", sample.clone());
        rt.latency_cache().insert("direct", sample.clone());
        let mut next = config();
        let crate::config::OutboundConfig::Socks5 { server, .. } = &mut next.outbounds[1] else {
            panic!("expected SOCKS5 fixture");
        };
        *server = "127.0.0.1:2080".into();
        let rebuilt = rt.rebuild(next).unwrap();
        assert_eq!(rebuilt.latency_cache().get("atrust"), None);
        // A late probe on the old runtime must not repopulate the edited line.
        rt.latency_cache().insert("atrust", sample.clone());
        assert_eq!(rebuilt.latency_cache().get("atrust"), None);
        assert_eq!(rebuilt.latency_cache().get("direct"), Some(sample));
    }

    /// 重载时更新白名单，同时保留地址池。
    #[test]
    fn rebuild_updates_the_filter_on_the_existing_pool() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), transport).unwrap();
        let query = crate::dns_resolver::dns_a_query("work.weixin.qq.com").unwrap();
        assert_eq!(
            runtime.dns().handle_query(&query, 0).unwrap(),
            znet_stack::dns::DnsDecision::Bypass
        );

        let mut next = config();
        next.dns.fake_ip_filter = vec!["new-internal.example".into()];
        next.dns.include_default_fake_ip_filter = false;

        let rebuilt = runtime.rebuild(next).unwrap();
        assert!(Arc::ptr_eq(runtime.dns(), rebuilt.dns()));
        assert!(matches!(
            rebuilt.dns().handle_query(&query, 0).unwrap(),
            znet_stack::dns::DnsDecision::FakeIp { .. }
        ));

        let query = crate::dns_resolver::dns_a_query("new-internal.example").unwrap();
        assert!(
            matches!(
                rebuilt.dns().handle_query(&query, 0).unwrap(),
                znet_stack::dns::DnsDecision::Bypass
            ),
            "the reloaded filter must take effect on the reused pool"
        );
    }
}

#[cfg(test)]
mod fetch_guard_tests {
    use super::*;
    #[tokio::test]
    async fn redirects_and_proxy_dns_cannot_reach_private_or_overlay_ips() {
        let mesh = znet_transport::MockTransport::new();
        let resolver = Arc::new(znet_transport::StaticHostResolver::new([(
            "hidden.example".into(),
            "192.168.1.2".parse().unwrap(),
        )]));
        let guard = Arc::new(FetchGuard {
            transport: Arc::new(mesh.clone()),
            router: Arc::new(LineRouter::new()),
            resolver: resolver.clone(),
            blocked: vec!["203.0.113.0/24".parse().unwrap()],
        });
        let target = znet_core::Target::domain("hidden.example", 80).unwrap();
        assert!(matches!(
            znet_sub::ProxyDialer::dial(&*guard, "proxy", &target).await,
            Err(NetError::Config(_))
        ));
        let mut listener = mesh
            .listen_addr("192.0.2.1:80".parse().unwrap())
            .await
            .unwrap();
        let fetcher = znet_sub::SubscriptionFetcher::new(guard, resolver);
        let sub = znet_sub::SubscriptionConfig {
            id: "test".into(),
            name: "test".into(),
            url: "http://192.0.2.1/feed".into(),
            fetch_policy: znet_sub::FetchPolicy::Direct,
            ..Default::default()
        };
        for host in ["hidden.example", "203.0.113.1"] {
            let redirect = async {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                conn.read(&mut buf).await.unwrap();
                conn.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{host}/feed\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            };
            let (_, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(redirect, fetcher.fetch(&sub))
            })
            .await
            .unwrap();
            assert!(result.unwrap_err().to_string().contains("non-public"));
        }
    }
}
