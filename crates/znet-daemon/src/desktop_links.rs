//! Physical IPv4 paths for named direct lines. Each path owns one immutable
//! binding and one resolver. It is shared by rules, never installed globally.
use crate::config::{OutboundConfig, ZnetConfig};
use crate::dns_resolver::DirectDnsResolver;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use znet_core::{NetError, NetResult};
use znet_transport::{HostResolver, InterfaceBinding, OsTransport, Transport};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Interface {
    pub id: String,
    pub label: String,
    pub index: NonZeroU32,
    pub address: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<SocketAddr>,
}

impl Interface {
    fn same_link(&self, other: &Self) -> bool {
        self.id == other.id
            && self.index == other.index
            && self.address == other.address
            && self.gateway == other.gateway
    }
}

fn real_address(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !(ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18)
}

pub fn discover() -> NetResult<Vec<Interface>> {
    let mut rows = platform_links()?;
    let mut unique = HashSet::new();
    let mut conflicts = HashSet::new();
    for row in &rows {
        if !unique.insert(row.id.clone()) {
            conflicts.insert(row.id.clone());
        }
    }
    rows.retain(|r| !conflicts.contains(&r.id) && real_address(r.address));
    for row in &mut rows {
        row.dns
            .retain(|s| matches!(s.ip(),IpAddr::V4(ip) if real_address(ip)) && s.port() == 53);
        row.dns.dedup();
    }
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}

#[cfg(windows)]
fn platform_links() -> NetResult<Vec<Interface>> {
    Ok(znet_platform::windows::physical_adapters()
        .map_err(|e| NetError::Config(e.to_string()))?
        .into_iter()
        .filter_map(|a| {
            Some(Interface {
                id: a.id,
                label: a.label,
                index: NonZeroU32::new(a.index)?,
                address: a.address,
                gateway: a.gateway,
                dns: a
                    .dns
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 53))
                    .collect(),
            })
        })
        .collect())
}

#[cfg(any(target_os = "macos", test))]
fn mac_services(order: &str, ports: &str) -> Vec<(String, String, String)> {
    use sha2::{Digest, Sha256};
    let mut hardware = HashMap::new();
    let mut device = None;
    for line in ports.lines().map(str::trim) {
        if let Some(d) = line.strip_prefix("Device: ") {
            device = Some(d);
        }
        if let Some(ether) = line.strip_prefix("Ethernet Address: ") {
            if let Some(d) = device.take() {
                if ether.len() == 17
                    && ether.split(':').count() == 6
                    && ether
                        .split(':')
                        .all(|v| v.len() == 2 && u8::from_str_radix(v, 16).is_ok())
                    && ether != "00:00:00:00:00:00"
                {
                    hardware.insert(d, ether);
                }
            }
        }
    }
    let mut service = None;
    let mut out = Vec::new();
    for line in order.lines().map(str::trim) {
        if let Some((_, d)) = line.rsplit_once("Device: ") {
            let d = d.trim_end_matches(')');
            if let (Some(s), Some(mac)) = (service.take(), hardware.get(d)) {
                if d.starts_with("en") && d.len() > 2 && d[2..].chars().all(|c| c.is_ascii_digit())
                {
                    let hash = Sha256::digest(format!("{s}\0{d}\0{mac}").as_bytes());
                    out.push((
                        format!("mac:{d}:{}", hex::encode(&hash[..12])),
                        String::from(s),
                        String::from(d),
                    ));
                }
            }
        } else if let Some((index, s)) = line.strip_prefix('(').and_then(|v| v.split_once(") ")) {
            service =
                (index.parse::<u32>().is_ok() && !s.starts_with('*') && !s.is_empty()).then_some(s);
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn platform_links() -> NetResult<Vec<Interface>> {
    use znet_platform::macos::{
        dns::interface_dns, route::parse_route_get_gateway, route::run_network_command,
    };
    let networksetup = |arg| {
        run_network_command("networksetup", &[arg]).map_err(|e| NetError::Config(e.to_string()))
    };
    let services = mac_services(
        &networksetup("-listnetworkserviceorder")?,
        &networksetup("-listallhardwareports")?,
    );
    let active = znet_platform::active_ipv4_interfaces();
    let mut rows = Vec::new();
    for (id, service, dev) in services {
        let Some((_, index, address)) = active
            .iter()
            .find(|(d, _, ip)| d == &dev && real_address(*ip))
        else {
            continue;
        };
        let gateway = run_network_command("route", &["-n", "get", "-ifscope", &dev, "default"])
            .ok()
            .and_then(|s| parse_route_get_gateway(&s));
        let dns = interface_dns(&dev, &service).unwrap_or_default();
        rows.push(Interface {
            id,
            label: format!("{service} ({dev})"),
            index: *index,
            address: *address,
            gateway,
            dns,
        });
    }
    Ok(rows)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn platform_links() -> NetResult<Vec<Interface>> {
    Err(NetError::Unsupported(
        "strict interface lines require a macOS or Windows desktop".into(),
    ))
}

#[derive(Clone)]
pub struct Path {
    pub interface: Interface,
    pub token: u64,
    pub transport: Arc<dyn Transport>,
    pub resolver: Arc<DirectDnsResolver>,
    os: Arc<OsTransport>,
    timeout: Duration,
}

impl Path {
    fn new(interface: Interface, timeout: Duration) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let os = Arc::new(OsTransport::requiring_interface());
        os.update_interface(Some(InterfaceBinding::Index(interface.index)));
        let transport: Arc<dyn Transport> = os.clone();
        let resolver = Arc::new(DirectDnsResolver::new(
            transport.clone(),
            interface.dns.clone(),
            timeout,
        ));
        Self {
            interface,
            token: NEXT.fetch_add(1, Ordering::Relaxed),
            transport,
            resolver,
            os,
            timeout,
        }
    }
    fn retire(&self) {
        self.os.update_interface(None);
        self.resolver.invalidate_all();
    }
    pub fn check(&self, ip: IpAddr) -> NetResult<()> {
        if matches!(ip,IpAddr::V4(ip) if real_address(ip)) {
            Ok(())
        } else {
            Err(NetError::Unsupported(format!(
                "strict interface cannot dial {ip}"
            )))
        }
    }
    pub fn dns(&self) -> NetResult<&dyn HostResolver> {
        if self.interface.dns.is_empty() {
            return Err(NetError::Dns(format!(
                "{} has no interface DNS",
                self.interface.label
            )));
        }
        Ok(self.resolver.as_ref())
    }
}

#[derive(Default)]
struct Table {
    paths: HashMap<String, Path>,
    revision: u64,
}

#[derive(Default)]
pub struct Links(RwLock<Table>);

impl Links {
    pub fn revision(&self) -> u64 {
        self.0.read().unwrap().revision
    }
    pub fn get(&self, id: &str) -> NetResult<Path> {
        self.0.read().unwrap().paths.get(id).cloned()
            .ok_or_else(||NetError::Unsupported(format!("specified network interface {id} is unavailable, reselect the device if it was replaced")))
    }
    pub fn active(&self, token: u64) -> bool {
        self.0
            .read()
            .unwrap()
            .paths
            .values()
            .any(|p| p.token == token)
    }
    pub fn update(
        &self,
        rows: Vec<Interface>,
        timeout: Duration,
        recheck: bool,
    ) -> HashSet<String> {
        let mut table = self.0.write().unwrap();
        let mut removed: HashSet<_> = table.paths.keys().cloned().collect();
        let mut replaced = HashSet::new();
        let mut changed = false;
        for row in rows {
            let id = row.id.clone();
            removed.remove(&id);
            if let Some(old) = table.paths.get_mut(&id) {
                if old.interface.same_link(&row) && old.timeout == timeout {
                    if old.interface.dns != row.dns || recheck {
                        old.resolver.update_upstreams(row.dns.clone());
                        changed = true;
                    }
                    old.interface = row;
                    continue;
                }
                old.retire();
                replaced.insert(id.clone());
            }
            changed = true;
            table.paths.insert(id, Path::new(row, timeout));
        }
        for id in removed {
            if let Some(old) = table.paths.remove(&id) {
                old.retire();
            }
            replaced.insert(id);
            changed = true;
        }
        if changed {
            table.revision = table.revision.wrapping_add(1);
        }
        replaced
    }
}

pub fn configured(config: &ZnetConfig) -> impl Iterator<Item = (&str, &str)> {
    config.outbounds.iter().filter_map(|o| match o {
        OutboundConfig::DirectInterface { name, interface_id } => {
            Some((name.as_str(), interface_id.as_str()))
        }
        _ => None,
    })
}

pub fn validate(config: &ZnetConfig) -> NetResult<()> {
    for (name, id) in configured(config) {
        if !cfg!(any(test, target_os = "macos", windows)) {
            return Err(NetError::Config(
                "strict physical lines require desktop support".into(),
            ));
        }
        if name.trim() != name || name.eq_ignore_ascii_case("direct") || name.contains('\0') {
            return Err(NetError::Config(
                "retain the built-in direct line and choose a separate name".into(),
            ));
        }
        if !(id.starts_with("mac:") || id.starts_with("win:"))
            || id.len() > 96
            || id.len() <= 4
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':'))
        {
            return Err(NetError::Config(
                "select a stable local network interface".into(),
            ));
        }
        if config
            .urltest
            .iter()
            .any(|g| g.nodes.iter().any(|n| n == name))
            || config
                .sharing
                .lines
                .iter()
                .any(|e| e.upstream_outbound.as_deref() == Some(name))
            || config
                .daemon
                .shared_exits
                .iter()
                .any(|e| e.outbound == name)
            || config
                .scene_groups
                .iter()
                .any(|g| g.is_subscription() && g.scenes.iter().any(|s| s.outbound == name))
        {
            return Err(NetError::Config(format!(
                "strict line {name} cannot be used by URLTest, subscriptions or shared exits"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conns::{ConnectionRecord, ConnectionRegistry, RecordingDnsPurge};
    use crate::runtime::Runtime;
    use crate::state::DaemonState;
    use znet_core::Target;
    use znet_transport::MockTransport;

    fn config() -> ZnetConfig {
        ZnetConfig::parse(
            r#"
[network]
instance_name="test"
network_name="test"
virtual_ipv4="10.144.0.1/24"
[[outbounds]]
type="direct"
name="direct"
bind_interface="en7"
[[outbounds]]
type="direct-interface"
name="office"
interface_id="mac:en1:office"
[[outbounds]]
type="direct-interface"
name="wifi"
interface_id="mac:en2:wifi"
[[scenes]]
id="work"
name="work"
outbound="office"
enabled=true
rules=["PROCESS-NAME,office"]
[[scenes]]
id="other"
name="other"
outbound="wifi"
enabled=true
rules=["DOMAIN,portal.example"]
"#,
        )
        .unwrap()
    }
    fn row(n: u8) -> Interface {
        let label = if n == 1 { "office" } else { "wifi" };
        Interface {
            id: format!("mac:en{n}:{label}"),
            label: label.to_string(),
            index: NonZeroU32::new(n.into()).unwrap(),
            address: Ipv4Addr::new(192, 0, 2, n),
            gateway: (n == 2).then_some(Ipv4Addr::new(192, 0, 2, 254)),
            dns: vec!["192.0.2.53:53".parse().unwrap()],
        }
    }

    #[test]
    fn hardware_replacement_changes_identity_and_disabled_services_are_excluded() {
        let order="(1) Ethernet\n(Hardware Port: USB LAN, Device: en4)\n(*) Inactive\n(Hardware Port: USB LAN, Device: en7)";
        let ports="Device: en4\nEthernet Address: 00:11:22:33:44:55\nDevice: en7\nEthernet Address: 00:11:22:33:44:56";
        let services = mac_services(order, ports);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].1, "Ethernet");
        assert_ne!(
            services[0].0,
            mac_services(order, &ports.replace("55", "77"))[0].0
        );
        assert!(mac_services(order, "").is_empty());
    }

    #[test]
    fn old_direct_remains_automatic_and_cannot_be_replaced_by_strict() {
        let mut cfg = config();
        let runtime = Runtime::build(cfg.clone(), Arc::new(MockTransport::new())).unwrap();
        assert!(runtime.router().plan_udp_dial(Some("direct")).is_ok());
        assert!(runtime.router().plan_udp_dial(Some("office")).is_err());
        let mut broken = cfg.clone();
        broken.outbounds[0] = OutboundConfig::DirectInterface {
            name: "direct".into(),
            interface_id: row(1).id,
        };
        assert!(broken.validate().is_err());
        cfg.urltest.push(
            serde_json::from_value(serde_json::json!({"name":"g","nodes":["office","direct"]}))
                .unwrap(),
        );
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn removal_and_index_reuse_only_close_affected_flows() {
        let purge = Arc::new(RecordingDnsPurge::default());
        let registry = Arc::new(ConnectionRegistry::with_purge(purge.clone()));
        let runtime = Arc::new(Runtime::build(config(), Arc::new(MockTransport::new())).unwrap());
        let state = DaemonState::new()
            .with_runtime(runtime.clone())
            .with_registry(registry.clone());
        state.refresh_links(vec![row(1), row(2)], false);
        let link = runtime.links().get(&row(1).id).unwrap();
        let other = runtime.links().get(&row(2).id).unwrap();
        let (_, office) = registry.register(ConnectionRecord::new("a").with_outbound("office"));
        let (_, wifi) = registry.register(ConnectionRecord::new("b").with_outbound("wifi"));
        let (_, direct) = registry.register(ConnectionRecord::new("c").with_outbound("direct"));
        let (_, pending) = registry.register_pending("d".to_owned());
        let mut first = row(1);
        first.dns.clear();
        assert_eq!(state.refresh_links(vec![first.clone(), row(2)], false), 0);
        let updated = runtime.links().get(&first.id).unwrap();
        assert_eq!(updated.token, link.token);
        assert!(updated.dns().is_err());
        assert!(!office.is_cancelled());
        first.id = "mac:en1:replacement".into();
        assert_eq!(state.refresh_links(vec![first, row(2)], false), 1);
        assert!(office.is_cancelled());
        assert!(!wifi.is_cancelled() && !direct.is_cancelled() && !pending.is_cancelled());
        assert!(link.os.interface().is_none());
        assert!(runtime.links().get(&row(1).id).is_err());
        assert_eq!(runtime.links().get(&row(2).id).unwrap().token, other.token);
        assert_eq!(state.close_automatic_paths(), 1);
        assert!(direct.is_cancelled() && !wifi.is_cancelled() && !pending.is_cancelled());
        assert!(purge.reasons().is_empty());
    }

    #[test]
    fn quick_filter_edits_cannot_bypass_a_strict_domain() {
        let runtime = Arc::new(Runtime::build(config(), Arc::new(MockTransport::new())).unwrap());
        let state = DaemonState::new().with_runtime(runtime.clone());
        assert!(state.add_fake_ip_filter("portal.example").is_err());
        assert!(!state
            .runtime()
            .unwrap()
            .config()
            .dns
            .fake_ip_filter
            .iter()
            .any(|f| f == "portal.example"));
        assert!(state.add_fake_ip_filter("other.example").unwrap().1);
    }

    #[test]
    fn wake_invalidates_active_strict_paths_and_waits_for_a_new_probe() {
        let runtime = Arc::new(Runtime::build(config(), Arc::new(MockTransport::new())).unwrap());
        let state = DaemonState::new().with_runtime(runtime.clone());
        state.refresh_links(vec![row(1)], false);
        let path = runtime.links().get(&row(1).id).unwrap();
        let (_, conn) = state
            .registry()
            .register(ConnectionRecord::new("a").with_outbound("office"));
        state.physical_event(true);
        assert!(!runtime.links().active(path.token));
        assert!(conn.is_cancelled());
        assert!(runtime.router().plan_udp_dial(Some("office")).is_err());
        state.refresh_links(vec![row(1)], false);
        assert_ne!(runtime.links().get(&row(1).id).unwrap().token, path.token);
    }

    #[test]
    fn explicit_local_bypass_is_not_removed_by_a_strict_subnet() {
        let mut cfg = config();
        cfg.scenes[0].rules = vec!["IP-CIDR,10.22.0.0/16,no-resolve".into()];
        for (defaults, bypass, expected) in [
            // The shipped desktop template repeats the built-in /8.
            (true, "10.0.0.0/8", "office"),
            (true, "10.22.0.0/16", "direct"),
            (false, "10.0.0.0/8", "direct"),
        ] {
            cfg.bypass.include_defaults = defaults;
            cfg.bypass.cidrs = vec![bypass.parse().unwrap()];
            let runtime = Runtime::build(cfg.clone(), Arc::new(MockTransport::new())).unwrap();
            let route = runtime
                .rules()
                .snapshot()
                .evaluate(&MatchContext::ip("10.22.0.8".parse().unwrap()))
                .unwrap();
            assert_eq!(route.outbound, expected);
            assert_eq!(
                gateway_bypasses(&cfg, &[]).contains(&"10.0.0.0/8".parse().unwrap()),
                expected == "direct"
            );
        }
    }

    #[test]
    fn early_dns_cannot_override_another_scene_or_magic_zone() {
        let mut cfg = config();
        cfg.scenes[0].rules = vec!["IP-CIDR,10.22.0.0/16,no-resolve".into()];
        cfg.scenes[0].fake_ip_filter = vec!["legacy.example".into()];
        for rule in [
            "DOMAIN,legacy.example",
            "DOMAIN-KEYWORD,legacy",
            "PROCESS-NAME,other",
        ] {
            cfg.scenes[1].rules = vec![rule.into()];
            assert!(
                Runtime::build(cfg.clone(), Arc::new(MockTransport::new())).is_err(),
                "{rule}"
            );
        }
        cfg.scenes[1].enabled = false;
        cfg.network.enable_magic_dns = true;
        cfg.network.tld_dns_zone = Some("EXAMPLE.".into());
        assert!(Runtime::build(cfg, Arc::new(MockTransport::new())).is_err());
    }

    #[tokio::test]
    async fn early_real_dns_requires_an_independent_cidr_and_checks_the_answer() {
        let mut cfg = config();
        cfg.scenes[0].fake_ip_filter = vec!["legacy.example".into()];
        assert!(Runtime::build(cfg.clone(), Arc::new(MockTransport::new())).is_err());
        cfg.scenes[0].rules = vec!["IP-CIDR,10.22.0.0/16,no-resolve".into()];
        cfg.scenes.push(
            znet_core::SceneRuleGroup::enabled("secondary", "secondary", "office")
                .with_rules(["IP-CIDR,10.24.0.0/16"]),
        );
        let runtime = Runtime::build(cfg.clone(), Arc::new(MockTransport::new())).unwrap();
        assert!(runtime.guards_early_dns("legacy.example"));
        assert!(!runtime.guards_early_dns("unrelated.example"));
        let q = znet_stack::dns::parse_query(
            &crate::dns_resolver::dns_a_query("legacy.example").unwrap(),
        )
        .unwrap();
        assert_eq!(runtime.guarded_dns_reply(&q).await.0[3] & 0x0f, 2);
        assert!(!gateway_bypasses(&cfg, &[]).contains(&"10.0.0.0/8".parse().unwrap()));
        for (ip, line) in [
            ("10.22.0.4", "office"),
            ("10.23.0.4", "direct"),
            ("10.144.0.7", "direct"),
        ] {
            assert_eq!(
                runtime
                    .rules()
                    .snapshot()
                    .evaluate(&MatchContext::ip(ip.parse().unwrap()))
                    .unwrap()
                    .outbound,
                line
            );
        }
        let t = Duration::from_millis(500);
        let interface = row(1);
        runtime.links().update(vec![interface.clone()], t, false);
        let transport = Arc::new(MockTransport::new());
        let mut server = transport.bind_udp_addr(interface.dns[0]).await.unwrap();
        let resolver = Arc::new(DirectDnsResolver::new(transport, interface.dns, t));
        runtime
            .links()
            .0
            .write()
            .unwrap()
            .paths
            .get_mut(&interface.id)
            .unwrap()
            .resolver = resolver.clone();
        for (subnet, expected) in [(22, 0), (23, 2), (24, 2)] {
            resolver.invalidate_all();
            let ((reply, guard), ()) = tokio::join!(runtime.guarded_dns_reply(&q), async {
                let mut b = [0; 512];
                let (n, src) = server.recv_from(&mut b).await.unwrap();
                let mut r = b[..n].to_vec();
                r[2] = 0x81;
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 6, 0, 4, 10, subnet, 1, 2]);
                server.send_to(&r, src).await.unwrap();
            });
            assert_eq!(reply[3] & 0xf, expected);
            if expected == 0 {
                assert!(reply.ends_with(&[10, 22, 1, 2]));
                let guard = guard.unwrap();
                runtime.links().update(vec![row(1), row(2)], t, false);
                assert!(guard.is_current(), "unrelated interface changed");
                let mut changed = row(1);
                changed.dns = vec!["192.0.2.54:53".parse().unwrap()];
                runtime.links().update(vec![changed, row(2)], t, false);
                assert!(!guard.is_current(), "stale queued DNS answer");
                runtime.links().update(vec![row(1)], t, false);
            } else {
                assert!(guard.is_none());
            }
        }
        cfg.scenes[0].fake_ip_filter = vec!["*.example".into()];
        assert!(Runtime::build(cfg, Arc::new(MockTransport::new())).is_err());
    }

    #[tokio::test]
    async fn same_fake_ip_uses_two_isolated_resolvers_and_sockets() {
        use znet_proxy::rules::MatchContext;
        let automatic = Arc::new(MockTransport::new());
        let runtime = Runtime::build(config(), automatic).unwrap();
        let dns_query = crate::dns_resolver::dns_a_query("portal.example").unwrap();
        let znet_stack::dns::DnsDecision::FakeIp { ip, .. } =
            runtime.dns().handle_query(&dns_query, 1).unwrap()
        else {
            panic!()
        };
        let znet_stack::dns::DnsDecision::FakeIp { ip: second, .. } =
            runtime.dns().handle_query(&dns_query, 2).unwrap()
        else {
            panic!()
        };
        assert_eq!(ip, second);
        let timeout = Duration::from_millis(500);
        runtime.links().update(vec![row(1), row(2)], timeout, false);
        let target = Target::domain("portal.example", 443).unwrap();
        let mut peers = Vec::new();
        let mut tasks = Vec::new();
        for n in [1, 2] {
            let interface = row(n);
            let transport = Arc::new(MockTransport::new());
            let mut server = transport.bind_udp_addr(interface.dns[0]).await.unwrap();
            {
                let mut table = runtime.links().0.write().unwrap();
                let p = table.paths.get_mut(&interface.id).unwrap();
                p.transport = transport.clone();
                p.resolver = Arc::new(DirectDnsResolver::new(
                    transport.clone(),
                    interface.dns.clone(),
                    timeout,
                ));
            }
            let ip = Ipv4Addr::new(203, 0, 113, n);
            let addr = SocketAddr::from((ip, 443));
            peers.push((
                transport.listen_addr(addr).await.unwrap(),
                transport
                    .bind_udp_addr(SocketAddr::from((ip, 444)))
                    .await
                    .unwrap(),
            ));
            tasks.push(tokio::spawn(async move {
                let mut data = [0; 512];
                let (len, src) = server.recv_from(&mut data).await.unwrap();
                data[2] = 0x81;
                data[7] = 1;
                let mut reply = data[..len].to_vec();
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 6, 0, 4, 203, 0, 113, n]);
                server.send_to(&reply, src).await.unwrap();
            }));
        }
        let table = znet_proxy::rules::RuleTable::compile(&config().scenes(), None).unwrap();
        let select = |name: &str| {
            table
                .evaluate(&MatchContext::domain("portal.example").with_process_name(name))
                .unwrap()
                .outbound
        };
        let (office, wifi) = (select("office"), select("browser"));
        assert_eq!(office, "office");
        assert_eq!(wifi, "wifi");
        let (a, b) = tokio::join!(
            runtime.router().dial(Some(&office), &target),
            runtime.router().dial(Some(&wifi), &target)
        );
        assert!(a.is_ok() && b.is_ok());
        for t in tasks {
            t.await.unwrap();
        }
        // DNS servers have now gone away. Both UDP flows require independent
        // cached answers and must reach their respective peer.
        for (i, name) in [office, wifi].iter().enumerate() {
            let logical = SocketAddr::from((ip, 444));
            let target = Target::domain("portal.example", 444).unwrap();
            let (_, mut udp) = runtime
                .router()
                .dial_udp_target(Some(name), &target, logical)
                .await
                .unwrap();
            udp.send_to(b"probe", znet_core::Endpoint::direct(logical))
                .await
                .unwrap();
            let mut buf = [0; 16];
            let (n, _) = tokio::time::timeout(timeout, peers[i].1.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"probe");
        }
    }
}

use ipnet::{IpNet, Ipv4Net};
use znet_proxy::rules::{FastEval, MatchContext, Rule, RuleKind, RuleTable};

/// Only make holes in the generated RFC1918 shortcuts for explicit desktop
/// CIDRs. More specific connected, VPN and mesh routes stay owned by the OS.
pub fn private_targets(config: &ZnetConfig) -> Vec<Ipv4Net> {
    let strict: HashSet<_> = configured(config).map(|(n, _)| n).collect();
    if strict.is_empty() {
        return Vec::new();
    }
    // The default template repeats the three generated RFC1918 routes.
    // A more specific bypass (or a manually configured one with defaults
    // disabled) keeps priority even if a strict scene asks for that subnet.
    let retained: Vec<_> = config
        .bypass
        .effective_cidrs()
        .into_iter()
        .filter_map(|net| match net {
            IpNet::V4(net) if !config.bypass.include_defaults || !broad(net) => Some(net),
            _ => None,
        })
        .collect();
    let mut targets: Vec<_> = config
        .scenes
        .iter()
        .chain(
            config
                .scene_groups
                .iter()
                .filter(|g| !g.is_subscription())
                .flat_map(|g| g.effective_scenes()),
        )
        .filter(|s| s.enabled && strict.contains(s.outbound.as_str()))
        .flat_map(|s| s.rules.iter())
        .filter_map(|s| Rule::parse(s).ok())
        .filter(|r| r.kind() == RuleKind::IpCidr)
        .filter_map(|r| r.value().parse::<Ipv4Net>().ok())
        .map(|net| net.trunc())
        .filter(|net| net.network().is_private() && net.broadcast().is_private())
        .filter(|net| !retained.iter().any(|skip| skip.contains(net)))
        .collect();
    targets.sort_unstable();
    targets.dedup();
    targets
}

fn broad(net: Ipv4Net) -> bool {
    matches!(
        (net.network().octets(), net.prefix_len()),
        ([10, 0, 0, 0], 8) | ([172, 16, 0, 0], 12) | ([192, 168, 0, 0], 16)
    )
}

/// Only a change to the generated OS routes needs a new TUN. Use this
/// same decision for preview, connection cancellation and the TUN loop.
pub fn gateway_plan_changed(old: &ZnetConfig, new: &ZnetConfig) -> bool {
    new.daemon.capture_internet && gateway_bypasses(old, &[]) != gateway_bypasses(new, &[])
}

pub fn gateway_bypasses(config: &ZnetConfig, dns: &[SocketAddr]) -> Vec<Ipv4Net> {
    let targets = private_targets(config);
    znet_platform::ipv4_bypass_cidrs(dns, &[])
        .into_iter()
        .filter(|net| !broad(*net) || !targets.iter().any(|t| net.contains(t)))
        .collect()
}

pub fn remaining_bypasses(config: &ZnetConfig, nets: Vec<IpNet>) -> NetResult<Vec<IpNet>> {
    let targets = private_targets(config);
    if targets.is_empty() {
        return Ok(nets);
    }
    if targets.len() > 128 {
        return Err(NetError::Config(
            "too many private interface subnet exceptions".into(),
        ));
    }
    let mut out = Vec::new();
    for net in nets {
        let IpNet::V4(base) = net else {
            out.push(net);
            continue;
        };
        if !broad(base) {
            out.push(net);
            continue;
        }
        let mut pending = vec![base];
        while let Some(part) = pending.pop() {
            if targets.iter().any(|t| t.contains(&part)) {
                continue;
            }
            if targets.iter().any(|t| part.contains(t)) && part.prefix_len() < 32 {
                pending.extend(part.subnets(part.prefix_len() + 1).expect("one IPv4 split"));
            } else {
                out.push(part.into());
            }
        }
    }
    Ok(out)
}

/// A completed query can wait behind other packets in the TUN loop.
/// Changing this interface's DNS or retiring its path invalidates the reply.
pub struct DnsGuard {
    resolver: Arc<DirectDnsResolver>,
    generation: u64,
}

impl DnsGuard {
    pub fn is_current(&self) -> bool {
        self.resolver.generation() == self.generation
    }
}

#[derive(Clone, Default)]
pub(crate) struct EarlyDns {
    /// An exact exception is allowed only on a scene owning an independent
    /// IPv4 destination rule. Never infer a process from a DNS packet.
    names: HashMap<String, (String, String)>,
    protected: Vec<Rule>,
}

impl EarlyDns {
    pub fn compile(config: &ZnetConfig, table: &RuleTable, filters: &[String]) -> NetResult<Self> {
        use znet_stack::dns::{FakeIpFilter, FilterPattern};
        let strict: HashMap<_, _> = configured(config).collect();
        let mut policy = Self::default();
        if strict.is_empty() {
            return Ok(policy);
        }
        let zone = config
            .network
            .tld_dns_zone
            .as_deref()
            .unwrap_or("et.net")
            .trim()
            .trim_matches('.')
            .to_ascii_lowercase();
        for group in table.groups().iter().filter(|g| g.enabled) {
            let Some(id) = strict.get(group.outbound.as_str()) else {
                continue;
            };
            for rule in &group.rules {
                if matches!(
                    rule.kind(),
                    RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword
                ) {
                    if !config.dns.enabled {
                        return Err(NetError::Config(
                            "strict domain rules require Fake-IP DNS".into(),
                        ));
                    }
                    policy.protected.push(rule.clone());
                }
            }
            if group.fake_ip_filter.is_empty() {
                continue;
            }
            let supported = group.rules.iter().any(|r| {
                r.kind() == RuleKind::IpCidr
                    && r.value().parse::<Ipv4Net>().is_ok_and(|net| {
                        let ctx = MatchContext::ip(net.network().into());
                        matches!(table.evaluate_without_process(&ctx),
                            FastEval::Resolved(Some(d)) if d.group_id.as_ref() == Some(&group.id))
                    })
            });
            if !config.dns.enabled
                || !supported
                || table
                    .groups()
                    .iter()
                    .filter(|g| g.enabled && g.id == group.id)
                    .count()
                    != 1
                || group
                    .rules
                    .iter()
                    .any(|r| matches!(r.kind(), RuleKind::ProcessName | RuleKind::ProcessPathRegex))
            {
                return Err(NetError::Config(format!(
                    "{}: early DNS needs an independent IPv4 CIDR rule before process rules",
                    group.name
                )));
            }
            for raw in &group.fake_ip_filter {
                let Some(FilterPattern::Exact(host)) = FilterPattern::parse(raw) else {
                    return Err(NetError::Config(
                        "strict real-DNS exceptions require exact domains".into(),
                    ));
                };
                // The exception replaces the domain with an IP before the
                // business flow exists. It cannot override another scene or
                // a decision still waiting for the process identity.
                let conflict = match table.evaluate_without_process(&MatchContext::domain(&host)) {
                    FastEval::NeedsProcess => true,
                    FastEval::Resolved(d) => d
                        .and_then(|d| d.group_id)
                        .is_some_and(|owner| owner != group.id),
                };
                if conflict
                    || !znet_core::ServerAddr::valid_domain(&host)
                    || (config.network.enable_magic_dns
                        && (host == zone || host.ends_with(&format!(".{zone}"))))
                    || policy
                        .names
                        .insert(host.clone(), (group.id.clone(), id.to_string()))
                        .is_some()
                {
                    return Err(NetError::Config(format!(
                        "invalid or ambiguous real DNS exception {host}"
                    )));
                }
            }
        }
        let mut filter = FakeIpFilter::empty();
        filter.extend(filters.iter().map(String::as_str));
        for rule in &policy.protected {
            if matches!(rule.kind(), RuleKind::Domain | RuleKind::DomainSuffix)
                && (filter.matches(rule.value())
                    || (rule.kind() == RuleKind::DomainSuffix
                        && filter.matches(&format!("www.{}", rule.value()))))
                && !(rule.kind() == RuleKind::Domain && policy.names.contains_key(rule.value()))
            {
                return Err(NetError::Config(format!("{} overlaps an early DNS exception; retain Fake-IP or specify the destination CIDR",rule.raw())));
            }
        }
        Ok(policy)
    }

    pub fn needs_guard(&self, host: &str) -> bool {
        if self.names.contains_key(host) {
            return true;
        }
        let context = MatchContext::domain(host);
        self.protected.iter().any(|r| r.matches(&context))
    }

    pub async fn answer(
        &self,
        query: &znet_stack::dns::DnsQuery,
        links: &Links,
        table: &RuleTable,
    ) -> (Vec<u8>, Option<DnsGuard>) {
        use znet_stack::dns::{encode_a_response, encode_empty_response, CLASS_IN, TYPE_A};
        let deny = || (encode_empty_response(query, 2), None);
        let Some((scene, id)) = self.names.get(&query.name) else {
            return deny();
        };
        if query.qtype != TYPE_A || query.qclass != CLASS_IN {
            return (encode_empty_response(query, 0), None);
        }
        let Ok(path) = links.get(id) else {
            return deny();
        };
        let Ok(resolver) = path.dns() else {
            return deny();
        };
        let generation = resolver.generation();
        let Ok(ip) = resolver.resolve(&query.name).await else {
            return deny();
        };
        let IpAddr::V4(v4) = ip else {
            return deny();
        };
        if path.check(ip).is_err()
            || resolver.generation() != generation
            || !links.active(path.token)
        {
            return deny();
        }
        match table.evaluate_without_process(&MatchContext::ip(ip)) {
            FastEval::Resolved(Some(d)) if d.group_id.as_ref() == Some(scene) => {
                let guard = DnsGuard {
                    resolver: path.resolver,
                    generation,
                };
                (encode_a_response(query, v4, 0), Some(guard))
            }
            _ => deny(),
        }
    }
}
