//! 防环路旁路清单：Docker `vpnkit` 与 aTrust 隧道网关默认 `DIRECT + no-resolve`。
//!
//! TUN 接管全机流量后，容器 VPN（`docker-atrust`）的底层隧道流量如果被宿主机的
//! TUN 截获，会形成 `vpnkit` 连接风暴（`ARCHITECTURE.md` §2.3「防环路」）。
//! 因此这两类地址必须满足两个条件：
//!
//! 1. **DIRECT**：不进隧道，直接走物理网卡 / 回环（[`Egress::Stack`]）；
//! 2. **no-resolve**：规则匹配阶段不为此目标发起 DNS 查询——这些地址是裸 IP
//!    才能连上的隧道网关，查询既无意义又可能被 fake-ip 污染。
//!
//! 清单本身是常量 + 可覆盖项：默认清单覆盖「开箱即用」的 Docker Desktop
//! 与 Sangfor aTrust 常见网段，私有部署可以用 [`BypassList::with_rule`] 追加。

use ipnet::IpNet;

use crate::dispatch::Egress;

/// Docker Desktop `vpnkit` 的主机侧网段（网关 `192.168.65.1`、DNS `192.168.65.254`）。
pub const DOCKER_VPNKIT_CIDRS: &[&str] = &["192.168.65.0/24"];

/// Sangfor aTrust 隧道地址池（网关与虚拟网卡都在这个 CGNAT 段内）。
///
/// 单独列出而不是依赖「私有网段一律直连」：`100.64.0.0/10` 属于 CGNAT，
/// 并不在 `192.168/10/172.16` 的私网语义里，必须显式声明。
pub const ATRUST_GATEWAY_CIDRS: &[&str] = &["100.64.0.0/10"];

/// 旁路来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BypassOrigin {
    /// 容器 VPN（`docker-atrust` / `vpnkit`）。
    DockerVpnkit,
    /// aTrust 隧道网关。
    ATrustGateway,
    /// 用户 / 配置追加。
    Custom,
}

impl BypassOrigin {
    /// 稳定标签（日志与 `status` 用）。
    pub fn as_str(self) -> &'static str {
        match self {
            BypassOrigin::DockerVpnkit => "docker-vpnkit",
            BypassOrigin::ATrustGateway => "atrust-gateway",
            BypassOrigin::Custom => "custom",
        }
    }
}

/// 一条旁路规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassRule {
    pub cidr: IpNet,
    /// 命中时不做 DNS 解析。
    pub no_resolve: bool,
    pub origin: BypassOrigin,
}

impl BypassRule {
    /// 构造一条「DIRECT + no-resolve」规则（本模块的默认形态）。
    pub fn direct_no_resolve(cidr: &str, origin: BypassOrigin) -> Self {
        Self {
            cidr: cidr.parse().expect("static bypass cidr is valid"),
            no_resolve: true,
            origin,
        }
    }

    /// 只有当前目标是直连时，`no-resolve` 才有意义。
    pub fn egress(&self) -> Egress {
        Egress::Stack
    }
}

/// 默认旁路清单（Docker `vpnkit` + aTrust 网关）。
pub fn default_vpn_bypass() -> Vec<BypassRule> {
    let mut rules = Vec::new();
    for cidr in DOCKER_VPNKIT_CIDRS {
        rules.push(BypassRule::direct_no_resolve(
            cidr,
            BypassOrigin::DockerVpnkit,
        ));
    }
    for cidr in ATRUST_GATEWAY_CIDRS {
        rules.push(BypassRule::direct_no_resolve(
            cidr,
            BypassOrigin::ATrustGateway,
        ));
    }
    rules
}

/// 可增删的旁路清单。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BypassList {
    rules: Vec<BypassRule>,
}

impl BypassList {
    /// 空清单。
    pub fn new() -> Self {
        Self::default()
    }

    /// 默认清单。
    pub fn with_defaults() -> Self {
        Self {
            rules: default_vpn_bypass(),
        }
    }

    /// 追加一条规则；同 CIDR 只保留先到的一条（避免同一网段出现两种 `no_resolve`）。
    pub fn with_rule(mut self, rule: BypassRule) -> Self {
        if !self.rules.iter().any(|existing| existing.cidr == rule.cidr) {
            self.rules.push(rule);
        }
        self
    }

    /// 追加一个自定义 CIDR（`DIRECT + no-resolve`）。
    pub fn with_custom(self, cidr: &str) -> Self {
        self.with_rule(BypassRule::direct_no_resolve(cidr, BypassOrigin::Custom))
    }

    /// 全部规则。
    pub fn rules(&self) -> &[BypassRule] {
        &self.rules
    }

    /// 命中的规则（长前缀优先，保证 `/32` 覆盖 `/24`）。
    pub fn lookup(&self, ip: std::net::IpAddr) -> Option<&BypassRule> {
        self.rules
            .iter()
            .filter(|rule| rule.cidr.contains(&ip))
            .max_by_key(|rule| rule.cidr.prefix_len())
    }

    /// 是否命中旁路。
    pub fn is_bypass(&self, ip: std::net::IpAddr) -> bool {
        self.lookup(ip).is_some()
    }

    /// 命中旁路且要求不发 DNS 查询。
    pub fn is_no_resolve(&self, ip: std::net::IpAddr) -> bool {
        self.lookup(ip).is_some_and(|rule| rule.no_resolve)
    }

    /// 只取 CIDR 列表（喂给 [`crate::dispatch::Dispatcher`]）。
    pub fn cidrs(&self) -> Vec<IpNet> {
        self.rules.iter().map(|rule| rule.cidr).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn defaults_cover_docker_vpnkit_and_atrust() {
        let list = BypassList::with_defaults();
        for address in ["192.168.65.1", "192.168.65.254", "100.64.12.34"] {
            assert!(list.is_bypass(ip(address)), "{address} must bypass");
            assert!(
                list.is_no_resolve(ip(address)),
                "{address} must not resolve"
            );
        }
        // 公网与非 CGNAT 地址不能被误伤
        assert!(!list.is_bypass(ip("8.8.8.8")));
        assert!(!list.is_bypass(ip("192.168.1.1")));
        assert!(!list.is_no_resolve(ip("1.1.1.1")));
    }

    #[test]
    fn origins_are_recorded() {
        let list = BypassList::with_defaults();
        assert_eq!(
            list.lookup(ip("192.168.65.3")).map(|rule| rule.origin),
            Some(BypassOrigin::DockerVpnkit)
        );
        assert_eq!(
            list.lookup(ip("100.64.0.1")).map(|rule| rule.origin),
            Some(BypassOrigin::ATrustGateway)
        );
        assert_eq!(
            list.lookup(ip("192.168.65.3")).map(BypassRule::egress),
            Some(Egress::Stack)
        );
    }

    #[test]
    fn custom_cidr_is_appended_and_deduplicated() {
        let list = BypassList::with_defaults()
            .with_custom("10.99.0.0/16")
            .with_custom("10.99.0.0/16");
        assert!(list.is_no_resolve(ip("10.99.5.5")));
        assert_eq!(
            list.rules()
                .iter()
                .filter(|rule| rule.cidr.to_string() == "10.99.0.0/16")
                .count(),
            1
        );
        assert_eq!(
            list.lookup(ip("10.99.5.5")).map(|rule| rule.origin),
            Some(BypassOrigin::Custom)
        );
    }

    #[test]
    fn longest_prefix_wins() {
        let list = BypassList::new()
            .with_rule(BypassRule {
                cidr: "10.0.0.0/8".parse().unwrap(),
                no_resolve: true,
                origin: BypassOrigin::Custom,
            })
            .with_rule(BypassRule {
                cidr: "10.1.2.3/32".parse().unwrap(),
                no_resolve: false,
                origin: BypassOrigin::Custom,
            });
        assert!(list.is_no_resolve(ip("10.9.9.9")));
        // 更具体的前缀优先：/32 显式关掉了 no-resolve
        assert!(list.is_bypass(ip("10.1.2.3")));
        assert!(!list.is_no_resolve(ip("10.1.2.3")));
    }

    #[test]
    fn cidrs_expose_the_same_set() {
        let list = BypassList::with_defaults();
        let cidrs = list.cidrs();
        assert_eq!(cidrs.len(), list.rules().len());
        assert!(cidrs.contains(&"192.168.65.0/24".parse().unwrap()));
        assert!(cidrs.contains(&"100.64.0.0/10".parse().unwrap()));
    }

    #[test]
    fn origin_labels_are_stable() {
        assert_eq!(BypassOrigin::DockerVpnkit.as_str(), "docker-vpnkit");
        assert_eq!(BypassOrigin::ATrustGateway.as_str(), "atrust-gateway");
        assert_eq!(BypassOrigin::Custom.as_str(), "custom");
    }

    #[test]
    fn static_constants_match_documented_defaults() {
        assert_eq!(DOCKER_VPNKIT_CIDRS, &["192.168.65.0/24"]);
        assert_eq!(ATRUST_GATEWAY_CIDRS, &["100.64.0.0/10"]);
        assert_eq!(default_vpn_bypass().len(), 2);
    }
}
