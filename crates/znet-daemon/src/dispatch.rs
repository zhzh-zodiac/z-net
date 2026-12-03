//! 目的地址分流决策。
//!
//! 单 TUN 收到的每个包只有两条路（`ARCHITECTURE.md` §2.2）：
//!
//! ```text
//! 虚拟网 IP / 对端子网 / 出口接管  ->  Egress::Overlay  （EasyTier 虚拟 Socket）
//! 其余规则流量                    ->  Egress::Stack    （smoltcp 四元组终结 -> 线路）
//! ```
//!
//! 判定顺序**必须**是「旁路 -> 虚拟网 -> 子网 -> 接管 -> 栈」：
//! 先判旁路是因为回环、链路本地、组播无论如何都不能进隧道，否则会把
//! EasyTier 自己的发现流量、`docker-atrust` 的 `vpnkit` 连接卷进隧道
//! （架构里的「防环路」要求）。

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_overlay::OverlayRoutes;

use crate::bypass::BypassList;

/// 出站方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Egress {
    /// 走 EasyTier 覆盖网。
    Overlay,
    /// 走 `znet-stack` -> `znet-proxy` 的常规分流。
    Stack,
}

impl Egress {
    pub fn as_str(self) -> &'static str {
        match self {
            Egress::Overlay => "overlay",
            Egress::Stack => "stack",
        }
    }
}

/// 默认旁路网段：这些地址永远不进隧道。
///
/// - 回环：本地服务（`docker-atrust`、内置 DNS）必须留在本机；
/// - 链路本地 / 组播：EasyTier 发现、mDNS、STUN 都在这里；
/// - `0.0.0.0/8`：本机地址语义，不能当远端。
pub const DEFAULT_BYPASS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "169.254.0.0/16",
    "fe80::/10",
    "224.0.0.0/4",
    "ff00::/8",
    "0.0.0.0/8",
];

/// 分流器。
#[derive(Debug, Clone)]
pub struct Dispatcher {
    routes: OverlayRoutes,
    capture_internet: bool,
    bypass: Vec<IpNet>,
    vpn_bypass: BypassList,
}

impl Dispatcher {
    /// 构造；`capture_internet` 表示是否有对端提供 L3 出口（决定公网流量去向）。
    pub fn new(routes: OverlayRoutes, capture_internet: bool) -> Self {
        Self {
            routes,
            capture_internet,
            bypass: Vec::new(),
            vpn_bypass: BypassList::new(),
        }
    }

    /// 带上默认旁路清单。
    pub fn with_default_bypass(mut self) -> Self {
        self.bypass = DEFAULT_BYPASS
            .iter()
            .map(|cidr| cidr.parse().expect("static bypass cidr is valid"))
            .collect();
        self
    }

    /// 带上容器 VPN / aTrust 网关旁路（`DIRECT + no-resolve`）。
    ///
    /// 这一层是**默认行为**：`docker-atrust` 的 `vpnkit` 隧道流量一旦被 TUN 截获
    /// 就会形成连接风暴（见 `ARCHITECTURE.md` §2.3），因此不能等用户手配。
    pub fn with_vpn_bypass(mut self) -> Self {
        self.vpn_bypass = BypassList::with_defaults();
        self.bypass.extend(self.vpn_bypass.cidrs());
        self
    }

    /// 替换成一份显式旁路清单（含 `no-resolve` 标记）。
    pub fn with_bypass_list(mut self, list: BypassList) -> Self {
        self.bypass.extend(list.cidrs());
        self.vpn_bypass = list;
        self
    }

    /// 追加自定义旁路（Docker `vpnkit` 网关、aTrust 网关 IP 等）。
    pub fn with_bypass<I>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = IpNet>,
    {
        self.bypass.extend(cidrs);
        self
    }

    /// 覆盖网路由表。
    pub fn routes(&self) -> &OverlayRoutes {
        &self.routes
    }

    /// 是否接管公网流量。
    pub fn capture_internet(&self) -> bool {
        self.capture_internet
    }

    /// 是否命中旁路清单。
    pub fn is_bypass(&self, ip: IpAddr) -> bool {
        self.bypass.iter().any(|cidr| cidr.contains(&ip)) || self.vpn_bypass.is_bypass(ip)
    }

    /// 命中旁路且要求「不发 DNS 查询」（`DIRECT + no-resolve`）。
    pub fn is_no_resolve(&self, ip: IpAddr) -> bool {
        self.vpn_bypass.is_no_resolve(ip)
    }

    /// 当前 VPN 旁路清单（`status` / 诊断用）。
    pub fn vpn_bypass_rules(&self) -> &[crate::bypass::BypassRule] {
        self.vpn_bypass.rules()
    }

    /// 决定出站方向。
    pub fn decide(&self, dst: IpAddr) -> Egress {
        let route = self.routes.lookup(dst);
        if self.routes.is_virtual(dst)
            || route.is_some_and(|route| route.kind != znet_overlay::RouteKind::ExitNode)
        {
            return Egress::Overlay;
        }
        if dst.is_loopback() || self.is_bypass(dst) {
            return Egress::Stack;
        }
        if route.is_some() {
            return Egress::Overlay;
        }
        if self.capture_internet {
            Egress::Overlay
        } else {
            Egress::Stack
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use znet_overlay::{PeerInfo, SubnetRoute};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn dispatcher(capture: bool) -> Dispatcher {
        let mut routes = OverlayRoutes::new(Some(net("10.144.0.0/24")));
        routes.insert(SubnetRoute::new(
            net("192.168.1.0/24"),
            1,
            Some(ip("10.144.0.2")),
        ));
        Dispatcher::new(routes, capture).with_default_bypass()
    }

    #[test]
    fn virtual_network_goes_overlay() {
        assert_eq!(dispatcher(false).decide(ip("10.144.0.9")), Egress::Overlay);
    }

    #[test]
    fn home_subnet_goes_overlay() {
        assert_eq!(dispatcher(false).decide(ip("192.168.1.9")), Egress::Overlay);
    }

    #[test]
    fn internet_depends_on_capture() {
        assert_eq!(dispatcher(false).decide(ip("1.1.1.1")), Egress::Stack);
        assert_eq!(dispatcher(true).decide(ip("1.1.1.1")), Egress::Overlay);
        assert_eq!(dispatcher(true).decide(ip("2001:db8::1")), Egress::Overlay);
    }

    #[test]
    fn loopback_and_link_local_never_enter_tunnel() {
        let d = dispatcher(true);
        for address in [
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "fe80::1",
            "224.0.0.251",
            "0.0.0.1",
        ] {
            assert_eq!(
                d.decide(ip(address)),
                Egress::Stack,
                "{address} must bypass the tunnel"
            );
        }
    }

    #[test]
    fn custom_bypass_wins_over_capture() {
        let mut d = dispatcher(true);
        d = d.with_bypass([net("192.168.65.0/24")]); // docker vpnkit gateway
        assert_eq!(d.decide(ip("192.168.65.3")), Egress::Stack);
        assert!(d.is_bypass(ip("192.168.65.3")));
    }

    #[test]
    fn exit_node_capture_routes_route_internet_into_overlay() {
        // 即使 capture_internet=false，对端发布的 /1 接管路由也会命中原表
        let peers = vec![PeerInfo::new(2, "pc").with_exit_node(true)];
        let routes = OverlayRoutes::from_peers(&peers, Some(net("10.144.0.0/24")));
        let d = Dispatcher::new(routes, false).with_default_bypass();
        assert_eq!(d.decide(ip("8.8.8.8")), Egress::Overlay);
        assert_eq!(d.decide(ip("200.1.2.3")), Egress::Overlay);
    }

    #[test]
    fn egress_labels_are_stable() {
        assert_eq!(Egress::Overlay.as_str(), "overlay");
        assert_eq!(Egress::Stack.as_str(), "stack");
    }

    #[test]
    fn accessors_report_configuration() {
        let d = dispatcher(true);
        assert!(d.capture_internet());
        assert!(d.routes().is_virtual(ip("10.144.0.1")));
        assert!(!d.is_bypass(ip("8.8.8.8")));
    }
}
