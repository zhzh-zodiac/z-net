//! 子网路由：解析、去重、优先级与查表。
//!
//! 覆盖网里会同时存在三类目的地址，优先级严格递减（`ARCHITECTURE.md` §2.3）：
//!
//! ```text
//! 虚拟网 CIDR  >  对端发布的家庭子网  >  互联网接管（0.0.0.0/1 + 128.0.0.0/1）
//! ```
//!
//! 本模块只做**纯数据**计算：给定一个目的 IP，判断它是否属于覆盖网、以及命中哪条
//! 对端子网。真正的路由下发在 `znet-platform`。

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_core::NetResult;

use crate::provider::{PeerId, PeerInfo};

/// 互联网接管用的两条 `/1` 路由（比默认路由更长，因此只盖住「其它所有地址」，
/// 不动 `default` 本身）。
pub const CAPTURE_ROUTE_A: &str = "0.0.0.0/1";
/// 见 [`CAPTURE_ROUTE_A`]。
pub const CAPTURE_ROUTE_B: &str = "128.0.0.0/1";

/// 路由来源类型，决定优先级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteKind {
    /// 互联网接管（`0.0.0.0/1` / `128.0.0.0/1`），最低优先级。
    ExitNode,
    /// 对端 / 旁路由发布的家庭网段。
    HomeSubnet,
    /// 本机虚拟网 CIDR，最高优先级。
    Virtual,
}

impl RouteKind {
    /// 数值优先级（大者优先）。
    pub fn priority(self) -> u8 {
        match self {
            RouteKind::Virtual => 30,
            RouteKind::HomeSubnet => 20,
            RouteKind::ExitNode => 10,
        }
    }

    /// 展示名。
    pub fn as_str(self) -> &'static str {
        match self {
            RouteKind::Virtual => "virtual",
            RouteKind::HomeSubnet => "home-subnet",
            RouteKind::ExitNode => "exit-node",
        }
    }

    /// 按前缀长度推断类型：`/0`、`/1` 视为互联网接管，其余视为子网。
    pub fn infer(cidr: IpNet) -> Self {
        if cidr.prefix_len() <= 1 {
            RouteKind::ExitNode
        } else {
            RouteKind::HomeSubnet
        }
    }
}

/// 一条覆盖网路由。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetRoute {
    /// 目的网段。
    pub cidr: IpNet,
    /// 发布该网段的对端 ID（`0` 表示本机 / 未知）。
    pub via_peer: PeerId,
    /// 发布者虚拟 IP（便于展示与直连）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_vip: Option<IpAddr>,
    /// 来源类型。
    pub kind: RouteKind,
}

impl SubnetRoute {
    /// 由 CIDR + 对端构造，类型自动推断。
    pub fn new(cidr: IpNet, via_peer: PeerId, via_vip: Option<IpAddr>) -> Self {
        Self {
            cidr,
            via_peer,
            via_vip,
            kind: RouteKind::infer(cidr),
        }
    }

    /// 指定类型构造（虚拟网路由用）。
    pub fn with_kind(cidr: IpNet, via_peer: PeerId, kind: RouteKind) -> Self {
        Self {
            cidr,
            via_peer,
            via_vip: None,
            kind,
        }
    }

    /// 是否互联网接管路由。
    pub fn is_capture(&self) -> bool {
        self.kind == RouteKind::ExitNode
    }

    /// 是否包含某地址。
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.cidr.contains(&ip)
    }

    /// 排序键：优先级降序、前缀长度降序、网段升序，保证输出稳定可比对。
    fn sort_key(&self) -> (u8, u8, String) {
        (
            self.kind.priority(),
            self.cidr.prefix_len(),
            self.cidr.to_string(),
        )
    }

    /// 解析一条路由规格。
    ///
    /// 支持四种写法：
    /// - `10.0.0.0/24`：网段，对端未知；
    /// - `10.0.0.7`：单地址，等价 `/32`（IPv6 为 `/128`）；
    /// - `10.0.0.0/24@1234`：指定发布者 peer_id；
    /// - `10.0.0.0/24@10.144.0.2`：指定发布者虚拟 IP。
    pub fn parse_spec(spec: &str) -> NetResult<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(znet_core::NetError::Config("empty route spec".into()));
        }

        let (cidr_part, owner) = match spec.split_once('@') {
            Some((cidr, owner)) => (cidr.trim(), Some(owner.trim())),
            None => (spec, None),
        };
        if let Some(owner) = owner {
            if owner.is_empty() {
                return Err(znet_core::NetError::Config(format!(
                    "empty route owner in {spec:?}"
                )));
            }
        }

        let cidr = parse_cidr(cidr_part)?;

        let mut via_peer = 0;
        let mut via_vip = None;
        if let Some(owner) = owner {
            match owner.parse::<PeerId>() {
                Ok(id) => via_peer = id,
                Err(_) => {
                    let ip: IpAddr = owner.parse().map_err(|_| {
                        znet_core::NetError::Config(format!("bad route owner in {spec:?}"))
                    })?;
                    via_vip = Some(ip);
                }
            }
        }

        Ok(SubnetRoute::new(cidr, via_peer, via_vip))
    }
}

/// 解析 `cidr` 或裸 IP（裸 IP 视为全 1 前缀）。
pub fn parse_cidr(input: &str) -> NetResult<IpNet> {
    let input = input.trim();
    if input.is_empty() {
        return Err(znet_core::NetError::Config("empty cidr".into()));
    }
    if let Ok(net) = input.parse::<IpNet>() {
        return Ok(net);
    }
    match input.parse::<IpAddr>() {
        Ok(ip) => {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            IpNet::new(ip, prefix)
                .map_err(|e| znet_core::NetError::Config(format!("bad cidr {input:?}: {e}")))
        }
        Err(_) => Err(znet_core::NetError::Config(format!("bad cidr {input:?}"))),
    }
}

/// 覆盖网路由表。
///
/// 由「本机虚拟网 CIDR + 对端发布的子网」组成，提供带优先级的查表能力。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlayRoutes {
    virtual_ipv4: Option<IpNet>,
    routes: Vec<SubnetRoute>,
}

impl OverlayRoutes {
    /// 空路由表。
    pub fn new(virtual_ipv4: Option<IpNet>) -> Self {
        Self {
            virtual_ipv4,
            routes: Vec::new(),
        }
    }

    /// 从对端列表汇总路由。
    ///
    /// 同一 `(cidr, peer)` 只保留一条；不同 peer 发布同网段时都保留，
    /// 由 `lookup` 的稳定排序决定先命中谁（便于上层发现冲突并提示）。
    pub fn from_peers(peers: &[PeerInfo], virtual_ipv4: Option<IpNet>) -> Self {
        let mut table = Self::new(virtual_ipv4);
        for peer in peers {
            for cidr in &peer.subnet_routes {
                table.insert(SubnetRoute::new(*cidr, peer.peer_id, peer.vip));
            }
            if peer.is_exit_node {
                for spec in [CAPTURE_ROUTE_A, CAPTURE_ROUTE_B] {
                    if let Ok(cidr) = spec.parse::<IpNet>() {
                        table.insert(SubnetRoute::with_kind(
                            cidr,
                            peer.peer_id,
                            RouteKind::ExitNode,
                        ));
                    }
                }
            }
        }
        table
    }

    /// 插入一条路由；重复时返回 `false`。
    pub fn insert(&mut self, route: SubnetRoute) -> bool {
        let duplicate = self
            .routes
            .iter()
            .any(|r| r.cidr == route.cidr && r.via_peer == route.via_peer);
        if duplicate {
            return false;
        }
        self.routes.push(route);
        true
    }

    /// 追加若干条路由规格。
    pub fn extend_specs<I, S>(&mut self, specs: I) -> NetResult<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in specs {
            self.insert(SubnetRoute::parse_spec(spec.as_ref())?);
        }
        Ok(())
    }

    /// 本机虚拟网 CIDR。
    pub fn virtual_ipv4(&self) -> Option<IpNet> {
        self.virtual_ipv4
    }

    /// 设置本机虚拟网 CIDR。
    pub fn set_virtual_ipv4(&mut self, cidr: Option<IpNet>) {
        self.virtual_ipv4 = cidr;
    }

    /// 全部路由（插入顺序）。
    pub fn as_slice(&self) -> &[SubnetRoute] {
        &self.routes
    }

    /// 按优先级稳定排序后的路由，用于路由下发。
    pub fn sorted(&self) -> Vec<SubnetRoute> {
        let mut out = self.routes.clone();
        out.sort_by_key(|route| std::cmp::Reverse(route.sort_key()));
        out
    }

    /// 非接管类路由（家庭子网）。
    pub fn home_subnets(&self) -> Vec<IpNet> {
        self.routes
            .iter()
            .filter(|r| r.kind == RouteKind::HomeSubnet)
            .map(|r| r.cidr)
            .collect()
    }

    /// 该地址是否属于虚拟网。
    pub fn is_virtual(&self, ip: IpAddr) -> bool {
        self.virtual_ipv4.is_some_and(|net| net.contains(&ip))
    }

    /// 查表：命中返回路由（最长前缀优先，其次优先级高者）。
    ///
    /// 虚拟网内地址**不返回**路由——它们直接走 EasyTier 虚拟 Socket，
    /// 不需要也不应该被当作「经某对端子网」转发。用 [`Self::is_virtual`] 判断。
    pub fn lookup(&self, ip: IpAddr) -> Option<&SubnetRoute> {
        if self.is_virtual(ip) {
            return None;
        }
        self.routes
            .iter()
            .filter(|route| route.contains(ip))
            .max_by(|a, b| a.sort_key().cmp(&b.sort_key()))
    }

    /// 该地址是否应由覆盖网承载（虚拟网内，或命中任一对端子网）。
    pub fn contains_overlay(&self, ip: IpAddr) -> bool {
        self.is_virtual(ip) || self.routes.iter().any(|route| route.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn peer(id: PeerId, subnets: &[&str]) -> PeerInfo {
        PeerInfo::new(id, format!("peer-{id}"))
            .with_vip(ip(&format!("10.144.0.{}", id % 250 + 1)))
            .with_subnets(subnets.iter().map(|s| net(s)))
    }

    #[test]
    fn parse_spec_variants() {
        let r = SubnetRoute::parse_spec("192.168.1.0/24").unwrap();
        assert_eq!(r.cidr, net("192.168.1.0/24"));
        assert_eq!(r.via_peer, 0);
        assert_eq!(r.kind, RouteKind::HomeSubnet);

        let r = SubnetRoute::parse_spec("10.144.0.7").unwrap();
        assert_eq!(r.cidr.prefix_len(), 32);
        assert!(r.contains(ip("10.144.0.7")));

        let r = SubnetRoute::parse_spec("10.0.0.0/24@42").unwrap();
        assert_eq!(r.via_peer, 42);

        let r = SubnetRoute::parse_spec("10.0.0.0/24@10.144.0.2").unwrap();
        assert_eq!(r.via_vip, Some(ip("10.144.0.2")));

        let r = SubnetRoute::parse_spec("0.0.0.0/1").unwrap();
        assert_eq!(r.kind, RouteKind::ExitNode);
    }

    #[test]
    fn parse_spec_rejects_junk() {
        for bad in [
            "",
            "  ",
            "10.0.0.0/24@",
            "10.0.0.0/24@nope",
            "not-a-cidr",
            "10.0.0.0/99",
        ] {
            assert!(
                SubnetRoute::parse_spec(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn virtual_network_has_highest_priority() {
        let mut table = OverlayRoutes::new(Some(net("10.144.0.0/24")));
        table.insert(SubnetRoute::parse_spec("10.0.0.0/8@7").unwrap());

        assert!(table.is_virtual(ip("10.144.0.5")));
        // 虚拟网地址不会再被当成「经对端子网转发」
        assert!(table.lookup(ip("10.144.0.5")).is_none());
        assert!(table.contains_overlay(ip("10.144.0.5")));
        // 10/8 覆盖了虚拟网前缀，但查表仍优先识别虚拟网
        assert!(RouteKind::Virtual.priority() > RouteKind::HomeSubnet.priority());
    }

    #[test]
    fn longest_prefix_wins() {
        let mut table = OverlayRoutes::new(Some(net("10.144.0.0/24")));
        table
            .extend_specs(["10.0.0.0/8@1", "10.1.2.0/24@2"])
            .unwrap();

        assert_eq!(table.lookup(ip("10.1.2.9")).unwrap().via_peer, 2);
        assert_eq!(table.lookup(ip("10.9.9.9")).unwrap().via_peer, 1);
        assert!(table.lookup(ip("192.168.5.5")).is_none());
        assert!(!table.contains_overlay(ip("192.168.5.5")));
    }

    #[test]
    fn routes_dedup_by_cidr_and_peer() {
        let mut table = OverlayRoutes::new(None);
        assert!(table.insert(SubnetRoute::parse_spec("192.168.1.0/24@1").unwrap()));
        assert!(!table.insert(SubnetRoute::parse_spec("192.168.1.0/24@1").unwrap()));
        // 不同对端发布同一网段都保留
        assert!(table.insert(SubnetRoute::parse_spec("192.168.1.0/24@2").unwrap()));
        assert_eq!(table.as_slice().len(), 2);
    }

    #[test]
    fn from_peers_aggregates_subnets_and_exit_routes() {
        let peers = vec![
            peer(1, &["192.168.1.0/24"]),
            peer(2, &["10.8.0.0/24"]).with_exit_node(true),
        ];
        let table = OverlayRoutes::from_peers(&peers, Some(net("10.144.0.0/24")));

        assert_eq!(table.home_subnets().len(), 2);
        // 出口节点补上两条 /1 接管路由
        let captures: Vec<_> = table.as_slice().iter().filter(|r| r.is_capture()).collect();
        assert_eq!(captures.len(), 2);
        assert!(captures.iter().all(|r| r.via_peer == 2));
        assert!(table.contains_overlay(ip("192.168.1.20")));
        assert!(table.contains_overlay(ip("10.8.0.20")));
    }

    #[test]
    fn sorted_puts_virtual_and_subnets_before_capture() {
        let peers = vec![
            peer(2, &["10.8.0.0/24"]).with_exit_node(true),
            peer(1, &["192.168.1.0/24"]),
        ];
        let table = OverlayRoutes::from_peers(&peers, Some(net("10.144.0.0/24")));
        let sorted = table.sorted();
        let kinds: Vec<_> = sorted.iter().map(|r| r.kind).collect();
        let first_capture = kinds
            .iter()
            .position(|k| *k == RouteKind::ExitNode)
            .unwrap();
        assert!(
            kinds[..first_capture]
                .iter()
                .all(|k| *k != RouteKind::ExitNode),
            "capture routes must sort last: {kinds:?}"
        );
        // /24 比 /8 更具体，排在前面
        assert_eq!(sorted[0].cidr.prefix_len(), 24);
    }

    #[test]
    fn ipv6_single_address_becomes_128() {
        let r = SubnetRoute::parse_spec("fd00::1").unwrap();
        assert_eq!(r.cidr.prefix_len(), 128);
        assert!(r.contains(ip("fd00::1")));
        assert!(!r.contains(ip("fd00::2")));
    }

    #[test]
    fn capture_routes_cover_internet_but_not_default() {
        let a: IpNet = CAPTURE_ROUTE_A.parse().unwrap();
        let b: IpNet = CAPTURE_ROUTE_B.parse().unwrap();
        // 0.0.0.0/1 覆盖 0.0.0.0 ~ 127.255.255.255
        assert!(a.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!a.contains(&IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))));
        // 128.0.0.0/1 覆盖 128.0.0.0 ~ 255.255.255.255
        assert!(b.contains(&IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))));
        assert!(!b.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert_eq!(a.prefix_len(), 1);
        assert_eq!(b.prefix_len(), 1);
    }
}
