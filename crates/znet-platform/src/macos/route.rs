//! 路由规划与下发命令。
//!
//! 单 TUN 接管全机流量时，路由必须严格按优先级下发（`ARCHITECTURE.md` §2.3）：
//!
//! ```text
//! 虚拟网 CIDR  >  对端发布的家庭子网  >  互联网接管（0.0.0.0/1 + 128.0.0.0/1）
//! ```
//!
//! 用两条 `/1` 接管互联网而不是改 `default`：既有路由更长、能盖住所有公网地址，
//! 又不覆盖默认网关，EasyTier 与 `OsTransport` 的物理出站不会被误导入 TUN。
//!
//! 本模块产出「命令对」（`apply` + 对应 `restore`），由
//! [`crate::restore::Takeover`] 负责执行与回滚，因此规划本身是纯函数、可逐字断言。

use std::net::Ipv4Addr;

use ipnet::IpNet;

use crate::error::PlatformError;
use crate::restore::{CommandPair, SystemCommand};

/// macOS `utun` 接口 IPv4 地址与 MTU 配置命令对。
///
/// `utun` 是点对点接口，必须先通过 `ifconfig <if> inet <addr> <addr> netmask <mask> mtu <mtu> up`
/// 配置 IPv4 地址，内核才会将匹配路由的 IPv4 流量送入该接口。
pub fn utun_address_pair(
    interface: &str,
    address: Ipv4Addr,
    netmask: Ipv4Addr,
    mtu: u32,
) -> CommandPair {
    let addr = address.to_string();
    let mask = netmask.to_string();
    let mtu = mtu.to_string();
    CommandPair::new(
        SystemCommand::new(
            "ifconfig",
            [
                interface,
                "inet",
                addr.as_str(),
                addr.as_str(),
                "netmask",
                mask.as_str(),
                "mtu",
                mtu.as_str(),
                "up",
            ],
        ),
        SystemCommand::new("ifconfig", [interface, "delete", addr.as_str()]),
    )
}

/// macOS 物理网卡作用域默认路由（`route -n add -net default <gw> -ifscope <if>`）。
///
/// 下发 `0.0.0.0/1` + `128.0.0.0/1` 指向 `utun` 后，绑定 `IP_BOUND_IF(<if>)` 的出站
/// socket 在 XNU 内核查表时需要命中 `-ifscope <if>` 的默认路由，否则会因全局 `/1`
/// 路由接口不匹配而直接返回 `ENETUNREACH (os error 51)`。
pub fn macos_ifscope_default_pair(gateway: Ipv4Addr, interface: &str) -> CommandPair {
    let gw = gateway.to_string();
    CommandPair::new(
        SystemCommand::new(
            "route",
            ["-n", "add", "-net", "default", gw.as_str(), "-ifscope", interface],
        ),
        SystemCommand::new(
            "route",
            [
                "-n",
                "delete",
                "-net",
                "default",
                gw.as_str(),
                "-ifscope",
                interface,
            ],
        ),
    )
}

/// 互联网接管路由 A（覆盖 `0.0.0.0/1`）。
pub const CAPTURE_ROUTE_A: &str = "0.0.0.0/1";
/// 互联网接管路由 B（覆盖 `128.0.0.0/1`）。
pub const CAPTURE_ROUTE_B: &str = "128.0.0.0/1";

/// 路由来源类型，决定下发顺序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteKind {
    /// 互联网接管（最低优先级）。
    Capture,
    /// 对端发布的家庭网段。
    HomeSubnet,
    /// 虚拟网 CIDR（最高优先级）。
    Virtual,
}

impl RouteKind {
    /// 数值优先级（大者优先下发）。
    pub fn priority(self) -> u8 {
        match self {
            RouteKind::Virtual => 30,
            RouteKind::HomeSubnet => 20,
            RouteKind::Capture => 10,
        }
    }

    /// 展示名。
    pub fn as_str(self) -> &'static str {
        match self {
            RouteKind::Virtual => "virtual",
            RouteKind::HomeSubnet => "home-subnet",
            RouteKind::Capture => "capture",
        }
    }
}

/// 一条待下发的路由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSpec {
    pub cidr: IpNet,
    pub kind: RouteKind,
    /// 出口接口名（macOS 的 `utun7`）。
    pub interface: String,
}

impl RouteSpec {
    /// 构造。
    pub fn new(cidr: IpNet, kind: RouteKind, interface: impl Into<String>) -> Self {
        Self {
            cidr,
            kind,
            interface: interface.into(),
        }
    }

    /// 目标参数：`/32`（IPv4）与 `/128`（IPv6）用 `-host`，其余用 `-net`。
    fn target_args(&self) -> Vec<String> {
        let full = if self.cidr.addr().is_ipv4() { 32 } else { 128 };
        let mut args = vec![if self.cidr.prefix_len() == full {
            "-host".to_owned()
        } else {
            "-net".to_owned()
        }];
        args.push(self.cidr.to_string());
        args
    }

    /// 下发命令：`route -n add [-net|-host] <cidr> -interface <if>`。
    pub fn add_command(&self) -> SystemCommand {
        let mut args = vec!["-n".to_owned(), "add".to_owned()];
        args.extend(self.target_args());
        args.push("-interface".to_owned());
        args.push(self.interface.clone());
        SystemCommand::new("route", args)
    }

    /// 还原命令：同一网段、同一接口的 `delete`。
    pub fn delete_command(&self) -> SystemCommand {
        let mut args = vec!["-n".to_owned(), "delete".to_owned()];
        args.extend(self.target_args());
        args.push("-interface".to_owned());
        args.push(self.interface.clone());
        SystemCommand::new("route", args)
    }

    /// 命令对（下发 + 还原）。
    pub fn pair(&self) -> CommandPair {
        CommandPair::new(self.add_command(), self.delete_command())
    }
}

/// 路由下发计划。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    interface: String,
    specs: Vec<RouteSpec>,
}

impl RoutePlan {
    /// 空计划。
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            specs: Vec::new(),
        }
    }

    /// 按「虚拟网 > 家庭子网 > 互联网接管」的顺序构建计划。
    ///
    /// 同一 CIDR 只保留一次；接管路由用 [`CAPTURE_ROUTE_A`] + [`CAPTURE_ROUTE_B`]。
    pub fn build<I, J>(
        interface: impl Into<String>,
        virtual_cidrs: I,
        home_subnets: J,
        capture: bool,
    ) -> Result<Self, PlatformError>
    where
        I: IntoIterator<Item = IpNet>,
        J: IntoIterator<Item = IpNet>,
    {
        let mut plan = Self::new(interface);
        for cidr in virtual_cidrs {
            plan.push(cidr, RouteKind::Virtual)?;
        }
        for cidr in home_subnets {
            plan.push(cidr, RouteKind::HomeSubnet)?;
        }
        if capture {
            for spec in [CAPTURE_ROUTE_A, CAPTURE_ROUTE_B] {
                let cidr: IpNet = spec.parse().expect("static capture route is valid");
                plan.push(cidr, RouteKind::Capture)?;
            }
        }
        Ok(plan)
    }

    /// 追加一条路由；CIDR 已存在时返回 `false`。
    ///
    /// 同一 CIDR 不允许出现在两个优先级里：那意味着上游给了自相矛盾的输入，
    /// 静默保留一个会让「路由为什么走了对端」变得不可解释。
    pub fn push(&mut self, cidr: IpNet, kind: RouteKind) -> Result<bool, PlatformError> {
        if let Some(existing) = self.specs.iter().find(|spec| spec.cidr == cidr) {
            if existing.kind != kind {
                return Err(PlatformError::Plan(format!(
                    "route {cidr} planned twice with different kinds ({}, {})",
                    existing.kind.as_str(),
                    kind.as_str()
                )));
            }
            return Ok(false);
        }
        self.specs
            .push(RouteSpec::new(cidr, kind, self.interface.clone()));
        Ok(true)
    }

    /// 出口接口名。
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// 计划内的路由（已按优先级排序）。
    pub fn specs(&self) -> &[RouteSpec] {
        &self.specs
    }

    /// 按优先级排序后的副本：虚拟网 > 家庭子网 > 接管。
    ///
    /// 同级内按前缀长度降序（更具体的先下发），再按网段字典序，保证输出稳定。
    pub fn sorted_specs(&self) -> Vec<RouteSpec> {
        let mut specs = self.specs.clone();
        specs.sort_by_key(|spec| {
            (
                std::cmp::Reverse(spec.kind.priority()),
                std::cmp::Reverse(spec.cidr.prefix_len()),
                spec.cidr.to_string(),
            )
        });
        specs
    }

    /// 命令对列表（按优先级顺序）。
    pub fn pairs(&self) -> Vec<CommandPair> {
        self.sorted_specs().iter().map(RouteSpec::pair).collect()
    }

    /// 计划是否为空。
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }
}

/// 解析 `route -n get <ip>` 的出口接口名（如 `interface: utun7`）。
pub fn parse_route_get_interface(output: &str) -> Option<String> {
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            let dev = rest.trim();
            if !dev.is_empty() {
                return Some(dev.to_owned());
            }
        }
    }
    None
}

/// 解析 `route -n get default` 中的 IPv4 网关地址（如 `gateway: 172.20.54.1`）。
pub fn parse_route_get_gateway(output: &str) -> Option<Ipv4Addr> {
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// 判断 `route -n get -ifscope <dev> 1.1.1.1` 是否已命中带 `IFSCOPE` 标志的路由。
pub fn parse_route_has_ifscope(output: &str, dev: &str) -> bool {
    parse_route_get_interface(output).as_deref() == Some(dev)
        && output
            .lines()
            .any(|line| line.trim().starts_with("flags:") && line.contains("IFSCOPE"))
}

/// 探测当前默认 IPv4 路由对应的网关（优先匹配指定物理网卡）。
pub fn probe_default_gateway(expected_dev: &str) -> Option<Ipv4Addr> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if let Some(iface) = parse_route_get_interface(&text) {
        if iface != expected_dev {
            let scoped = std::process::Command::new("route")
                .args(["-n", "get", "-ifscope", expected_dev, "default"])
                .output()
                .ok()?;
            if scoped.status.success() {
                return parse_route_get_gateway(&String::from_utf8_lossy(&scoped.stdout));
            }
        }
    }
    parse_route_get_gateway(&text)
}

/// 检查指定物理网卡是否已存在 `-ifscope <dev>` 默认路由。
pub fn has_ifscope_default_route(dev: &str) -> bool {
    let Ok(output) = std::process::Command::new("route")
        .args(["-n", "get", "-ifscope", dev, "1.1.1.1"])
        .output()
    else {
        return false;
    };
    output.status.success() && parse_route_has_ifscope(&String::from_utf8_lossy(&output.stdout), dev)
}

/// 确保 `-ifscope <dev>` 默认路由存在（若缺失则补回）。
pub fn ensure_ifscope_default_route(gateway: Ipv4Addr, dev: &str) -> Result<bool, String> {
    if has_ifscope_default_route(dev) {
        return Ok(false);
    }
    let pair = macos_ifscope_default_pair(gateway, dev);
    let output = std::process::Command::new(&pair.apply.program)
        .args(&pair.apply.args)
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(true)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.contains("File exists") {
            Ok(false)
        } else {
            Err(stderr)
        }
    }
}

/// 查询内核对指定 IPv4 地址实际选择的出口接口名。
pub fn route_get_interface(ip: &str) -> Option<String> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", ip])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_route_get_interface(&String::from_utf8_lossy(&output.stdout))
}

/// 检查关键接管路由是否仍指向当前 `utun`，返回已丢失/漂移的探测目标。
pub fn check_missing_takeover_routes(
    tun_name: &str,
    dns_enabled: bool,
    capture_internet: bool,
) -> Vec<(&'static str, Option<String>)> {
    let mut missing = Vec::new();
    let mut probes: Vec<(&'static str, &'static str)> = Vec::new();
    if dns_enabled {
        probes.push(("198.18.0.1 (fake-dns)", "198.18.0.1"));
    }
    if capture_internet {
        probes.push(("0.0.0.0/1 (via 1.1.1.1)", "1.1.1.1"));
        probes.push(("128.0.0.0/1 (via 128.1.1.1)", "128.1.1.1"));
    }
    for (label, ip) in probes {
        let got = route_get_interface(ip);
        if got.as_deref() != Some(tun_name) {
            missing.push((label, got));
        }
    }
    missing
}

/// 原地补回缺失或被系统/其他进程覆盖的 `utun` 路由（先 `add`，已存在时 `change`）。
pub fn reapply_route_specs(specs: &[RouteSpec]) -> (usize, Vec<String>) {
    let mut restored = 0usize;
    let mut errors = Vec::new();
    for spec in specs {
        let add_cmd = spec.add_command();
        let add_ok = std::process::Command::new(&add_cmd.program)
            .args(&add_cmd.args)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if add_ok {
            restored += 1;
            continue;
        }
        let mut change_args = add_cmd.args.clone();
        if let Some(pos) = change_args.iter().position(|a| a == "add") {
            change_args[pos] = "change".to_owned();
        }
        match std::process::Command::new(&add_cmd.program)
            .args(&change_args)
            .output()
        {
            Ok(out) if out.status.success() => restored += 1,
            Ok(out) => {
                let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                errors.push(format!("{} -> {}", spec.cidr, msg));
            }
            Err(err) => errors.push(format!("{} -> {err}", spec.cidr)),
        }
    }
    (restored, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_route_get_interface_extracts_device_name() {
        let sample = "\
   route to: 198.18.0.1
destination: 198.18.0.0
       mask: 255.254.0.0
  interface: utun7
      flags: <UP,DONE,STATIC,PRCLONING>
";
        assert_eq!(parse_route_get_interface(sample).as_deref(), Some("utun7"));
        assert_eq!(parse_route_get_interface("no interface line"), None);
    }

    #[test]
    fn parse_route_get_gateway_and_ifscope_flag() {
        let sample = "\
   route to: 1.1.1.1
destination: default
       mask: default
    gateway: 172.20.54.1
  interface: en8
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,IFSCOPE,IFREF>
";
        assert_eq!(
            parse_route_get_gateway(sample),
            Some(Ipv4Addr::new(172, 20, 54, 1))
        );
        assert!(parse_route_has_ifscope(sample, "en8"));
        assert!(!parse_route_has_ifscope(sample, "en0"));
        assert!(!parse_route_has_ifscope(
            sample.replace("IFSCOPE,", "").as_str(),
            "en8"
        ));
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn plan() -> RoutePlan {
        RoutePlan::build(
            "utun7",
            [net("10.144.0.0/24")],
            [net("192.168.1.0/24"), net("10.8.0.0/24")],
            true,
        )
        .unwrap()
    }

    #[test]
    fn build_orders_virtual_then_home_then_capture() {
        let plan = plan();
        let kinds: Vec<_> = plan.specs().iter().map(|s| s.kind).collect();
        assert_eq!(kinds[0], RouteKind::Virtual);
        assert_eq!(kinds.last(), Some(&RouteKind::Capture));
        // 家庭子网排在接管之前
        let first_capture = kinds.iter().position(|k| *k == RouteKind::Capture).unwrap();
        assert!(kinds[..first_capture]
            .iter()
            .all(|k| *k == RouteKind::Virtual || *k == RouteKind::HomeSubnet));
        // 1 个虚拟网 + 2 个家庭子网 + 2 条接管 /1 路由
        assert_eq!(plan.specs().len(), 5);
    }

    #[test]
    fn sorted_specs_use_priority_not_insertion_order() {
        let mut plan = RoutePlan::new("utun3");
        plan.push(net("0.0.0.0/1"), RouteKind::Capture).unwrap();
        plan.push(net("192.168.1.0/24"), RouteKind::HomeSubnet)
            .unwrap();
        plan.push(net("10.144.0.0/24"), RouteKind::Virtual).unwrap();
        let sorted: Vec<_> = plan.sorted_specs().iter().map(|s| s.kind).collect();
        assert_eq!(
            sorted,
            vec![
                RouteKind::Virtual,
                RouteKind::HomeSubnet,
                RouteKind::Capture
            ]
        );
    }

    #[test]
    fn same_cidr_same_kind_is_deduped() {
        let mut plan = RoutePlan::new("utun7");
        assert!(plan
            .push(net("192.168.1.0/24"), RouteKind::HomeSubnet)
            .unwrap());
        assert!(!plan
            .push(net("192.168.1.0/24"), RouteKind::HomeSubnet)
            .unwrap());
        assert_eq!(plan.specs().len(), 1);
    }

    #[test]
    fn same_cidr_different_kind_is_rejected() {
        let mut plan = RoutePlan::new("utun7");
        plan.push(net("192.168.1.0/24"), RouteKind::HomeSubnet)
            .unwrap();
        let err = plan
            .push(net("192.168.1.0/24"), RouteKind::Virtual)
            .unwrap_err();
        assert!(err.to_string().contains("planned twice"), "{err}");
    }

    #[test]
    fn add_and_delete_commands_are_mirrored() {
        let spec = RouteSpec::new(net("192.168.1.0/24"), RouteKind::HomeSubnet, "utun7");
        assert_eq!(
            spec.add_command().display_line(),
            "route -n add -net 192.168.1.0/24 -interface utun7"
        );
        assert_eq!(
            spec.delete_command().display_line(),
            "route -n delete -net 192.168.1.0/24 -interface utun7"
        );
    }

    #[test]
    fn single_host_routes_use_host_flag() {
        let v4 = RouteSpec::new(net("10.144.0.9/32"), RouteKind::Virtual, "utun2");
        assert_eq!(
            v4.add_command().display_line(),
            "route -n add -host 10.144.0.9/32 -interface utun2"
        );
        let v6 = RouteSpec::new(net("fd00::9/128"), RouteKind::Virtual, "utun2");
        assert_eq!(
            v6.add_command().display_line(),
            "route -n add -host fd00::9/128 -interface utun2"
        );
    }

    #[test]
    fn capture_routes_are_the_two_halves() {
        let plan = RoutePlan::build("utun7", [] as [IpNet; 0], [] as [IpNet; 0], true).unwrap();
        let cidrs: Vec<String> = plan.specs().iter().map(|s| s.cidr.to_string()).collect();
        assert_eq!(cidrs, vec!["0.0.0.0/1", "128.0.0.0/1"]);
        assert!(plan.specs().iter().all(|s| s.kind == RouteKind::Capture));
    }

    #[test]
    fn plan_without_capture_only_has_known_subnets() {
        let plan =
            RoutePlan::build("utun7", [net("10.144.0.0/24")], [] as [IpNet; 0], false).unwrap();
        assert_eq!(plan.specs().len(), 1);
        assert!(!plan.specs().iter().any(|s| s.kind == RouteKind::Capture));
    }

    #[test]
    fn pairs_cover_every_spec_with_a_reverse() {
        let plan = plan();
        let pairs = plan.pairs();
        assert_eq!(pairs.len(), plan.specs().len());
        for pair in &pairs {
            let restore = pair.restore.as_ref().expect("route restore is mandatory");
            assert_eq!(restore.program, "route");
            assert!(restore.args.contains(&"delete".to_owned()));
            assert!(pair.apply.args.contains(&"add".to_owned()));
        }
    }

    #[test]
    fn empty_plan_is_empty() {
        let plan = RoutePlan::new("utun0");
        assert!(plan.is_empty());
        assert!(plan.pairs().is_empty());
    }

    #[test]
    fn utun_address_pair_builds_ifconfig_apply_and_restore() {
        let pair = utun_address_pair(
            "utun7",
            Ipv4Addr::new(10, 144, 0, 3),
            Ipv4Addr::new(255, 255, 255, 0),
            1500,
        );
        assert_eq!(
            pair.apply.display_line(),
            "ifconfig utun7 inet 10.144.0.3 10.144.0.3 netmask 255.255.255.0 mtu 1500 up"
        );
        assert_eq!(
            pair.restore.unwrap().display_line(),
            "ifconfig utun7 delete 10.144.0.3"
        );
    }
}
