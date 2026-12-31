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

use ipnet::{IpNet, Ipv4Net};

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
            [
                "-n",
                "add",
                "-net",
                "default",
                gw.as_str(),
                "-ifscope",
                interface,
            ],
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
        let mut args = Vec::new();
        if self.cidr.addr().is_ipv6() {
            args.push("-inet6".to_owned());
        }
        if self.cidr.prefix_len() == full {
            args.extend(["-host".to_owned(), self.cidr.addr().to_string()]);
        } else {
            args.extend(["-net".to_owned(), self.cidr.to_string()]);
        }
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

/// 只接受作用域默认路由，忽略特定目标的主机路由和缓存。
pub fn parse_route_has_ifscope(output: &str, dev: &str) -> bool {
    parse_route_get_interface(output).as_deref() == Some(dev)
        && output.lines().any(|line| {
            line.trim()
                .strip_prefix("destination:")
                .is_some_and(|v| v.trim() == "default")
        })
        && output
            .lines()
            .any(|line| line.trim().starts_with("flags:") && line.contains("IFSCOPE"))
}

/// Build a route through the physical gateway and its inverse.
pub fn macos_gateway_bypass_pair(cidr: Ipv4Net, gateway: Ipv4Addr) -> CommandPair {
    let (kind, destination) = if cidr.prefix_len() == 32 {
        ("-host", cidr.addr().to_string())
    } else {
        ("-net", cidr.trunc().to_string())
    };
    let gateway = gateway.to_string();
    let command =
        |action| SystemCommand::new("route", ["-n", action, kind, &destination, &gateway]);
    CommandPair::new(command("add"), command("delete"))
}

/// Read exact prefixes from numeric IPv4 netstat output. Darwin omits trailing
/// zero octets and may omit the prefix length on octet-aligned destinations.
pub fn parse_netstat_ipv4_prefixes(output: &str) -> std::collections::HashSet<Ipv4Net> {
    netstat_ipv4_routes(output)
        .map(|(prefix, _)| prefix)
        .collect()
}

fn netstat_ipv4_routes(output: &str) -> impl Iterator<Item = (Ipv4Net, &str)> {
    output.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let destination = fields.next()?;
        let flags = fields.nth(1)?;
        let interface = fields.next()?;
        if flags.contains('I') || flags.contains('W') {
            return None;
        }
        if destination == "default" {
            return Some((Ipv4Net::default(), interface));
        }
        let (address, explicit_prefix) = match destination.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
            None => (destination, None),
        };
        let mut octets = [0; 4];
        let mut count = 0;
        for part in address.split('.') {
            *octets.get_mut(count)? = part.parse::<u8>().ok()?;
            count += 1;
        }
        let prefix = explicit_prefix.unwrap_or(count as u8 * 8);
        Some((
            Ipv4Net::new(Ipv4Addr::from(octets), prefix).ok()?.trunc(),
            interface,
        ))
    })
}

/// Run a network command with a bounded wait, including child cleanup on timeout.
pub fn run_network_command(program: &str, args: &[&str]) -> Result<String, crate::PlatformError> {
    run_network_command_with_timeout(program, args, std::time::Duration::from_secs(3))
}

pub fn run_network_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Result<String, crate::PlatformError> {
    use crate::process::{CommandExecutor, SystemExecutor};
    use std::sync::atomic::AtomicBool;

    let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    SystemExecutor.run_cancellable(program, &args, timeout, &AtomicBool::new(false))
}

/// 探测当前默认 IPv4 路由对应的网关（优先匹配指定物理网卡）。
pub fn probe_default_gateway(expected_dev: &str) -> Option<Ipv4Addr> {
    let text = run_network_command("route", &["-n", "get", "default"]).ok()?;
    if parse_route_get_interface(&text).is_some_and(|iface| iface != expected_dev) {
        if let Ok(scoped) =
            run_network_command("route", &["-n", "get", "-ifscope", expected_dev, "default"])
        {
            return parse_route_get_gateway(&scoped);
        }
    }
    parse_route_get_gateway(&text)
}

/// 检查指定物理网卡是否已存在 `-ifscope <dev>` 默认路由。
pub fn has_ifscope_default_route(dev: &str) -> bool {
    run_network_command("route", &["-n", "get", "-ifscope", dev, "default"])
        .is_ok_and(|output| parse_route_has_ifscope(&output, dev))
}

/// 确保 `-ifscope <dev>` 默认路由存在（若缺失则补回）。
pub fn ensure_ifscope_default_route(gateway: Ipv4Addr, dev: &str) -> Result<bool, String> {
    if has_ifscope_default_route(dev) {
        return Ok(false);
    }
    let pair = macos_ifscope_default_pair(gateway, dev);
    let args: Vec<_> = pair.apply.args.iter().map(String::as_str).collect();
    match run_network_command(&pair.apply.program, &args) {
        Ok(_) => Ok(true),
        Err(err) if err.to_string().contains("File exists") => Ok(false),
        Err(err) => Err(err.to_string()),
    }
}

/// 查询内核对指定 IPv4 地址实际选择的出口接口名。
pub fn route_get_interface(ip: &str) -> Option<String> {
    let output = run_network_command("route", &["-n", "get", ip]).ok()?;
    parse_route_get_interface(&output)
}

/// 仅在成功读取路由时报告缺失项。探测失败不能通过升级核验或触发补路由。
pub fn check_missing_takeover_routes(
    tun_name: &str,
    dns_enabled: bool,
    capture_internet: bool,
) -> Result<Vec<(&'static str, Option<String>)>, PlatformError> {
    inspect_routes(tun_name, dns_enabled, capture_internet, run_network_command)
}

fn inspect_routes(
    tun_name: &str,
    dns_enabled: bool,
    capture_internet: bool,
    mut run: impl FnMut(&str, &[&str]) -> Result<String, PlatformError>,
) -> Result<Vec<(&'static str, Option<String>)>, PlatformError> {
    let mut missing = Vec::new();
    if dns_enabled {
        let output = run("route", &["-n", "get", "198.18.0.1"])?;
        let got = parse_route_get_interface(&output)
            .ok_or_else(|| PlatformError::Plan("unreadable DNS route".into()))?;
        if got != tun_name {
            missing.push(("198.18.0.1 (fake-dns)", Some(got)));
        }
    }
    if capture_internet {
        let output = run("netstat", &["-rn", "-f", "inet"])?;
        if netstat_ipv4_routes(&output).next().is_none() {
            return Err(PlatformError::Plan("unreadable IPv4 routing table".into()));
        }
        missing.extend(missing_capture_routes(&output, tun_name));
    }
    Ok(missing)
}

fn missing_capture_routes(output: &str, tun_name: &str) -> Vec<(&'static str, Option<String>)> {
    let routes: Vec<_> = netstat_ipv4_routes(output).collect();
    [CAPTURE_ROUTE_A, CAPTURE_ROUTE_B]
        .into_iter()
        .filter_map(|label| {
            let prefix = label.parse().expect("valid capture prefix");
            if routes.contains(&(prefix, tun_name)) {
                return None;
            }
            let other = routes.iter().find(|(net, _)| *net == prefix);
            Some((label, other.map(|(_, dev)| (*dev).to_owned())))
        })
        .collect()
}

/// 原地补回缺失或被系统/其他进程覆盖的 `utun` 路由（先 `add`，已存在时 `change`）。
pub fn reapply_route_specs(specs: &[RouteSpec]) -> (usize, Vec<String>) {
    let mut restored = 0usize;
    let mut errors = Vec::new();
    for spec in specs {
        let add_cmd = spec.add_command();
        let args: Vec<_> = add_cmd.args.iter().map(String::as_str).collect();
        if run_network_command(&add_cmd.program, &args).is_ok() {
            restored += 1;
            continue;
        }
        let mut change_args = add_cmd.args.clone();
        if let Some(pos) = change_args.iter().position(|a| a == "add") {
            change_args[pos] = "change".to_owned();
        }
        let args: Vec<_> = change_args.iter().map(String::as_str).collect();
        match run_network_command(&add_cmd.program, &args) {
            Ok(_) => restored += 1,
            Err(err) => errors.push(format!("{} -> {err}", spec.cidr)),
        }
    }
    (restored, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_prefixes_distinguish_exact_routes_from_covering_routes() {
        let output = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            172.20.54.1        UGScg               en8
10                 172.20.54.1        UGS                 en8
10.144.144/24      utun0              USc                 utun0
172.16/12          172.20.54.1        UGS                 en8
192.168.110        utun0              USc                 utun0
42.192.37.88       172.20.54.1        UGHS                en8
123.249.30.95/32   172.20.54.1        UGS                 en8
192.0.2            link#8             UCS                 en8
198.51.100         172.20.54.1        UGScIg              en8
198.51.100.1       aa:bb:cc:dd:ee:ff  UHLSW               en8
198.51.100.2       aa:bb:cc:dd:ee:ff  UHLWI               en8
";
        let prefixes = parse_netstat_ipv4_prefixes(output);
        for exact in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "10.144.144.0/24",
            "172.16.0.0/12",
            "192.168.110.0/24",
            "42.192.37.88/32",
            "123.249.30.95/32",
            "192.0.2.0/24",
        ] {
            assert!(prefixes.contains(&exact.parse().unwrap()), "{exact}");
        }
        assert_eq!(prefixes.len(), 8);
        assert!(!prefixes.contains(&"192.168.0.0/16".parse().unwrap()));
        assert!(!prefixes.contains(&"10.144.144.1/32".parse().unwrap()));
    }

    #[test]
    fn failed_probes_cannot_confirm_takeover_or_authorize_route_repair() {
        for (dns, capture) in [(true, false), (false, true), (true, true)] {
            assert!(inspect_routes("utun7", dns, capture, |_, _| {
                Err(PlatformError::Plan("timeout".into()))
            })
            .is_err());
            assert!(
                inspect_routes("utun7", dns, capture, |_, _| Ok("unexpected output".into()))
                    .is_err()
            );
        }
        let mut read = |program: &str, _: &[&str]| match program {
            "route" => Ok("interface: utun7".into()),
            "netstat" => Err(PlatformError::Plan("timeout".into())),
            _ => unreachable!(),
        };
        assert!(inspect_routes("utun7", true, false, &mut read)
            .unwrap()
            .is_empty());
        assert!(inspect_routes("utun7", true, true, read).is_err());
        let missing = inspect_routes("utun7", false, true, |_, _| {
            Ok("default 192.0.2.1 UGScg en0\n0/1 utun7 USc utun7\n".into())
        })
        .unwrap();
        assert_eq!(missing, vec![("128.0.0.0/1", None)]);
    }

    #[test]
    fn capture_health_ignores_more_specific_host_bypasses() {
        let output = "\
0/1             utun7           USc    utun7
128/1           utun7           USc    utun7
1.1.1.1         192.0.2.1       UGHS   en8
128.1.1.1       192.0.2.1       UGHS   en8
";
        assert!(missing_capture_routes(output, "utun7").is_empty());
        assert_eq!(
            missing_capture_routes(output, "utun8"),
            vec![
                ("0.0.0.0/1", Some("utun7".into())),
                ("128.0.0.0/1", Some("utun7".into())),
            ]
        );
    }

    #[test]
    fn gateway_bypass_commands_match_host_and_network_routes() {
        let gw = "172.20.54.1".parse().unwrap();
        for (cidr, target) in [
            ("42.192.37.88/32", "-host 42.192.37.88"),
            ("172.16.0.0/12", "-net 172.16.0.0/12"),
        ] {
            let pair = macos_gateway_bypass_pair(cidr.parse().unwrap(), gw);
            assert_eq!(
                pair.apply.display_line(),
                format!("route -n add {target} {gw}")
            );
            assert_eq!(
                pair.restore.unwrap().display_line(),
                format!("route -n delete {target} {gw}")
            );
        }
    }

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
            &sample.replace("destination: default", "destination: 1.1.1.1"),
            "en8"
        ));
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
            "route -n add -host 10.144.0.9 -interface utun2"
        );
        let subnet = RouteSpec::new(net("fd00::/64"), RouteKind::Virtual, "utun2");
        assert_eq!(
            subnet.delete_command().display_line(),
            "route -n delete -inet6 -net fd00::/64 -interface utun2"
        );
        let v6 = RouteSpec::new(net("fd00::9/128"), RouteKind::Virtual, "utun2");
        assert_eq!(
            v6.add_command().display_line(),
            "route -n add -inet6 -host fd00::9 -interface utun2"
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
