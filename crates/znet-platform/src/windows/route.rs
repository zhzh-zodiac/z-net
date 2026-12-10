use crate::{CommandPair, PlatformError, RouteKind, SystemCommand};
use ipnet::{IpNet, Ipv4Net};
use std::collections::HashSet;
use std::net::Ipv4Addr;

pub fn windows_gateway_bypass_pair(cidr: Ipv4Net, index: u32, gateway: Ipv4Addr) -> CommandPair {
    let prefix = format!("prefix={}", cidr.trunc());
    let interface = format!("interface={index}");
    let next_hop = format!("nexthop={gateway}");
    CommandPair::new(
        SystemCommand::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "add",
                "route",
                &prefix,
                &interface,
                &next_hop,
                "store=active",
            ],
        ),
        SystemCommand::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "delete",
                "route",
                &prefix,
                &interface,
                &next_hop,
                "store=active",
            ],
        ),
    )
}

/// Parse numeric prefixes and interface indices from `netsh interface ipv4 show route`.
pub fn parse_windows_route_prefixes(output: &str, interface_index: u32) -> HashSet<Ipv4Net> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let prefix = fields.nth(3)?.parse::<Ipv4Net>().ok()?;
            let index = fields.next()?.parse::<u32>().ok()?;
            (index == interface_index).then(|| prefix.trunc())
        })
        .collect()
}

/// Windows on-link routes bound to the Wintun interface index. More specific
/// prefixes win in the Windows forwarding table; ordering also makes rollback safe.
#[derive(Debug, Clone)]
pub struct WindowsRoutePlan {
    index: u32,
    specs: Vec<(IpNet, RouteKind)>,
}
impl WindowsRoutePlan {
    pub fn build<I, J>(
        index: u32,
        virtual_nets: I,
        home_nets: J,
        capture: bool,
    ) -> Result<Self, PlatformError>
    where
        I: IntoIterator<Item = IpNet>,
        J: IntoIterator<Item = IpNet>,
    {
        if index == 0 {
            return Err(PlatformError::Plan("Wintun interface index is zero".into()));
        }
        let mut plan = Self {
            index,
            specs: Vec::new(),
        };
        for net in virtual_nets {
            plan.push(net, RouteKind::Virtual)?;
        }
        for net in home_nets {
            plan.push(net, RouteKind::HomeSubnet)?;
        }
        if capture {
            for net in ["0.0.0.0/1", "128.0.0.0/1"] {
                plan.push(net.parse().expect("static IPv4 CIDR"), RouteKind::Capture)?;
            }
        }
        plan.specs.sort_by_key(|(net, kind)| {
            (
                std::cmp::Reverse(kind.priority()),
                std::cmp::Reverse(net.prefix_len()),
                net.to_string(),
            )
        });
        Ok(plan)
    }
    fn push(&mut self, net: IpNet, kind: RouteKind) -> Result<(), PlatformError> {
        let net = net.trunc();
        if let Some((_, old)) = self.specs.iter().find(|(existing, _)| *existing == net) {
            if *old != kind {
                return Err(PlatformError::Plan(format!("conflicting route {net}")));
            }
            return Ok(());
        }
        self.specs.push((net, kind));
        Ok(())
    }
    pub fn specs(&self) -> &[(IpNet, RouteKind)] {
        &self.specs
    }
    pub fn pairs(&self) -> Vec<CommandPair> {
        self.specs
            .iter()
            .map(|(net, _)| {
                let family = if net.addr().is_ipv4() { "ipv4" } else { "ipv6" };
                let next_hop = if net.addr().is_ipv4() {
                    "nexthop=0.0.0.0"
                } else {
                    "nexthop=::"
                };
                let args = ["interface", family, "route"];
                let destination = format!("prefix={net}");
                let interface = format!("interface={}", self.index);
                let apply = SystemCommand::new(
                    "netsh",
                    [
                        args[0],
                        args[1],
                        "add",
                        args[2],
                        &destination,
                        &interface,
                        next_hop,
                        "store=active",
                    ],
                );
                let restore = SystemCommand::new(
                    "netsh",
                    [
                        args[0],
                        args[1],
                        "delete",
                        args[2],
                        &destination,
                        &interface,
                        next_hop,
                        "store=active",
                    ],
                );
                CommandPair::new(apply, restore)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DryRun, Takeover};
    #[test]
    fn gateway_bypass_uses_physical_interface_and_active_store() {
        let pair = windows_gateway_bypass_pair(
            "42.192.37.88/32".parse().unwrap(),
            12,
            "172.20.54.1".parse().unwrap(),
        );
        assert_eq!(
            pair.apply.display_line(),
            "netsh interface ipv4 add route prefix=42.192.37.88/32 interface=12 nexthop=172.20.54.1 store=active"
        );
        assert_eq!(
            pair.restore.unwrap().display_line(),
            "netsh interface ipv4 delete route prefix=42.192.37.88/32 interface=12 nexthop=172.20.54.1 store=active"
        );
    }

    #[test]
    fn parses_exact_ipv4_prefixes_on_requested_interface() {
        let output = "\
Publish Type Met Prefix Idx Gateway/Interface Name
No Manual 0 0.0.0.0/1 7 z-net TUN
No Manual 0 128.0.0.0/1 7 z-net TUN
No Manual 0 1.1.1.1/32 12 192.0.2.1
No Manual 0 128.1.1.1/32 12 192.0.2.1
No Manual 0 ::/0 7 z-net TUN
";
        for (index, expected) in [
            (7, ["0.0.0.0/1", "128.0.0.0/1"]),
            (12, ["1.1.1.1/32", "128.1.1.1/32"]),
        ] {
            assert_eq!(
                parse_windows_route_prefixes(output, index),
                expected
                    .into_iter()
                    .map(|prefix| prefix.parse().unwrap())
                    .collect()
            );
        }
    }

    #[test]
    fn ipv6_virtual_routes_use_ipv6_interface() {
        let p = WindowsRoutePlan::build(9, ["fd42::/64".parse().unwrap()], [] as [IpNet; 0], false)
            .unwrap();
        let pair = &p.pairs()[0];
        assert!(pair
            .apply
            .display_line()
            .contains("interface ipv6 add route prefix=fd42::/64 interface=9 nexthop=::"));
        assert!(pair
            .restore
            .as_ref()
            .unwrap()
            .display_line()
            .contains("interface ipv6 delete route"));
    }

    #[test]
    fn route_order_and_failure_rollback() {
        let p = WindowsRoutePlan::build(
            7,
            ["10.42.0.0/16".parse().unwrap()],
            ["192.168.1.0/24".parse().unwrap()],
            true,
        )
        .unwrap();
        assert_eq!(
            p.specs().iter().map(|s| s.1).collect::<Vec<_>>(),
            [
                RouteKind::Virtual,
                RouteKind::HomeSubnet,
                RouteKind::Capture,
                RouteKind::Capture
            ]
        );
        assert!(p.pairs()[0]
            .apply
            .display_line()
            .contains("prefix=10.42.0.0/16"));
        let mut runner = DryRun::failing_at(3);
        assert!(Takeover::apply(&p.pairs(), &mut runner).is_err());
        let lines = runner.executed_lines();
        assert_eq!(lines.len(), 6);
        assert!(
            lines[3].contains("delete route prefix=128.0.0.0/1")
                || lines[3].contains("delete route prefix=0.0.0.0/1")
        );
        assert!(lines
            .last()
            .unwrap()
            .contains("delete route prefix=10.42.0.0/16"));
    }
}
