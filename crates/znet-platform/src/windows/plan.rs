use super::{WindowsDnsPlan, WindowsRoutePlan};
use crate::{CommandPair, CommandRunner, PlatformError, Takeover};

/// One Windows transaction: install routes before DNS, restore DNS before routes.
#[derive(Debug, Clone)]
pub struct WindowsTakeoverPlan {
    pub routes: WindowsRoutePlan,
    pub dns: Option<WindowsDnsPlan>,
}
impl WindowsTakeoverPlan {
    pub fn new(routes: WindowsRoutePlan, dns: Option<WindowsDnsPlan>) -> Self {
        Self { routes, dns }
    }
    pub fn pairs(&self) -> Vec<CommandPair> {
        let mut pairs = self.routes.pairs();
        if let Some(dns) = &self.dns {
            pairs.extend(dns.pairs());
        }
        pairs
    }
    pub fn apply(&self, runner: &mut dyn CommandRunner) -> Result<Takeover, PlatformError> {
        Takeover::apply(&self.pairs(), runner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{windows::AdapterDnsSnapshot, DryRun};
    #[test]
    fn dns_failure_undoes_routes_in_reverse() {
        let routes = WindowsRoutePlan::build(
            7,
            ["10.42.0.0/16".parse().unwrap()],
            [] as [ipnet::IpNet; 0],
            true,
        )
        .unwrap();
        let dns = WindowsDnsPlan::new(
            ".corp",
            vec!["127.0.0.1".parse().unwrap()],
            None,
            AdapterDnsSnapshot {
                interface_index: 8,
                servers: None,
            },
        )
        .unwrap();
        let plan = WindowsTakeoverPlan::new(routes, Some(dns));
        let mut runner = DryRun::failing_at(4);
        assert!(plan.apply(&mut runner).is_err());
        let lines = runner.executed_lines();
        assert_eq!(lines.len(), 8);
        assert!(lines[4].contains("Remove-DnsClientNrptRule"));
        assert!(lines
            .last()
            .unwrap()
            .contains("delete route prefix=10.42.0.0/16"));
    }
}
