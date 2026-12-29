use crate::{CommandPair, PlatformError, SystemCommand};
use std::net::IpAddr;

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}
fn ps(script: String) -> SystemCommand {
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    SystemCommand::new(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", &script],
    )
}
pub fn cleanup_managed_nrpt() -> SystemCommand {
    ps("$legacy = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'z-net-managed' }); foreach ($rule in $legacy) { if (($rule.Namespace -join ',') -ne '.' -or ($rule.NameServers -join ',') -ne '198.18.0.1') { throw 'Conflicting legacy NRPT rule' }; Remove-DnsClientNrptRule -Name $rule.Name -Force; if (Get-DnsClientNrptRule | Where-Object { $_.Name -eq $rule.Name }) { throw 'Legacy NRPT removal failed' } }".into())
}

fn servers(values: &[IpAddr]) -> String {
    format!(
        "@({})",
        values
            .iter()
            .map(|ip| quote(&ip.to_string()))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// DNS state captured before takeover. `None` means DHCP/default DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterDnsSnapshot {
    pub interface_index: u32,
    pub servers: Option<Vec<IpAddr>>,
}

/// NRPT and adapter DNS takeover. Each mutation has an exact inverse in the
/// shared `Takeover` journal, including a previously existing NRPT rule.
#[derive(Debug, Clone)]
pub struct WindowsDnsPlan {
    comment: String,
    namespace: String,
    wanted: Vec<IpAddr>,
    previous_rule: Option<Vec<IpAddr>>,
    adapter: AdapterDnsSnapshot,
}
impl WindowsDnsPlan {
    pub fn new(
        namespace: impl Into<String>,
        wanted: Vec<IpAddr>,
        previous_rule: Option<Vec<IpAddr>>,
        adapter: AdapterDnsSnapshot,
    ) -> Result<Self, PlatformError> {
        let namespace = namespace.into();
        if namespace.is_empty()
            || namespace.contains(['\r', '\n'])
            || wanted.is_empty()
            || adapter.interface_index == 0
            || previous_rule.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(PlatformError::Plan(
                "invalid Windows DNS takeover inputs".into(),
            ));
        }
        Ok(Self {
            comment: "z-net-managed".into(),
            namespace,
            wanted,
            previous_rule,
            adapter,
        })
    }
    pub fn for_session(mut self, session: &str) -> Self {
        self.comment = format!("z-net-managed-{session}");
        self
    }
    pub fn comment(&self) -> &str {
        &self.comment
    }
    pub fn pairs(&self) -> Vec<CommandPair> {
        let ns = quote(&self.namespace);
        let marker = quote(&self.comment);
        let add = |values: &[IpAddr]| {
            ps(format!(
                "Add-DnsClientNrptRule -Comment {marker} -Namespace {ns} -NameServers {}",
                servers(values)
            ))
        };
        let remove = || {
            ps(format!("Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq {marker} -and $_.Namespace -contains {ns} }} | ForEach-Object {{ Remove-DnsClientNrptRule -Name $_.Name -Force }}"))
        };
        let mut pairs = Vec::new();
        if let Some(previous) = &self.previous_rule {
            pairs.push(CommandPair::new(remove(), add(previous)));
        }
        pairs.push(CommandPair::new(add(&self.wanted), remove()));
        let index = self.adapter.interface_index;
        let set = |values: &[IpAddr]| {
            ps(format!(
                "Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex {index} | Set-DnsClientServerAddress -ServerAddresses {}",
                servers(values)
            ))
        };
        let restore = match &self.adapter.servers {
            Some(values) => set(values),
            None => ps(format!(
                "Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex {index} | Set-DnsClientServerAddress -ResetServerAddresses"
            )),
        };
        pairs.push(CommandPair::new(set(&self.wanted), restore));
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DryRun, Takeover};
    #[test]
    fn nrpt_and_adapter_restore_in_reverse() {
        let p = WindowsDnsPlan::new(
            ".corp.test",
            vec!["127.0.0.1".parse().unwrap()],
            Some(vec!["10.0.0.53".parse().unwrap()]),
            AdapterDnsSnapshot {
                interface_index: 8,
                servers: None,
            },
        )
        .unwrap();
        let mut runner = DryRun::new();
        let mut takeover = Takeover::apply(&p.pairs(), &mut runner).unwrap();
        takeover.restore(&mut runner).unwrap();
        let lines = runner.executed_lines();
        assert!(lines.iter().all(|s| s.contains("$ErrorActionPreference = 'Stop';")));
        assert!(lines.iter().filter(|s| s.contains("Remove-DnsClientNrptRule")).all(|s| s.contains("$_.Comment -eq 'z-net-managed'")));
        assert!(lines[1].contains("-Comment 'z-net-managed'"));
        assert!(lines[3].contains("ResetServerAddresses"));
        assert!(
            lines[4].contains("ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }")
        );
        assert!(lines[5].contains("10.0.0.53"));
    }
    #[test]
    fn adapter_failure_rolls_back_nrpt_and_previous_rule() {
        let p = WindowsDnsPlan::new(
            ".corp",
            vec!["127.0.0.1".parse().unwrap()],
            Some(vec!["10.0.0.53".parse().unwrap()]),
            AdapterDnsSnapshot {
                interface_index: 8,
                servers: Some(vec!["1.1.1.1".parse().unwrap()]),
            },
        )
        .unwrap();
        let mut runner = DryRun::failing_at(2);
        assert!(Takeover::apply(&p.pairs(), &mut runner).is_err());
        let lines = runner.executed_lines();
        assert_eq!(lines.len(), 4);
        assert!(lines.last().unwrap().contains("10.0.0.53"));
    }
}
