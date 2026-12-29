//! DNS 接管与还原。
//!
//! 客户端必须接管 DNS 才能做 `fake-ip` + 域名透传（`ARCHITECTURE.md` §2.3），
//! 而一旦接管，**退出时是否还原**就直接决定用户退出后还能不能上网。
//!
//! macOS 走 `networksetup -setdnsservers <service> ...`，因此还原的前提是
//! **先快照原来的 DNS**。快照文本解析是纯函数
//! （[`parse_networksetup_dnsservers`]），可用真实 `networksetup` 输出单测。

use std::net::{IpAddr, SocketAddr};

use crate::error::PlatformError;
use crate::macos::route::run_network_command;
use crate::restore::{CommandPair, SystemCommand};
#[cfg(target_os = "macos")]
use crate::restore::{CommandRunner, SystemRunner};

/// 本机 DNS 服务名（`networksetup -listallnetworkservices` 里的名字）。
pub const DEFAULT_SERVICE: &str = "Wi-Fi";

/// DNS 接管计划。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPlan {
    /// 网络服务名（`Wi-Fi` / `Ethernet`）。
    service: String,
    /// 接管后指向的 DNS（通常是本机内置 DNS 的 `127.0.0.1`）。
    servers: Vec<IpAddr>,
    /// 接管前的 DNS 快照；空表示原本没有显式配置。
    previous: Vec<IpAddr>,
}

impl DnsPlan {
    /// 构造接管计划；服务器列表不能为空（空列表等于放弃接管）。
    pub fn new(service: impl Into<String>, servers: Vec<IpAddr>) -> Result<Self, PlatformError> {
        if servers.is_empty() {
            return Err(PlatformError::Plan(
                "dns plan requires at least one server".into(),
            ));
        }
        let service = service.into();
        if service.trim().is_empty() {
            return Err(PlatformError::Plan("dns service must not be empty".into()));
        }
        Ok(Self {
            service,
            servers,
            previous: Vec::new(),
        })
    }

    /// 记录接管前的 DNS 快照（用于还原）。
    pub fn with_previous(mut self, previous: Vec<IpAddr>) -> Self {
        self.previous = previous;
        self
    }

    /// 网络服务名。
    pub fn service(&self) -> &str {
        &self.service
    }

    /// 接管后使用的 DNS。
    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// 接管前的 DNS 快照。
    pub fn previous(&self) -> &[IpAddr] {
        &self.previous
    }

    /// 真正接管后系统还应指向本机回环（内置 DNS）。
    pub fn points_to_loopback(&self) -> bool {
        self.servers.iter().all(IpAddr::is_loopback)
    }

    /// 接管命令对：设置 DNS + 刷缓存。
    ///
    /// 还原时「恢复快照」与「刷缓存」同样成对：只改回配置不刷缓存，
    /// 系统可能还在用接管期间的负缓存。
    pub fn pairs(&self) -> Vec<CommandPair> {
        let mut pairs = vec![CommandPair::new(
            set_dns_command(&self.service, &self.servers),
            restore_dns_command(&self.service, &self.previous),
        )];
        for pair in flush_cache_pairs() {
            pairs.push(pair);
        }
        pairs
    }
}

/// `networksetup -setdnsservers <service> <server...>`。
fn set_dns_command(service: &str, servers: &[IpAddr]) -> SystemCommand {
    let mut args = vec!["-setdnsservers".to_owned(), service.to_owned()];
    args.extend(servers.iter().map(IpAddr::to_string));
    SystemCommand::new("networksetup", args)
}

/// 还原命令：有快照就写回快照，没有就写 `Empty`（清空）。
fn restore_dns_command(service: &str, previous: &[IpAddr]) -> SystemCommand {
    let mut args = vec!["-setdnsservers".to_owned(), service.to_owned()];
    if previous.is_empty() {
        args.push("Empty".to_owned());
    } else {
        args.extend(previous.iter().map(IpAddr::to_string));
    }
    SystemCommand::new("networksetup", args)
}

/// 刷新 DNS 缓存（幂等，无需还原）。
pub fn flush_cache_pairs() -> Vec<CommandPair> {
    vec![
        CommandPair::one_shot(SystemCommand::new("dscacheutil", ["-flushcache"])),
        CommandPair::one_shot(SystemCommand::new("killall", ["-HUP", "mDNSResponder"])),
    ]
}

/// 解析 `networksetup -getdnsservers <service>` 的输出。
///
/// 三种真实形态：
///
/// ```text
/// There aren't any DNS Servers set on Wi-Fi.     -> []
/// 8.8.8.8                                        -> [8.8.8.8]
/// 192.168.1.1\n1.1.1.1                           -> [192.168.1.1, 1.1.1.1]
/// ```
///
/// 无法解析的行会被忽略而不是整体失败：快照解析失败只影响「锦上添花」的还原精度，
/// 不应因此拒绝启动。
pub fn parse_networksetup_dnsservers(output: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.contains("aren't any DNS Servers") {
            continue;
        }
        if let Ok(ip) = line.parse::<IpAddr>() {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

/// 解析 `scutil --dns` 输出，提取可用的上游 IPv4 DNS 地址（端口 53）。
///
/// 过滤掉回环、未指定地址及 `198.18.0.0/15`（Fake-IP 网段），避免接管期间
/// 读取到虚拟 DNS 形成死循环。
pub fn parse_scutil_dns_ipv4(output: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("nameserver[") else {
            continue;
        };
        let Some((_, value)) = rest.split_once(':') else {
            continue;
        };
        let Ok(IpAddr::V4(v4)) = value.trim().parse::<IpAddr>() else {
            continue;
        };
        if v4.is_loopback()
            || v4.is_unspecified()
            || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
        {
            continue;
        }
        let addr = SocketAddr::new(IpAddr::V4(v4), 53);
        if !servers.contains(&addr) {
            servers.push(addr);
        }
    }
    servers
}

/// Look up only the DNS settings attributable to this interface. A global
/// scutil dump also contains VPN resolvers and cannot establish that association.
#[cfg(target_os = "macos")]
pub fn interface_dns(device: &str, service: &str) -> Result<Vec<SocketAddr>, PlatformError> {
    let mut values = snapshot_service_dns(service)?;
    if values == [IpAddr::from([198, 18, 0, 1])] {
        values = read_snapshot(std::path::Path::new(DNS_STATE), 0)?
            .filter(|(name, _)| name == service)
            .ok_or_else(|| PlatformError::Plan("cannot establish original DNS service".into()))?
            .1;
    }
    if values.is_empty() {
        if let Ok(dhcp) =
            run_network_command("ipconfig", &["getoption", device, "domain_name_server"])
        {
            values = dhcp
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter_map(|v| v.parse().ok())
                .collect();
        }
    }
    Ok(values
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v)
                if !v.is_loopback()
                    && !v.is_unspecified()
                    && !v.is_multicast()
                    && !(v.octets()[0] == 198 && v.octets()[1] & 0xfe == 18) =>
            {
                Some(SocketAddr::new(ip, 53))
            }
            _ => None,
        })
        .collect())
}

/// 读取当前 macOS 物理网卡的真实 IPv4 上游 DNS（自动过滤回环与 `198.18.0.0/15`）。
pub fn physical_dns_upstreams() -> Vec<SocketAddr> {
    run_network_command("scutil", &["--dns"])
        .map(|output| parse_scutil_dns_ipv4(&output))
        .unwrap_or_default()
}

/// 根据活跃物理设备名（如 `en8`）解析 macOS 网络服务名（如 `USB 10/100/1000 LAN`）。
pub fn resolve_dns_service(
    configured: &str,
    physical_dev: Option<&str>,
) -> Result<String, PlatformError> {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && trimmed != DEFAULT_SERVICE {
        return Ok(trimmed.to_owned());
    }
    if let Some(dev) = physical_dev {
        let output = run_network_command("networksetup", &["-listnetworkserviceorder"])?;
        // A newly selected wired adapter may not yet have a network service.
        // Never install takeover DNS on the unrelated Wi-Fi service in that gap.
        return crate::netmon::parse_network_service_for_device(&output, dev)
            .ok_or_else(|| PlatformError::Plan(format!("no active DNS service for {dev}")));
    }
    Ok(DEFAULT_SERVICE.to_owned())
}

/// 快照指定网络服务当前的 DNS 服务器列表，用于暂停/退出时原样还原。
pub fn snapshot_service_dns(service: &str) -> Result<Vec<IpAddr>, PlatformError> {
    let output = run_network_command("networksetup", &["-getdnsservers", service])?;
    parse_dns_snapshot(service, &output)
}

fn parse_dns_snapshot(service: &str, output: &str) -> Result<Vec<IpAddr>, PlatformError> {
    let output = output.trim();
    if output == format!("There aren't any DNS Servers set on {service}.") {
        return Ok(Vec::new());
    }
    if !output.is_empty() {
        if let Ok(servers) = output.lines().map(|line| line.trim().parse()).collect() {
            return Ok(servers);
        }
    }
    Err(PlatformError::Plan(format!(
        "unrecognized DNS snapshot for {service}: {output:?}"
    )))
}

/// 解析 `networksetup -listallnetworkservices` 输出中的启用服务名。
pub fn parse_networksetup_services(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with("An asterisk") && !line.starts_with('*')
        })
        .map(ToOwned::to_owned)
        .collect()
}

// /var/db is writable only by root. Use a private, atomically published file
// that survives process crashes and reboots.
#[cfg(target_os = "macos")]
const DNS_STATE: &str = "/var/db/com.znet.takeover-dns";

#[cfg(target_os = "macos")]
impl DnsPlan {
    pub fn persist_snapshot(&self) -> Result<(), PlatformError> {
        persist_snapshot(
            std::path::Path::new(DNS_STATE),
            self.service(),
            self.previous(),
        )
    }
}

#[cfg(target_os = "macos")]
fn persist_snapshot(
    path: &std::path::Path,
    service: &str,
    previous: &[IpAddr],
) -> Result<(), PlatformError> {
    use std::io::Write;
    if service.is_empty() || service.contains(['\r', '\n']) {
        return Err(PlatformError::Plan("invalid DNS service name".into()));
    }
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    writeln!(file, "{service}")?;
    for server in previous {
        writeln!(file, "{server}")?;
    }
    file.as_file().sync_all()?;
    // A pending snapshot must never be replaced by a newer capture.
    file.persist_noclobber(path).map_err(|err| err.error)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_snapshot(
    path: &std::path::Path,
    owner: u32,
) -> Result<Option<(String, Vec<IpAddr>)>, PlatformError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err(PlatformError::Plan("unsafe DNS recovery state file".into()));
    }
    let data = std::fs::read_to_string(path)?;
    let mut lines = data.lines();
    let service = lines.next().filter(|name| !name.is_empty());
    let previous = lines.map(str::parse).collect::<Result<Vec<IpAddr>, _>>();
    match (service, previous) {
        (Some(service), Ok(previous)) => Ok(Some((service.to_owned(), previous))),
        _ => Err(PlatformError::Plan(
            "invalid DNS recovery state file".into(),
        )),
    }
}

/// Restore a saved service if it still points at the takeover DNS address.
/// Other settings may have been changed independently since the crash.
#[cfg(target_os = "macos")]
pub fn cleanup_stale_fake_dns(fake_dns_ip: IpAddr) -> Result<Option<String>, PlatformError> {
    cleanup_stale_fake_dns_for(fake_dns_ip, None)
}

/// A desktop takeover journal identifies the service that owns this snapshot.
/// Only legacy standalone snapshots may be recovered without an expected owner.
#[cfg(target_os = "macos")]
pub fn cleanup_stale_fake_dns_for(
    fake_dns_ip: IpAddr,
    expected_service: Option<&str>,
) -> Result<Option<String>, PlatformError> {
    recover_snapshot(
        std::path::Path::new(DNS_STATE),
        0,
        fake_dns_ip,
        expected_service,
        snapshot_service_dns,
        &mut SystemRunner,
    )
}

#[cfg(target_os = "macos")]
fn recover_snapshot(
    path: &std::path::Path,
    owner: u32,
    fake_dns_ip: IpAddr,
    expected_service: Option<&str>,
    mut snapshot: impl FnMut(&str) -> Result<Vec<IpAddr>, PlatformError>,
    runner: &mut dyn CommandRunner,
) -> Result<Option<String>, PlatformError> {
    let Some((service, previous)) = read_snapshot(path, owner)? else {
        return Ok(None);
    };
    if expected_service.is_some_and(|name| name != service) {
        return Err(PlatformError::Plan(
            "DNS snapshot belongs to another service".into(),
        ));
    }
    let current = snapshot(&service)?;
    if current.contains(&fake_dns_ip) {
        if current != [fake_dns_ip] {
            return Err(PlatformError::Plan(format!(
                "{service} has takeover DNS mixed with other servers"
            )));
        }
        runner.run(&restore_dns_command(&service, &previous))?;
        if snapshot(&service)? != previous {
            return Err(PlatformError::Plan(format!(
                "DNS verification failed after restoring {service}"
            )));
        }
    }
    for pair in flush_cache_pairs() {
        runner.run(&pair.apply)?;
    }
    std::fs::remove_file(path)?;
    Ok(Some(service))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_networksetup_services_filters_disabled_and_header() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
USB 10/100/1000 LAN
*Thunderbolt Bridge
Wi-Fi
";
        assert_eq!(
            parse_networksetup_services(sample),
            vec!["USB 10/100/1000 LAN".to_owned(), "Wi-Fi".to_owned()]
        );
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn snapshot_accepts_only_confirmed_dhcp_or_complete_static_dns() {
        assert_eq!(
            parse_dns_snapshot("Wi-Fi", "There aren't any DNS Servers set on Wi-Fi.\n").unwrap(),
            Vec::<IpAddr>::new()
        );
        assert_eq!(
            parse_dns_snapshot("Wi-Fi", "192.0.2.53\n2001:db8::53").unwrap(),
            [ip("192.0.2.53"), ip("2001:db8::53")]
        );
        for invalid in [
            "",
            "invalid service",
            "There aren't any DNS Servers set on Ethernet.",
            "192.0.2.53\ninvalid",
        ] {
            assert!(parse_dns_snapshot("Wi-Fi", invalid).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dns_journal_retains_original_servers_until_recovery_succeeds() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dns");
        let owner = dir.path().metadata().unwrap().uid();
        let original = [ip("192.0.2.53"), ip("2001:db8::53")];
        let fake = ip("198.18.0.1");
        persist_snapshot(&path, "USB LAN", &original).unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(persist_snapshot(&path, "USB LAN", &[]).is_err());
        let mut runner = crate::DryRun::failing_at(0);
        assert!(recover_snapshot(
            &path,
            owner,
            fake,
            Some("Wi-Fi"),
            |_| panic!("another service must not be touched"),
            &mut runner
        )
        .is_err());
        assert!(path.exists());
        assert!(runner.executed().is_empty());
        assert!(recover_snapshot(
            &path,
            owner,
            fake,
            None,
            |_| Err(PlatformError::Plan("DNS query timed out".into())),
            &mut runner
        )
        .is_err());
        assert!(runner.executed().is_empty());
        let current = |service: &str| {
            assert_eq!(service, "USB LAN");
            Ok(vec![fake])
        };
        assert!(
            recover_snapshot(&path, owner, fake, Some("USB LAN"), current, &mut runner).is_err()
        );
        assert_eq!(read_snapshot(&path, owner).unwrap().unwrap().1, original);
        assert_eq!(
            recover_snapshot(
                &path,
                owner,
                fake,
                None,
                {
                    let mut reads = [vec![fake], original.to_vec()].into_iter();
                    move |_| Ok(reads.next().unwrap())
                },
                &mut runner
            )
            .unwrap()
            .as_deref(),
            Some("USB LAN")
        );
        assert_eq!(
            runner.executed()[0],
            restore_dns_command("USB LAN", &original)
        );
        assert!(!path.exists());
        assert!(recover_snapshot(
            &path,
            owner,
            fake,
            None,
            |_| panic!("no saved service"),
            &mut runner
        )
        .unwrap()
        .is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dns_journal_retries_cache_flush_without_overwriting_new_dns() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dns");
        let owner = dir.path().metadata().unwrap().uid();
        let fake = ip("198.18.0.1");
        persist_snapshot(&path, "Wi-Fi", &[]).unwrap();
        let mut runner = crate::DryRun::failing_at(1);
        assert!(recover_snapshot(
            &path,
            owner,
            fake,
            None,
            {
                let mut reads = [vec![fake], Vec::new()].into_iter();
                move |_| Ok(reads.next().unwrap())
            },
            &mut runner
        )
        .is_err());
        assert_eq!(runner.executed(), [restore_dns_command("Wi-Fi", &[])]);
        assert!(path.exists());

        recover_snapshot(
            &path,
            owner,
            fake,
            None,
            |_| Ok(vec![ip("192.0.2.53")]),
            &mut runner,
        )
        .unwrap();
        assert_eq!(runner.executed().len(), 3);
        assert!(!path.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dns_journal_rejects_symlinks_and_public_files() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dns");
        let alias = dir.path().join("alias");
        let owner = dir.path().metadata().unwrap().uid();
        persist_snapshot(&path, "Wi-Fi", &[]).unwrap();
        symlink(&path, &alias).unwrap();
        assert!(read_snapshot(&alias, owner).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_snapshot(&path, owner).is_err());
    }

    #[test]
    fn parse_empty_output() {
        assert!(
            parse_networksetup_dnsservers("There aren't any DNS Servers set on Wi-Fi.").is_empty()
        );
        assert!(parse_networksetup_dnsservers("").is_empty());
    }

    #[test]
    fn parse_single_and_multiple_servers() {
        assert_eq!(
            parse_networksetup_dnsservers("8.8.8.8\n"),
            vec![ip("8.8.8.8")]
        );
        assert_eq!(
            parse_networksetup_dnsservers("192.168.1.1\n1.1.1.1\n2001:db8::1\n"),
            vec![ip("192.168.1.1"), ip("1.1.1.1"), ip("2001:db8::1")]
        );
    }

    #[test]
    fn parse_ignores_junk_and_dedupes() {
        assert_eq!(
            parse_networksetup_dnsservers("8.8.8.8\nnot-an-ip\n8.8.8.8\n  \n"),
            vec![ip("8.8.8.8")]
        );
    }

    #[test]
    fn plan_requires_servers() {
        let err = DnsPlan::new(DEFAULT_SERVICE, Vec::new()).unwrap_err();
        assert!(err.to_string().contains("at least one server"));
        assert!(DnsPlan::new("  ", vec![ip("127.0.0.1")]).is_err());
    }

    #[test]
    fn takeover_points_at_loopback_and_restores_snapshot() {
        let plan = DnsPlan::new(DEFAULT_SERVICE, vec![ip("127.0.0.1")])
            .unwrap()
            .with_previous(vec![ip("192.168.1.1"), ip("1.1.1.1")]);
        assert!(plan.points_to_loopback());

        let pairs = plan.pairs();
        assert_eq!(pairs.len(), 3, "set + two cache flushes");
        assert_eq!(
            pairs[0].apply.display_line(),
            "networksetup -setdnsservers Wi-Fi 127.0.0.1"
        );
        assert_eq!(
            pairs[0].restore.as_ref().unwrap().display_line(),
            "networksetup -setdnsservers Wi-Fi 192.168.1.1 1.1.1.1"
        );
        // 刷缓存是一次性动作，不进还原清单
        assert!(pairs[1].restore.is_none());
    }

    #[test]
    fn restore_without_snapshot_clears_dns() {
        let plan = DnsPlan::new(DEFAULT_SERVICE, vec![ip("127.0.0.1")]).unwrap();
        let restore = plan.pairs()[0].restore.clone().unwrap();
        assert_eq!(
            restore.display_line(),
            "networksetup -setdnsservers Wi-Fi Empty"
        );
    }

    #[test]
    fn restore_mirrors_takeover_shape() {
        // 接管前没有 DNS -> 还原为 Empty；接管前有 DNS -> 还原为原值。
        // 两种情况下程序与参数个数一致，便于逐项 diff。
        let with_prev = DnsPlan::new(DEFAULT_SERVICE, vec![ip("127.0.0.1")])
            .unwrap()
            .with_previous(vec![ip("8.8.8.8")]);
        let without_prev = DnsPlan::new(DEFAULT_SERVICE, vec![ip("127.0.0.1")]).unwrap();
        for plan in [with_prev, without_prev] {
            let pair = &plan.pairs()[0];
            let restore = pair.restore.as_ref().unwrap();
            assert_eq!(restore.program, pair.apply.program);
            assert_eq!(restore.args[0..2], pair.apply.args[0..2]);
        }
    }

    #[test]
    fn flush_pairs_are_stateless() {
        let pairs = flush_cache_pairs();
        assert_eq!(pairs.len(), 2);
        assert!(pairs.iter().all(|p| p.restore.is_none()));
        assert_eq!(pairs[0].apply.display_line(), "dscacheutil -flushcache");
        assert_eq!(pairs[1].apply.display_line(), "killall -HUP mDNSResponder");
    }

    #[test]
    fn parse_scutil_dns_filters_loopback_and_fake_ip() {
        let sample = "\
DNS configuration

resolver #1
  nameserver[0] : 127.0.0.1
  nameserver[1] : 198.18.0.1
  nameserver[2] : 123.249.30.95
  nameserver[3] : 172.20.63.125
  nameserver[4] : 2001:4860:4860::8888
  nameserver[5] : 123.249.30.95
";
        assert_eq!(
            parse_scutil_dns_ipv4(sample),
            vec![
                "123.249.30.95:53".parse::<SocketAddr>().unwrap(),
                "172.20.63.125:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }
}
