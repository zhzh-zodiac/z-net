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
use crate::restore::{CommandPair, SystemCommand};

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

/// 读取当前 macOS 物理网卡的真实 IPv4 上游 DNS（自动过滤回环与 `198.18.0.0/15`）。
pub fn physical_dns_upstreams() -> Vec<SocketAddr> {
    let fallback = SocketAddr::from(([223, 5, 5, 5], 53));
    let mut servers = std::process::Command::new("scutil")
        .arg("--dns")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_scutil_dns_ipv4(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default();
    if !servers.contains(&fallback) {
        servers.push(fallback);
    }
    servers
}

/// 根据活跃物理设备名（如 `en8`）解析 macOS 网络服务名（如 `USB 10/100/1000 LAN`）。
pub fn resolve_dns_service(configured: &str, physical_dev: Option<&str>) -> String {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && trimmed != DEFAULT_SERVICE {
        return trimmed.to_owned();
    }
    if let Some(dev) = physical_dev {
        if let Ok(output) = std::process::Command::new("networksetup")
            .arg("-listnetworkserviceorder")
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(service) = crate::netmon::parse_network_service_for_device(&text, dev) {
                    return service;
                }
            }
        }
    }
    if trimmed.is_empty() {
        DEFAULT_SERVICE.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// 快照指定网络服务当前的 DNS 服务器列表，用于暂停/退出时原样还原。
pub fn snapshot_service_dns(service: &str) -> Vec<IpAddr> {
    std::process::Command::new("networksetup")
        .args(["-getdnsservers", service])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_networksetup_dnsservers(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default()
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

/// 清理异常退出遗留在 macOS 网络服务上的指定 Fake-IP DNS，返回被清理的服务名列表。
pub fn cleanup_stale_fake_dns(fake_dns_ip: IpAddr) -> Vec<String> {
    let Ok(output) = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let services = parse_networksetup_services(&String::from_utf8_lossy(&output.stdout));
    let mut cleaned = Vec::new();
    for service in services {
        let dns = snapshot_service_dns(&service);
        if dns.len() == 1 && dns[0] == fake_dns_ip {
            if let Ok(out) = std::process::Command::new("networksetup")
                .args(["-setdnsservers", &service, "Empty"])
                .output()
            {
                if out.status.success() {
                    cleaned.push(service);
                }
            }
        }
    }
    if !cleaned.is_empty() {
        use crate::restore::{CommandRunner, SystemRunner};
        let mut runner = SystemRunner;
        for pair in flush_cache_pairs() {
            let _ = runner.run(&pair.apply);
        }
    }
    cleaned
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
