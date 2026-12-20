//! macOS 无状态强制网络还原命令（急救通道）。
//!
//! 不依赖内存中的 [`crate::Takeover`] 会话状态：清理可能残留的 `/1`、Fake-IP、
//! 代理 TUN 路由，结束孤儿 `easytier-core`
//! 进程并刷新 DNS 缓存。

use crate::macos::dns::flush_cache_pairs;
use crate::restore::{run_best_effort, CommandRunner, NetworkResetReport, SystemCommand};

/// 生成 macOS 强制网络还原命令清单（纯函数，可在任意平台单测）。
pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    let mut commands = cleanup_commands();
    commands.extend(flush_cache_pairs().into_iter().map(|pair| pair.apply));
    commands
}

fn cleanup_commands() -> Vec<SystemCommand> {
    vec![
        SystemCommand::new("route", ["-n", "delete", "-net", "0.0.0.0/1"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "128.0.0.0/1"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "198.18.0.0/15"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "10.144.144.0/24"]),
        SystemCommand::new("pkill", ["-9", "easytier-core"]),
    ]
}

#[cfg(target_os = "macos")]
pub fn restore_and_verify_dns() -> Result<(), String> {
    use super::dns::{cleanup_stale_fake_dns, snapshot_service_dns};
    let fake = std::net::IpAddr::from([198, 18, 0, 1]);
    cleanup_stale_fake_dns(fake).map_err(|err| format!("macOS DNS recovery: {err}"))?;
    // Legacy daemons may have left the fake address without a saved snapshot.
    // Report these services without guessing what their original DNS was.
    let services = super::route::run_network_command("networksetup", &["-listallnetworkservices"])
        .map_err(|err| err.to_string())?;
    let mut warnings = Vec::new();
    for service in super::parse_networksetup_services(&services) {
        match snapshot_service_dns(&service) {
            Ok(servers) if servers.contains(&fake) => {
                warnings.push(format!(
                    "{service} contains takeover DNS without a recoverable snapshot"
                ));
            }
            Ok(_) => {}
            Err(err) => warnings.push(format!("{service}: {err}")),
        }
    }
    if warnings.is_empty() {
        Ok(())
    } else {
        Err(warnings.join("; "))
    }
}

/// 通过指定 [`CommandRunner`] 执行 macOS 强制网络还原。
pub fn emergency_reset(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    let mut report = run_best_effort(&cleanup_commands(), runner);
    report.executed.push("restore and verify macOS DNS".into());
    match runner.restore_macos_dns() {
        Ok(()) => report.succeeded += 1,
        Err(err) => report.warnings.push(err),
    }
    let flush = flush_cache_pairs()
        .into_iter()
        .map(|pair| pair.apply)
        .collect::<Vec<_>>();
    let cache = run_best_effort(&flush, runner);
    report.executed.extend(cache.executed);
    report.succeeded += cache.succeeded;
    report.warnings.extend(cache.warnings);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DryRun;

    #[test]
    fn macos_emergency_reset_cleans_routes_easytier_and_cache() {
        let mut runner = DryRun::new();
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 8);
        assert_eq!(report.succeeded, 8);
        assert!(report.warnings.is_empty());
        assert_eq!(report.executed[0], "route -n delete -net 0.0.0.0/1");
        assert_eq!(report.executed[1], "route -n delete -net 128.0.0.0/1");
        assert_eq!(report.executed[2], "route -n delete -net 198.18.0.0/15");
        assert_eq!(report.executed[3], "route -n delete -net 10.144.144.0/24");
        assert_eq!(report.executed[4], "pkill -9 easytier-core");
        assert_eq!(report.executed[5], "restore and verify macOS DNS");
        assert_eq!(report.executed[6], "dscacheutil -flushcache");
        assert_eq!(report.executed[7], "killall -HUP mDNSResponder");
    }

    #[test]
    fn macos_emergency_reset_continues_on_single_command_failure() {
        let mut runner = DryRun::failing_at(0);
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 8);
        assert_eq!(report.succeeded, 7);
        assert_eq!(report.warnings.len(), 1);
    }
}
