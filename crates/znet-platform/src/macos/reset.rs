//! macOS 无状态强制网络还原命令（急救通道）。
//!
//! 不依赖内存中的 [`crate::Takeover`] 会话状态：清理可能残留的 `/1`、Fake-IP、
//! 代理 TUN 路由，清理网络服务上残留的 `198.18.0.1` DNS，结束孤儿 `easytier-core`
//! 进程并刷新 DNS 缓存。

use crate::macos::dns::flush_cache_pairs;
use crate::restore::{run_best_effort, CommandRunner, NetworkResetReport, SystemCommand};

/// 生成 macOS 强制网络还原命令清单（纯函数，可在任意平台单测）。
pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    let mut commands = vec![
        SystemCommand::new("route", ["-n", "delete", "-net", "0.0.0.0/1"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "128.0.0.0/1"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "198.18.0.0/15"]),
        SystemCommand::new("route", ["-n", "delete", "-net", "10.144.144.0/24"]),
        SystemCommand::new(
            "/bin/sh",
            [
                "-c",
                "networksetup -listallnetworkservices | tail -n +2 | grep -v '^\\*' | while IFS= read -r s; do if networksetup -getdnsservers \"$s\" 2>/dev/null | grep -qx '198.18.0.1'; then networksetup -setdnsservers \"$s\" Empty; fi; done",
            ],
        ),
        SystemCommand::new("pkill", ["-9", "easytier-core"]),
    ];
    for pair in flush_cache_pairs() {
        commands.push(pair.apply);
    }
    commands
}

/// 通过指定 [`CommandRunner`] 执行 macOS 强制网络还原。
pub fn emergency_reset(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    run_best_effort(&emergency_reset_commands(), runner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DryRun;

    #[test]
    fn macos_emergency_reset_cleans_routes_dns_easytier_and_cache() {
        let mut runner = DryRun::new();
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 8);
        assert_eq!(report.succeeded, 8);
        assert!(report.warnings.is_empty());
        assert_eq!(report.executed[0], "route -n delete -net 0.0.0.0/1");
        assert_eq!(report.executed[1], "route -n delete -net 128.0.0.0/1");
        assert_eq!(report.executed[2], "route -n delete -net 198.18.0.0/15");
        assert_eq!(report.executed[3], "route -n delete -net 10.144.144.0/24");
        assert!(report.executed[4].contains("198.18.0.1"));
        assert_eq!(report.executed[5], "pkill -9 easytier-core");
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
