//! Windows 无状态强制网络还原命令（急救通道）。
//!
//! 不依赖内存中的 [`crate::Takeover`] 会话状态：即使 `znetd` 曾经异常退出、
//! 路由/NRPT 处于半接管残留态，按序 best-effort 执行下列命令即可将本机网络
//! 还原到可正常直连上网的状态。

use crate::restore::{run_best_effort, CommandRunner, NetworkResetReport, SystemCommand};
use crate::windows::dns::cleanup_managed_nrpt;

/// 生成 Windows 强制网络还原命令清单（纯函数，可在任意平台单测）。
pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    vec![
        // 1. 删除所有 z-net 下发的 NRPT 规则（解除全域名 198.18.0.1 DNS 劫持）。
        cleanup_managed_nrpt(),
        // 2. 删除可能残留的接管路由与 Fake-IP / 代理 TUN 网段路由。
        SystemCommand::new("route", ["delete", "0.0.0.0", "mask", "128.0.0.0"]),
        SystemCommand::new("route", ["delete", "128.0.0.0", "mask", "128.0.0.0"]),
        SystemCommand::new("route", ["delete", "198.18.0.0", "mask", "255.254.0.0"]),
        SystemCommand::new("route", ["delete", "10.144.144.0", "mask", "255.255.255.0"]),
        // 3. 清理可能孤儿残留的 EasyTier 进程（释放其虚拟网卡与覆盖网路由）。
        SystemCommand::new(
            "powershell.exe",
            [
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-Process -Name 'easytier-core' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
            ],
        ),
        // 4. 刷新系统 DNS 缓存，清除接管期间的 Fake-IP 缓存。
        SystemCommand::new("ipconfig", ["/flushdns"]),
    ]
}

/// 通过指定 [`CommandRunner`] 执行 Windows 强制网络还原。
pub fn emergency_reset(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    run_best_effort(&emergency_reset_commands(), runner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DryRun;

    #[test]
    fn windows_emergency_reset_cleans_nrpt_routes_easytier_and_dns_cache() {
        let mut runner = DryRun::new();
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 7);
        assert_eq!(report.succeeded, 7);
        assert!(report.warnings.is_empty());
        assert!(report.executed[0].contains("z-net-managed"));
        assert!(report.executed[0].contains("Remove-DnsClientNrptRule"));
        assert_eq!(report.executed[1], "route delete 0.0.0.0 mask 128.0.0.0");
        assert_eq!(report.executed[2], "route delete 128.0.0.0 mask 128.0.0.0");
        assert_eq!(report.executed[3], "route delete 198.18.0.0 mask 255.254.0.0");
        assert_eq!(
            report.executed[4],
            "route delete 10.144.144.0 mask 255.255.255.0"
        );
        assert!(report.executed[5].contains("easytier-core"));
        assert_eq!(report.executed[6], "ipconfig /flushdns");
    }

    #[test]
    fn windows_emergency_reset_continues_when_absent_route_fails() {
        let mut runner = DryRun::failing_at(1);
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 7);
        assert_eq!(report.succeeded, 6);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("route delete 0.0.0.0 mask 128.0.0.0"));
    }
}
