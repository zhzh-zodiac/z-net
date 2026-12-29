//! Offline repairs share the privileged journal with normal shutdown.
use crate::macos::dns::flush_cache_pairs;
use crate::restore::{run_best_effort, CommandRunner, NetworkResetReport, SystemCommand};

pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    flush_cache_pairs().into_iter().map(|p| p.apply).collect()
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
    let mut report = NetworkResetReport::default();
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
    fn macos_reset_preserves_unowned_routes_and_processes() {
        let report = emergency_reset(&mut DryRun::new());
        assert_eq!(report.succeeded, 3);
        assert_eq!(
            report.executed,
            [
                "restore and verify macOS DNS",
                "dscacheutil -flushcache",
                "killall -HUP mDNSResponder"
            ]
        );
        let failed = emergency_reset(&mut DryRun::failing_at(0));
        assert_eq!(failed.warnings.len(), 1);
        assert_eq!(failed.succeeded, 2);
    }
}
