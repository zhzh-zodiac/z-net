//! Restore the owned journal before the legacy NRPT check and cache flush.
use crate::restore::{run_best_effort, CommandRunner, NetworkResetReport, SystemCommand};
use crate::windows::dns::cleanup_managed_nrpt;

pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    vec![
        cleanup_managed_nrpt(),
        SystemCommand::new("ipconfig", ["/flushdns"]),
    ]
}

pub fn emergency_reset(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    run_best_effort(&emergency_reset_commands(), runner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DryRun;
    #[test]
    fn reset_only_checks_exact_legacy_rule_and_flushes() {
        let mut runner = DryRun::failing_at(0);
        let report = emergency_reset(&mut runner);
        assert_eq!(report.executed.len(), 2);
        assert!(report.executed[0].contains("198.18.0.1"));
        assert!(report.executed[0].contains("z-net-managed"));
        assert_eq!(report.executed[1], "ipconfig /flushdns");
        assert_eq!(report.succeeded, 1);
        assert_eq!(report.warnings.len(), 1);
    }
}
