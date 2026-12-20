//! 系统命令与**可测试的还原日志**。
//!
//! 路由与 DNS 接管是「改系统状态」的操作，最怕的是进程崩溃 / 异常退出后
//! 系统留在半接管状态（`ARCHITECTURE.md` §4「退出时完整还原路由与 DNS」）。
//!
//! 这里的设计要点：
//!
//! 1. 接管动作一律表达成 [`CommandPair`]：`apply` 与其**对应的** `restore` 成对出现，
//!    不存在「能改不能回」的操作；
//! 2. [`Takeover::apply`] 记录已执行的命令，**中途失败自动逆序回滚**；
//! 3. [`CommandRunner`] 把「真的执行」与「只记录」分开，因此 dry-run 与
//!    「逐项还原是否与接管前一致」都能用单测断言，不需要真的动系统路由表。

use crate::error::PlatformError;

/// 一条待执行的外部命令（`program` + 参数）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl SystemCommand {
    /// 构造命令。
    pub fn new<I, S>(program: impl Into<String>, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    /// 单行展示（日志 / `--dry-run` 输出）。
    pub fn display_line(&self) -> String {
        if self.args.is_empty() {
            return self.program.clone();
        }
        format!("{} {}", self.program, self.args.join(" "))
    }
}

/// 一条接管动作：`apply` 与它的还原动作。
///
/// `restore` 为 `None` 表示该动作**无需还原**（例如刷 DNS 缓存这类幂等操作）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPair {
    pub apply: SystemCommand,
    pub restore: Option<SystemCommand>,
}

impl CommandPair {
    /// 成对构造。
    pub fn new(apply: SystemCommand, restore: SystemCommand) -> Self {
        Self {
            apply,
            restore: Some(restore),
        }
    }

    /// 无需还原的动作。
    pub fn one_shot(apply: SystemCommand) -> Self {
        Self {
            apply,
            restore: None,
        }
    }
}

/// 执行外部命令的抽象。
pub trait CommandRunner {
    /// DNS recovery reads and verifies a privileged journal. Never run it implicitly in a dry run.
    fn restore_macos_dns(&mut self) -> Result<(), String> {
        Err("macOS DNS recovery unavailable".into())
    }

    /// 执行一条命令；失败时返回错误（不得 panic）。
    fn run(&mut self, command: &SystemCommand) -> Result<(), PlatformError>;
}

/// 只记录、不执行的 runner。
///
/// 可以注入「第 N 条命令失败」，用来验证中途失败的回滚路径。
#[derive(Debug, Default)]
pub struct DryRun {
    executed: Vec<SystemCommand>,
    fail_at: Option<usize>,
    /// 注入的失败只触发一次：否则回滚阶段的命令会被同一个注入点拦住，
    /// 就测不出「失败后自动回滚」这条路径了。
    failed_once: bool,
}

impl DryRun {
    pub fn new() -> Self {
        Self::default()
    }

    /// 让第 `index` 条（0 起）命令失败。
    pub fn failing_at(index: usize) -> Self {
        Self {
            executed: Vec::new(),
            fail_at: Some(index),
            failed_once: false,
        }
    }

    /// 已「执行」的命令序列。
    pub fn executed(&self) -> &[SystemCommand] {
        &self.executed
    }

    /// 已执行命令的可读形式，便于断言与快照。
    pub fn executed_lines(&self) -> Vec<String> {
        self.executed
            .iter()
            .map(SystemCommand::display_line)
            .collect()
    }
}

impl CommandRunner for DryRun {
    fn restore_macos_dns(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn run(&mut self, command: &SystemCommand) -> Result<(), PlatformError> {
        if !self.failed_once && self.fail_at == Some(self.executed.len()) {
            self.failed_once = true;
            return Err(PlatformError::command(
                command.program.clone(),
                command.args.clone(),
                "injected failure (dry-run)",
            ));
        }
        self.executed.push(command.clone());
        Ok(())
    }
}

/// 真执行：走 `std::process::Command`。
///
/// 只在本机实际接管系统路由 / DNS 时使用（通常由特权 helper 调用）。
#[derive(Debug, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    #[cfg(target_os = "macos")]
    fn restore_macos_dns(&mut self) -> Result<(), String> {
        crate::macos::reset::restore_and_verify_dns()
    }

    fn run(&mut self, command: &SystemCommand) -> Result<(), PlatformError> {
        use crate::process::{CommandExecutor, SystemExecutor};
        let result = SystemExecutor.run(&command.program, &command.args);
        #[cfg(target_os = "macos")]
        if let Err(PlatformError::Command { message, .. }) = &result {
            if macos_delete_target_is_absent(command, message) {
                return Ok(());
            }
        }
        result.map(|_| ())
    }
}

#[cfg(target_os = "macos")]
fn macos_delete_target_is_absent(command: &SystemCommand, message: &str) -> bool {
    match (command.program.as_str(), command.args.as_slice()) {
        ("route", [flag, action, ..]) if flag == "-n" && action == "delete" => {
            message.contains("not in table")
                || message.contains("writing to routing socket: No such process")
        }
        ("ifconfig", [interface, action, _]) if action == "delete" => {
            message.contains("SIOCDIFADDR): Can't assign requested address")
                || message.contains(&format!("interface {interface} does not exist"))
        }
        _ => false,
    }
}

/// 接管结果：已执行动作 + 对应的**完整还原清单**。
#[derive(Debug, Default)]
pub struct Takeover {
    applied: Vec<SystemCommand>,
    restore: Vec<SystemCommand>,
}

impl Takeover {
    /// 执行全部接管动作。
    ///
    /// On failure, attempts rollback before returning the error. Call
    /// [`Self::apply_pairs`] to retain pending commands if that rollback fails.
    pub fn apply(
        pairs: &[CommandPair],
        runner: &mut dyn CommandRunner,
    ) -> Result<Self, PlatformError> {
        let mut takeover = Self::default();
        takeover.apply_pairs(pairs, runner)?;
        Ok(takeover)
    }

    /// Apply changes while keeping any failed rollback commands on this instance.
    pub fn apply_pairs(
        &mut self,
        pairs: &[CommandPair],
        runner: &mut dyn CommandRunner,
    ) -> Result<(), PlatformError> {
        for pair in pairs {
            if let Err(error) = runner.run(&pair.apply) {
                // A timed-out mutation may have reached the OS before the child was killed.
                if matches!(&error, PlatformError::Command { message, .. } if message == "timed out")
                {
                    self.restore.extend(pair.restore.iter().cloned());
                }
                let note = match self.restore(runner) {
                    Ok(()) => "; rolled back applied changes".to_owned(),
                    Err(e) => format!("; rollback also failed: {e}"),
                };
                return Err(PlatformError::Plan(format!("{error}{note}")));
            }
            self.applied.push(pair.apply.clone());
            self.restore.extend(pair.restore.iter().cloned());
        }
        Ok(())
    }

    /// 已接管（已执行）的动作。
    pub fn applied(&self) -> &[SystemCommand] {
        &self.applied
    }

    /// 还原清单：**逆序**的还原动作。
    ///
    /// 逆序是刻意的：后下发的路由先删，避免中途出现「父网段已删、子网段还在」的
    /// 短暂黑洞窗口。
    pub fn restore_plan(&self) -> Vec<SystemCommand> {
        let mut plan = self.restore.clone();
        plan.reverse();
        plan
    }

    /// 是否没有需要还原的动作。
    pub fn is_empty(&self) -> bool {
        self.restore.is_empty()
    }

    /// 执行还原（幂等：成功后再调用不会重复执行）。
    pub fn restore(&mut self, runner: &mut dyn CommandRunner) -> Result<(), PlatformError> {
        self.rollback(runner)?;
        self.applied.clear();
        Ok(())
    }

    /// 逆序执行还原清单（尝试全部命令，仅保留失败项供重试）。
    fn rollback(&mut self, runner: &mut dyn CommandRunner) -> Result<(), PlatformError> {
        let mut errors = Vec::new();
        let mut failed = Vec::new();
        while let Some(command) = self.restore.pop() {
            if let Err(err) = runner.run(&command) {
                errors.push(format!("{}: {err}", command.display_line()));
                failed.push(command);
            }
        }
        failed.reverse();
        self.restore = failed;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(PlatformError::Plan(errors.join("; ")))
        }
    }
}

/// 无状态强制网络还原的执行报告（不依赖内存中的 [`Takeover`] 会话）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkResetReport {
    /// 尝试执行的所有系统命令（单行可读格式）。
    pub executed: Vec<String>,
    /// 返回成功（退出码 0）的命令数量。
    pub succeeded: usize,
    /// 非致命告警（例如某条残留路由原本就不存在时 `route delete` 返回非零）。
    pub warnings: Vec<String>,
}

/// 逐条执行无状态清理命令：单条失败（如目标路由/进程原本不存在）不阻断后续清理。
pub fn run_best_effort(
    commands: &[SystemCommand],
    runner: &mut dyn CommandRunner,
) -> NetworkResetReport {
    let mut report = NetworkResetReport::default();
    for command in commands {
        let line = command.display_line();
        report.executed.push(line.clone());
        match runner.run(command) {
            Ok(()) => report.succeeded += 1,
            Err(err) => report.warnings.push(format!("{line}: {err}")),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(line: &str) -> SystemCommand {
        let mut parts = line.split_whitespace();
        SystemCommand::new(
            parts.next().unwrap(),
            parts.map(ToOwned::to_owned).collect::<Vec<_>>(),
        )
    }

    fn pairs() -> Vec<CommandPair> {
        vec![
            CommandPair::new(
                cmd("route -n add -net 10.144.0.0/24"),
                cmd("route -n delete -net 10.144.0.0/24"),
            ),
            CommandPair::new(
                cmd("route -n add -net 192.168.1.0/24"),
                cmd("route -n delete -net 192.168.1.0/24"),
            ),
            CommandPair::one_shot(cmd("dscacheutil -flushcache")),
        ]
    }

    #[test]
    fn apply_records_executed_commands() {
        let mut runner = DryRun::new();
        let takeover = Takeover::apply(&pairs(), &mut runner).unwrap();
        assert_eq!(takeover.applied().len(), 3);
        assert_eq!(
            runner.executed_lines(),
            vec![
                "route -n add -net 10.144.0.0/24",
                "route -n add -net 192.168.1.0/24",
                "dscacheutil -flushcache",
            ]
        );
    }

    #[test]
    fn restore_plan_is_emptive_and_skips_one_shots() {
        let mut runner = DryRun::new();
        let takeover = Takeover::apply(&pairs(), &mut runner).unwrap();
        assert_eq!(
            takeover
                .restore_plan()
                .iter()
                .map(SystemCommand::display_line)
                .collect::<Vec<_>>(),
            vec![
                "route -n delete -net 192.168.1.0/24",
                "route -n delete -net 10.144.0.0/24",
            ],
            "restore must run in reverse order and skip stateless commands"
        );
    }

    #[test]
    fn restore_leaves_runner_log_in_exact_reverse() {
        let mut runner = DryRun::new();
        let mut takeover = Takeover::apply(&pairs(), &mut runner).unwrap();
        let applied = runner.executed().to_vec();

        takeover.restore(&mut runner).unwrap();
        let restored = &runner.executed()[applied.len()..];

        // 逐项还原：每条 restore 都能找到一条同参数、仅 add/delete 相反的 apply。
        assert_eq!(restored.len(), 2);
        for restore in restored {
            assert_eq!(restore.program, "route");
            let mirrored: Vec<String> = restore
                .args
                .iter()
                .map(|arg| {
                    if arg == "delete" {
                        "add".to_owned()
                    } else {
                        arg.clone()
                    }
                })
                .collect();
            assert!(
                applied
                    .iter()
                    .any(|apply| apply.program == "route" && apply.args == mirrored),
                "restore {:?} has no matching apply",
                restore.display_line()
            );
        }
        // 且整体顺序相反：先撤后下发的网段
        let restore_cidrs: Vec<&String> = restored.iter().map(|c| &c.args[3]).collect();
        assert_eq!(restore_cidrs, vec!["192.168.1.0/24", "10.144.0.0/24"]);
        assert!(takeover.is_empty());
    }

    #[test]
    fn restore_continues_after_failure_and_retries_only_failed_commands() {
        let mut takeover = Takeover::apply(&pairs(), &mut DryRun::new()).unwrap();
        let expected = takeover.restore_plan();
        let mut runner = DryRun::failing_at(0);
        let err = takeover.restore(&mut runner).unwrap_err();
        assert!(err.to_string().contains(&expected[0].display_line()));
        assert_eq!(runner.executed(), &expected[1..]);
        assert_eq!(takeover.restore_plan(), expected[..1]);
        takeover.restore(&mut runner).unwrap();
        assert!(takeover.is_empty());
    }
    #[test]
    fn restore_is_idempotent() {
        let mut runner = DryRun::new();
        let mut takeover = Takeover::apply(&pairs(), &mut runner).unwrap();
        takeover.restore(&mut runner).unwrap();
        let count = runner.executed().len();
        takeover.restore(&mut runner).unwrap();
        assert_eq!(runner.executed().len(), count, "second restore is a no-op");
    }

    #[test]
    fn failure_rolls_back_already_applied_commands() {
        // 第 1 条（index 1）失败：第 0 条已生效，必须被回滚。
        let mut runner = DryRun::failing_at(1);
        let err = Takeover::apply(&pairs(), &mut runner).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("injected failure"), "{message}");
        assert!(message.contains("rolled back"), "{message}");

        assert_eq!(
            runner.executed_lines(),
            vec![
                "route -n add -net 10.144.0.0/24",
                "route -n delete -net 10.144.0.0/24",
            ],
            "applied change must be rolled back immediately"
        );
    }

    #[test]
    fn apply_retains_rollback_after_a_timed_out_mutation() {
        struct TimedOut;
        impl CommandRunner for TimedOut {
            fn run(&mut self, command: &SystemCommand) -> Result<(), PlatformError> {
                Err(PlatformError::command(
                    &command.program,
                    command.args.clone(),
                    "timed out",
                ))
            }
        }

        let mut takeover = Takeover::default();
        let pairs = pairs();
        let error = takeover.apply_pairs(&pairs, &mut TimedOut).unwrap_err();
        assert!(error.to_string().contains("rollback also failed"));
        let expected = pairs[0].restore.as_ref().unwrap();
        assert_eq!(takeover.restore_plan(), std::slice::from_ref(expected));
        let mut runner = DryRun::new();
        takeover.restore(&mut runner).unwrap();
        assert_eq!(runner.executed(), std::slice::from_ref(expected));
        assert!(takeover.is_empty());
    }

    #[test]
    fn first_command_failure_applies_nothing() {
        let mut runner = DryRun::failing_at(0);
        assert!(Takeover::apply(&pairs(), &mut runner).is_err());
        assert!(runner.executed().is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_delete_accepts_only_expected_absence_errors() {
        let delete = cmd("route -n delete -net 198.18.0.0/15");
        assert!(macos_delete_target_is_absent(
            &delete,
            "exit status 1: route: writing to routing socket: not in table"
        ));
        assert!(!macos_delete_target_is_absent(&delete, "Permission denied"));
        assert!(!macos_delete_target_is_absent(
            &cmd("route -n add -net 198.18.0.0/15"),
            "route: writing to routing socket: not in table"
        ));
        assert!(macos_delete_target_is_absent(
            &cmd("ifconfig utun4 delete 10.144.144.1"),
            "ifconfig: interface utun4 does not exist"
        ));
    }

    #[test]
    fn command_display_line_roundtrip() {
        assert_eq!(
            SystemCommand::new("route", ["-n", "add"]).display_line(),
            "route -n add"
        );
        assert_eq!(
            SystemCommand::new("true", Vec::<String>::new()).display_line(),
            "true"
        );
    }
}
