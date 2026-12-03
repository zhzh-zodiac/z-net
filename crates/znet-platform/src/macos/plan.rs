//! 接管计划：把路由与 DNS 合成一份可 dry-run、可整体还原的清单。
//!
//! 顺序有意固定：**先路由、后 DNS**。反过来的话，DNS 已经指向本机而路由还没建好，
//! 中间会出现「域名解析到 fake-ip 但流量出不去」的黑洞窗口；还原时整体逆序，
//! 先撤 DNS 再删路由，原因相同。

use super::dns::DnsPlan;
use super::route::RoutePlan;
use crate::error::PlatformError;
use crate::restore::{CommandPair, CommandRunner, Takeover};

/// 一次完整的系统接管计划。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverPlan {
    /// 路由计划（按优先级下发）。
    pub routes: RoutePlan,
    /// DNS 计划；`None` 表示本次不接管 DNS。
    pub dns: Option<DnsPlan>,
}

impl TakeoverPlan {
    /// 构造。
    pub fn new(routes: RoutePlan, dns: Option<DnsPlan>) -> Self {
        Self { routes, dns }
    }

    /// 只接管路由。
    pub fn routes_only(routes: RoutePlan) -> Self {
        Self { routes, dns: None }
    }

    /// 全部命令对：路由在前，DNS 在后。
    pub fn pairs(&self) -> Vec<CommandPair> {
        let mut pairs = self.routes.pairs();
        if let Some(dns) = &self.dns {
            pairs.extend(dns.pairs());
        }
        pairs
    }

    /// dry-run 预览：按执行顺序列出的命令行。
    pub fn preview(&self) -> Vec<String> {
        self.pairs()
            .iter()
            .map(|pair| pair.apply.display_line())
            .collect()
    }

    /// 还原清单预览（逆序）。
    pub fn preview_restore(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .pairs()
            .iter()
            .filter_map(|pair| pair.restore.as_ref())
            .map(|command| command.display_line())
            .collect();
        lines.reverse();
        lines
    }

    /// 执行接管（失败自动回滚，见 [`Takeover::apply`]）。
    pub fn apply(&self, runner: &mut dyn CommandRunner) -> Result<Takeover, PlatformError> {
        Takeover::apply(&self.pairs(), runner)
    }

    /// 计划是否为空。
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.dns.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use ipnet::IpNet;

    use super::super::dns::DEFAULT_SERVICE;
    use crate::restore::DryRun;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn plan() -> TakeoverPlan {
        let routes = RoutePlan::build(
            "utun7",
            [net("10.144.0.0/24")],
            [net("192.168.1.0/24")],
            true,
        )
        .unwrap();
        let dns = DnsPlan::new(DEFAULT_SERVICE, vec![ip("127.0.0.1")])
            .unwrap()
            .with_previous(vec![ip("192.168.1.1")]);
        TakeoverPlan::new(routes, Some(dns))
    }

    #[test]
    fn routes_are_applied_before_dns() {
        let preview = plan().preview();
        let first_dns = preview
            .iter()
            .position(|line| line.starts_with("networksetup"))
            .unwrap();
        assert!(
            preview[..first_dns]
                .iter()
                .all(|line| line.starts_with("route")),
            "all route commands must precede dns takeover: {preview:?}"
        );
        assert!(preview.len() >= 4 + 1);
    }

    #[test]
    fn preview_matches_what_apply_executes() {
        let plan = plan();
        let mut runner = DryRun::new();
        let takeover = plan.apply(&mut runner).unwrap();
        let executed: Vec<String> = runner.executed_lines();
        assert_eq!(executed, plan.preview());
        assert_eq!(takeover.applied().len(), executed.len());
    }

    #[test]
    fn restore_after_takeover_leaves_routes_and_dns_clean() {
        let plan = plan();
        let mut runner = DryRun::new();
        let mut takeover = plan.apply(&mut runner).unwrap();
        let applied_count = runner.executed().len();

        takeover.restore(&mut runner).unwrap();
        let restored = &runner.executed()[applied_count..];
        assert!(takeover.is_empty());

        // 每条接管动作都有对应还原动作（除刷缓存外）
        let expected_restores = plan
            .pairs()
            .iter()
            .filter(|pair| pair.restore.is_some())
            .count();
        assert_eq!(restored.len(), expected_restores);
        // DNS 先还原：逆序之下 networksetup 出现在最后执行的反向序列里
        assert_eq!(
            restored.last().unwrap().display_line(),
            "route -n delete -net 10.144.0.0/24 -interface utun7"
        );
    }

    #[test]
    fn preview_restore_is_exact_reverse_of_stateless_filtered_plan() {
        let plan = plan();
        let mut expected: Vec<String> = plan
            .pairs()
            .iter()
            .filter_map(|pair| pair.restore.as_ref())
            .map(|command| command.display_line())
            .collect();
        expected.reverse();
        assert_eq!(plan.preview_restore(), expected);
    }

    #[test]
    fn routes_only_plan_has_no_dns_commands() {
        let routes =
            RoutePlan::build("utun2", [net("10.144.0.0/24")], [] as [IpNet; 0], false).unwrap();
        let plan = TakeoverPlan::routes_only(routes);
        assert!(!plan.is_empty());
        assert!(!plan
            .preview()
            .iter()
            .any(|line| line.starts_with("networksetup")));
    }

    #[test]
    fn empty_plan_reports_empty() {
        let plan = TakeoverPlan::routes_only(RoutePlan::new("utun0"));
        assert!(plan.is_empty());
        assert!(plan.pairs().is_empty());
    }

    #[test]
    fn failed_dns_takeover_rolls_back_routes_too() {
        let plan = plan();
        // 让第 4 条（DNS 设置）失败：此前 4 条路由已生效，必须全部回滚。
        let mut runner = DryRun::failing_at(4);
        let err = plan.apply(&mut runner).unwrap_err();
        assert!(err.to_string().contains("rolled back"), "{err}");

        let lines = runner.executed_lines();
        let deletes = lines
            .iter()
            .filter(|line| line.contains(" delete "))
            .count();
        assert_eq!(
            deletes, 4,
            "every applied route must be deleted again: {lines:?}"
        );
    }
}
