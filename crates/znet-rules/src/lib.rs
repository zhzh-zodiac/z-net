//! 多 Outbound 规则引擎（Wave 2 / 任务 W2-A2）。
//!
//! 逻辑参考 `../surge/surge-rs/crates/rea-rules` 的「规则 → 策略」分离思路，
//! 但按 z-net 的场景模型重写：
//!
//! - 规则归属于 [`SceneRuleGroup`]，**组级 `enabled` 开关优先于规则匹配**：
//!   关闭的组整体跳过，继续看后面的组，而不是回落到默认出口。
//! - 规则组可以**热替换**：编译失败时保留旧表，避免一次手误把分流打空。
//! - 只做无 I/O 的纯匹配：DNS 解析与否由调用方决定，`IP-CIDR` 只消费
//!   已经拿到的 IP（或目标本身就是 IP 字面量）。
//!
//! 支持六种规则：
//!
//! ```text
//! DOMAIN,example.com
//! DOMAIN-SUFFIX,example.com
//! DOMAIN-KEYWORD,google
//! IP-CIDR,10.0.0.0/8,no-resolve
//! PROCESS-NAME,ChatGPT
//! PROCESS-PATH-REGEX,.*/ChatGPT\.app/.*
//! ```

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use regex::Regex;
use znet_core::{NetError, NetResult, SceneRuleGroup};

/// 规则类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    ProcessName,
    ProcessPathRegex,
}

impl RuleKind {
    fn requires_process(self) -> bool {
        matches!(self, Self::ProcessName | Self::ProcessPathRegex)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RuleKind::Domain => "DOMAIN",
            RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
            RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
            RuleKind::IpCidr => "IP-CIDR",
            RuleKind::ProcessName => "PROCESS-NAME",
            RuleKind::ProcessPathRegex => "PROCESS-PATH-REGEX",
        }
    }

    fn parse(text: &str) -> NetResult<Self> {
        match text.trim().to_ascii_uppercase().as_str() {
            "DOMAIN" => Ok(RuleKind::Domain),
            "DOMAIN-SUFFIX" => Ok(RuleKind::DomainSuffix),
            "DOMAIN-KEYWORD" => Ok(RuleKind::DomainKeyword),
            "IP-CIDR" | "IP-CIDR6" => Ok(RuleKind::IpCidr),
            "PROCESS-NAME" => Ok(RuleKind::ProcessName),
            "PROCESS-PATH-REGEX" => Ok(RuleKind::ProcessPathRegex),
            other => Err(NetError::Config(format!(
                "unknown rule type {other:?} (expected DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / PROCESS-NAME / PROCESS-PATH-REGEX)"
            ))),
        }
    }
}

/// IPv4 / IPv6 CIDR。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// 解析 `a.b.c.d/len` 或 `[v6]/len`。
    pub fn parse(raw: &str) -> NetResult<Self> {
        let raw = raw.trim();
        let (addr, prefix) = raw
            .split_once('/')
            .ok_or_else(|| NetError::Config(format!("cidr {raw:?} is missing a prefix length")))?;
        let addr: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| NetError::Config(format!("cidr {raw:?} has an invalid address")))?;
        let prefix: u8 = prefix
            .trim()
            .parse()
            .map_err(|_| NetError::Config(format!("cidr {raw:?} has an invalid prefix length")))?;

        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(NetError::Config(format!(
                "cidr {raw:?} prefix {prefix} exceeds {max}"
            )));
        }
        Ok(Self {
            network: addr,
            prefix,
        })
    }

    /// 是否包含该地址（IPv4 / IPv6 不互相匹配）。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_mask(self.prefix);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_mask(self.prefix);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }

    pub fn network(&self) -> IpAddr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// 匹配上下文。
///
/// `host` 是域名或 IP 字面量；`ips` 是调用方已经解析出的地址（域名场景）。
/// 引擎自己**从不解析**，因此 `no-resolve` 的语义是：只用 `ips` 或 IP 字面量。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchContext {
    pub host: Option<String>,
    pub ips: Vec<IpAddr>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
}

impl MatchContext {
    /// 仅域名（尚未解析）。
    pub fn domain(host: impl Into<String>) -> Self {
        Self {
            host: Some(normalize_host(&host.into())),
            ..Self::default()
        }
    }

    /// 仅 IP 字面量。
    pub fn ip(ip: IpAddr) -> Self {
        Self {
            host: Some(ip.to_string()),
            ips: vec![ip],
            ..Self::default()
        }
    }

    /// 域名 + 已解析地址。
    pub fn domain_with_ips(host: impl Into<String>, ips: Vec<IpAddr>) -> Self {
        Self {
            host: Some(normalize_host(&host.into())),
            ips,
            ..Self::default()
        }
    }

    pub fn with_process_name(mut self, name: impl Into<String>) -> Self {
        self.process_name = Some(name.into());
        self
    }

    pub fn with_process_path(mut self, path: impl Into<String>) -> Self {
        self.process_path = Some(path.into());
        self
    }

    fn hostname(&self) -> Option<&str> {
        self.host.as_deref()
    }

    fn host_as_ip(&self) -> Option<IpAddr> {
        self.host.as_deref().and_then(|host| host.parse().ok())
    }
}

/// 一条已编译的规则。
#[derive(Debug, Clone)]
pub struct Rule {
    kind: RuleKind,
    value: String,
    no_resolve: bool,
    cidr: Option<IpCidr>,
    regex: Option<Regex>,
    raw: String,
}

impl Rule {
    /// 解析一条规则文本。
    pub fn parse(text: &str) -> NetResult<Self> {
        let raw = text.trim().to_string();
        let mut parts = raw.split(',');
        let kind_text = parts
            .next()
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .ok_or_else(|| NetError::Config(format!("rule {raw:?} has no type")))?;
        let kind = RuleKind::parse(kind_text)?;
        let value = parts
            .next()
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .ok_or_else(|| NetError::Config(format!("rule {raw:?} has no value")))?
            .to_string();
        let options: Vec<String> = parts
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect();

        let mut no_resolve = false;
        for option in &options {
            if option == "no-resolve" && kind == RuleKind::IpCidr {
                no_resolve = true;
            } else {
                return Err(NetError::Config(format!(
                    "rule {raw:?} has unsupported option {option:?}"
                )));
            }
        }

        let (cidr, regex) = match kind {
            RuleKind::IpCidr => (Some(IpCidr::parse(&value)?), None),
            RuleKind::ProcessPathRegex => {
                let regex = Regex::new(&value).map_err(|err| {
                    NetError::Config(format!("rule {raw:?} has an invalid regex: {err}"))
                })?;
                (None, Some(regex))
            }
            _ => (None, None),
        };

        Ok(Self {
            kind,
            value: normalize_value(kind, &value),
            no_resolve,
            cidr,
            regex,
            raw,
        })
    }

    pub fn kind(&self) -> RuleKind {
        self.kind
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    /// 原始规则文本（供 UI / 日志）。
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// 是否带 `no-resolve`。
    pub fn no_resolve(&self) -> bool {
        self.no_resolve
    }

    /// 在给定上下文上匹配。
    pub fn matches(&self, ctx: &MatchContext) -> bool {
        match self.kind {
            RuleKind::Domain => ctx
                .hostname()
                .is_some_and(|host| host.eq_ignore_ascii_case(&self.value)),
            RuleKind::DomainSuffix => ctx.hostname().is_some_and(|host| {
                host.eq_ignore_ascii_case(&self.value)
                    || host
                        .strip_suffix(self.value.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }),
            RuleKind::DomainKeyword => ctx
                .hostname()
                .is_some_and(|host| host.to_ascii_lowercase().contains(&self.value)),
            RuleKind::IpCidr => {
                let Some(cidr) = self.cidr else {
                    return false;
                };
                if ctx.ips.iter().any(|ip| cidr.contains(*ip)) {
                    return true;
                }
                // 目标是 IP 字面量时无需 DNS，仍然参与匹配。
                ctx.host_as_ip().is_some_and(|ip| cidr.contains(ip))
            }
            RuleKind::ProcessName => ctx
                .process_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&self.value)),
            RuleKind::ProcessPathRegex => self
                .regex
                .as_ref()
                .zip(ctx.process_path.as_deref())
                .is_some_and(|(regex, path)| regex.is_match(path)),
        }
    }
}

fn normalize_value(kind: RuleKind, value: &str) -> String {
    match kind {
        // 域名类与进程名类按大小写不敏感比较，统一存小写。
        RuleKind::Domain
        | RuleKind::DomainSuffix
        | RuleKind::DomainKeyword
        | RuleKind::ProcessName => value.trim().trim_end_matches('.').to_ascii_lowercase(),
        _ => value.to_string(),
    }
}

/// 上下文里的主机名同样去空白、去尾点、转小写，确保与规则值同一形态。
fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 已编译的规则组。
#[derive(Debug, Clone)]
pub struct CompiledGroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub outbound: String,
    pub rules: Vec<Rule>,
    pub fake_ip_filter: Vec<String>,
}

/// 分流决议。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    /// 命中的 Outbound 名称。
    pub outbound: String,
    /// 命中的规则组；默认出口为 `None`。
    pub group_id: Option<String>,
    /// 命中的规则原文；默认出口为 `None`。
    pub rule: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FastEval {
    /// The routing decision is final without a process lookup.
    Resolved(Option<RouteDecision>),
    /// An earlier process rule could take precedence over the remaining rules.
    NeedsProcess,
}

/// 一张不可变规则表。
#[derive(Debug, Clone, Default)]
pub struct RuleTable {
    groups: Vec<CompiledGroup>,
    active_process_rules: bool,
    default_outbound: Option<String>,
}

impl RuleTable {
    /// 编译规则组；任何一条规则非法都整体失败（调用方据此保留旧表）。
    pub fn compile(groups: &[SceneRuleGroup], default_outbound: Option<String>) -> NetResult<Self> {
        let mut compiled = Vec::with_capacity(groups.len());
        for group in groups {
            let mut rules = Vec::new();
            for line in &group.rules {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let rule = Rule::parse(line)
                    .map_err(|err| NetError::Config(format!("group {}: {err}", group.id)))?;
                rules.push(rule);
            }
            compiled.push(CompiledGroup {
                id: group.id.clone(),
                name: group.name.clone(),
                enabled: group.enabled,
                outbound: group.outbound.clone(),
                rules,
                fake_ip_filter: group.fake_ip_filter.clone(),
            });
        }
        Ok(Self {
            active_process_rules: compiled
                .iter()
                .any(|g| g.enabled && g.rules.iter().any(|r| r.kind.requires_process())),
            groups: compiled,
            default_outbound,
        })
    }

    /// 移动端编译时也检查未启用的场景，以便在用户切换场景前告警。
    pub fn has_process_rules(&self) -> bool {
        self.groups
            .iter()
            .flat_map(|g| &g.rules)
            .any(|rule| rule.kind.requires_process())
    }

    pub fn has_active_process_rules(&self) -> bool {
        self.active_process_rules
    }

    pub fn groups(&self) -> &[CompiledGroup] {
        &self.groups
    }

    pub fn default_outbound(&self) -> Option<&str> {
        self.default_outbound.as_deref()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.default_outbound.is_none()
    }

    /// 按组顺序匹配；关闭的组整体跳过，最后回落到默认出口。
    pub fn evaluate(&self, ctx: &MatchContext) -> Option<RouteDecision> {
        match self.evaluate_ordered(ctx, false) {
            FastEval::Resolved(decision) => decision,
            FastEval::NeedsProcess => unreachable!("full evaluation never pauses"),
        }
    }

    /// Evaluate in normal rule order, pausing at the first active process rule.
    pub fn evaluate_without_process(&self, ctx: &MatchContext) -> FastEval {
        self.evaluate_ordered(ctx, self.active_process_rules)
    }

    fn evaluate_ordered(&self, ctx: &MatchContext, stop_at_process: bool) -> FastEval {
        for group in &self.groups {
            if !group.enabled {
                continue;
            }
            for rule in &group.rules {
                if stop_at_process && rule.kind.requires_process() {
                    return FastEval::NeedsProcess;
                }
                if rule.matches(ctx) {
                    return FastEval::Resolved(Some(RouteDecision {
                        outbound: group.outbound.clone(),
                        group_id: Some(group.id.clone()),
                        rule: Some(rule.raw().to_string()),
                    }));
                }
            }
        }
        FastEval::Resolved(
            self.default_outbound
                .as_ref()
                .map(|outbound| RouteDecision {
                    outbound: outbound.clone(),
                    group_id: None,
                    rule: None,
                }),
        )
    }

    /// 当前生效组（`enabled == true`）的 `fake-ip-filter` 附加白名单并集。
    pub fn active_fake_ip_filter(&self) -> Vec<String> {
        let mut out = Vec::new();
        for group in self.groups.iter().filter(|group| group.enabled) {
            for pattern in &group.fake_ip_filter {
                if !out.contains(pattern) {
                    out.push(pattern.clone());
                }
            }
        }
        out
    }

    /// 指定组的当前状态。
    pub fn group(&self, id: &str) -> Option<&CompiledGroup> {
        self.groups.iter().find(|group| group.id == id)
    }
}

/// 可热替换的规则引擎。
#[derive(Debug)]
pub struct RuleEngine {
    table: RwLock<Arc<RuleTable>>,
}

impl RuleEngine {
    pub fn new(table: RuleTable) -> Self {
        Self {
            table: RwLock::new(Arc::new(table)),
        }
    }

    pub fn has_active_process_rules(&self) -> bool {
        self.snapshot().has_active_process_rules()
    }

    /// 空表。
    pub fn empty() -> Self {
        Self::new(RuleTable::default())
    }

    /// 当前快照（读侧拿 Arc 后不受热替换影响）。
    pub fn snapshot(&self) -> Arc<RuleTable> {
        Arc::clone(&self.table.read().expect("rule table lock poisoned"))
    }

    /// 编译并热替换规则表。
    ///
    /// 编译失败时返回错误且**旧表保持不变**——UI 误输入不应把分流打空。
    pub fn reload(
        &self,
        groups: &[SceneRuleGroup],
        default_outbound: Option<String>,
    ) -> NetResult<()> {
        let table = RuleTable::compile(groups, default_outbound)?;
        *self.table.write().expect("rule table lock poisoned") = Arc::new(table);
        Ok(())
    }

    /// 替换默认出口（不影响规则组）。
    pub fn set_default_outbound(&self, outbound: Option<String>) {
        let mut guard = self.table.write().expect("rule table lock poisoned");
        let mut next = (**guard).clone();
        next.default_outbound = outbound;
        *guard = Arc::new(next);
    }

    pub fn evaluate(&self, ctx: &MatchContext) -> Option<RouteDecision> {
        self.snapshot().evaluate(ctx)
    }

    pub fn active_fake_ip_filter(&self) -> Vec<String> {
        self.snapshot().active_fake_ip_filter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn group(id: &str, enabled: bool, outbound: &str, rules: &[&str]) -> SceneRuleGroup {
        let mut group = SceneRuleGroup::new(id, id, outbound);
        group.enabled = enabled;
        group.rules = rules.iter().map(|rule| rule.to_string()).collect();
        group
    }

    fn table(groups: &[SceneRuleGroup]) -> RuleTable {
        RuleTable::compile(groups, None).unwrap()
    }

    #[test]
    fn mobile_checks_include_disabled_process_rules() {
        assert!(
            !table(&[group("web", true, "direct", &["DOMAIN,example.org"])]).has_process_rules()
        );
        for rule in ["PROCESS-NAME,Browser", "PROCESS-PATH-REGEX,browser"] {
            for enabled in [false, true] {
                let rules = table(&[group("app", enabled, "proxy", &[rule])]);
                assert!(rules.has_process_rules());
                assert_eq!(rules.has_active_process_rules(), enabled);
            }
        }
    }

    #[test]
    fn fast_evaluation_respects_group_and_rule_order() {
        let disabled = SceneRuleGroup::new("disabled", "Disabled", "ignored")
            .with_rules(["PROCESS-PATH-REGEX,browser"]);
        let bypass = SceneRuleGroup::enabled("__bypass__", "Bypass", "direct")
            .with_rules(["IP-CIDR,192.0.2.0/24"]);
        let app = SceneRuleGroup::enabled("app", "App", "proxy").with_rules([
            "DOMAIN,early.test",
            "PROCESS-NAME,Browser",
            "DOMAIN,late.test",
        ]);
        let table = RuleTable::compile(&[disabled.clone(), bypass.clone(), app], None).unwrap();
        for ctx in [
            MatchContext::ip("192.0.2.1".parse().unwrap()),
            MatchContext::domain("early.test"),
        ] {
            let decision = table.evaluate(&ctx).unwrap();
            assert_eq!(
                table.evaluate_without_process(&ctx),
                FastEval::Resolved(Some(decision))
            );
        }
        let late = MatchContext::domain("late.test");
        assert!(table.evaluate(&late).is_some());
        assert_eq!(
            table.evaluate_without_process(&late),
            FastEval::NeedsProcess
        );

        let table = RuleTable::compile(&[disabled, bypass], Some("default".into())).unwrap();
        let fallback = table.evaluate(&late).unwrap();
        assert_eq!(fallback.outbound, "default");
        assert_eq!(
            table.evaluate_without_process(&late),
            FastEval::Resolved(Some(fallback))
        );
        assert_eq!(
            RuleTable::default().evaluate_without_process(&late),
            FastEval::Resolved(None)
        );
    }

    #[test]
    fn domain_rules_match_exact_case_insensitively() {
        let rule = Rule::parse("DOMAIN,Example.COM").unwrap();
        assert!(rule.matches(&MatchContext::domain("example.com")));
        assert!(rule.matches(&MatchContext::domain("EXAMPLE.COM.")));
        assert!(!rule.matches(&MatchContext::domain("www.example.com")));
    }

    #[test]
    fn domain_suffix_matches_subdomains_but_not_lookalikes() {
        let rule = Rule::parse("DOMAIN-SUFFIX,corp.example").unwrap();
        assert!(rule.matches(&MatchContext::domain("corp.example")));
        assert!(rule.matches(&MatchContext::domain("vpn.corp.example")));
        assert!(!rule.matches(&MatchContext::domain("evilcorp.example")));
        assert!(!rule.matches(&MatchContext::domain("corp.example.evil")));
    }

    #[test]
    fn domain_keyword_matches_anywhere_in_the_host() {
        let rule = Rule::parse("DOMAIN-KEYWORD,google").unwrap();
        assert!(rule.matches(&MatchContext::domain("www.google.com")));
        assert!(rule.matches(&MatchContext::domain("GOOGLE.co.jp")));
        assert!(!rule.matches(&MatchContext::domain("example.com")));
    }

    #[test]
    fn ip_cidr_matches_resolved_ips_and_literals() {
        let rule = Rule::parse("IP-CIDR,10.0.0.0/8").unwrap();
        assert!(rule.matches(&MatchContext::ip("10.1.2.3".parse().unwrap())));
        assert!(rule.matches(&MatchContext::domain_with_ips(
            "intranet.example",
            vec!["10.9.9.9".parse().unwrap()]
        )));
        assert!(!rule.matches(&MatchContext::domain("intranet.example")));
    }

    #[test]
    fn ip_cidr_no_resolve_does_not_match_unresolved_domains() {
        let rule = Rule::parse("IP-CIDR,1.1.1.0/24,no-resolve").unwrap();
        assert!(rule.no_resolve());
        assert!(!rule.matches(&MatchContext::domain("one.one.one.one")));
        // 但 IP 字面量仍然可以匹配（无需 DNS）。
        assert!(rule.matches(&MatchContext::ip("1.1.1.1".parse().unwrap())));
    }

    #[test]
    fn ipv6_cidr_is_supported_and_versions_do_not_cross() {
        let rule = Rule::parse("IP-CIDR,2001:db8::/32").unwrap();
        assert!(rule.matches(&MatchContext::ip("2001:db8::1".parse().unwrap())));
        assert!(!rule.matches(&MatchContext::ip("1.2.3.4".parse().unwrap())));
    }

    #[test]
    fn process_name_is_case_insensitive() {
        let rule = Rule::parse("PROCESS-NAME,ChatGPT").unwrap();
        assert!(rule.matches(&MatchContext::default().with_process_name("chatgpt")));
        assert!(!rule.matches(&MatchContext::default().with_process_name("Gemini")));
    }

    #[test]
    fn process_path_regex_matches_the_full_path() {
        let rule = Rule::parse(r"PROCESS-PATH-REGEX,.*/ChatGPT\.app/.*").unwrap();
        assert!(rule.matches(
            &MatchContext::default()
                .with_process_path("/Applications/ChatGPT.app/Contents/MacOS/ChatGPT")
        ));
        assert!(!rule.matches(
            &MatchContext::default()
                .with_process_path("/Applications/Gemini.app/Contents/MacOS/Gemini")
        ));
        assert!(!rule.matches(&MatchContext::default()));
    }

    #[test]
    fn invalid_rules_are_rejected_at_parse_time() {
        assert!(Rule::parse("NOPE,x").is_err());
        assert!(Rule::parse("DOMAIN").is_err());
        assert!(Rule::parse("IP-CIDR,10.0.0.0").is_err());
        assert!(Rule::parse("IP-CIDR,10.0.0.0/99").is_err());
        assert!(Rule::parse("DOMAIN,x,no-resolve").is_err());
        assert!(Rule::parse(r"PROCESS-PATH-REGEX,([").is_err());
    }

    #[test]
    fn groups_are_evaluated_in_order_and_first_hit_wins() {
        let engine = RuleEngine::new(table(&[
            group(
                "company",
                true,
                "docker-atrust",
                &["DOMAIN-SUFFIX,corp.example"],
            ),
            group("global", true, "anytls", &["DOMAIN-SUFFIX,example"]),
        ]));
        let decision = engine
            .evaluate(&MatchContext::domain("vpn.corp.example"))
            .unwrap();
        assert_eq!(decision.outbound, "docker-atrust");
        assert_eq!(decision.group_id.as_deref(), Some("company"));

        let decision = engine
            .evaluate(&MatchContext::domain("other.example"))
            .unwrap();
        assert_eq!(decision.outbound, "anytls");
    }

    #[test]
    fn disabled_group_is_skipped_not_treated_as_default() {
        let engine = RuleEngine::new(table(&[
            group(
                "company",
                false,
                "docker-atrust",
                &["DOMAIN-SUFFIX,corp.example"],
            ),
            group("global", true, "anytls", &["DOMAIN-SUFFIX,example"]),
        ]));
        // 关闭「公司内网」后，同一个域名应落到后面的组，而不是默认出口。
        let decision = engine
            .evaluate(&MatchContext::domain("vpn.corp.example"))
            .unwrap();
        assert_eq!(decision.outbound, "anytls");
        assert_eq!(decision.group_id.as_deref(), Some("global"));
    }

    #[test]
    fn default_outbound_is_used_when_no_group_matches() {
        let engine = RuleEngine::new(
            RuleTable::compile(
                &[group(
                    "global",
                    true,
                    "anytls",
                    &["DOMAIN-SUFFIX,example.com"],
                )],
                Some("direct".into()),
            )
            .unwrap(),
        );
        let decision = engine
            .evaluate(&MatchContext::domain("unmatched.invalid"))
            .unwrap();
        assert_eq!(decision.outbound, "direct");
        assert!(decision.group_id.is_none());
        assert!(decision.rule.is_none());
    }

    #[test]
    fn no_match_and_no_default_returns_none() {
        let engine = RuleEngine::empty();
        assert!(engine
            .evaluate(&MatchContext::domain("example.com"))
            .is_none());
    }

    #[test]
    fn hot_reload_replaces_the_table_atomically() {
        let engine = RuleEngine::new(table(&[group(
            "global",
            true,
            "anytls",
            &["DOMAIN-SUFFIX,example.com"],
        )]));
        let before = engine.snapshot();

        engine
            .reload(
                &[group(
                    "global",
                    true,
                    "http-openclash",
                    &["DOMAIN-SUFFIX,example.com"],
                )],
                None,
            )
            .unwrap();

        assert_eq!(
            engine
                .evaluate(&MatchContext::domain("a.example.com"))
                .unwrap()
                .outbound,
            "http-openclash"
        );
        // 旧快照不受影响，读侧不会看到半更新状态。
        assert_eq!(
            before
                .evaluate(&MatchContext::domain("a.example.com"))
                .unwrap()
                .outbound,
            "anytls"
        );
    }

    #[test]
    fn invalid_reload_keeps_the_previous_table() {
        let engine = RuleEngine::new(table(&[group(
            "global",
            true,
            "anytls",
            &["DOMAIN-SUFFIX,example.com"],
        )]));
        let err = engine
            .reload(&[group("broken", true, "x", &["DOMAIN"])], None)
            .unwrap_err();
        assert!(matches!(err, NetError::Config(_)));
        assert_eq!(
            engine
                .evaluate(&MatchContext::domain("a.example.com"))
                .unwrap()
                .outbound,
            "anytls"
        );
    }

    #[test]
    fn enabled_state_can_be_hot_switched_via_reload() {
        let groups = [
            group(
                "company",
                true,
                "docker-atrust",
                &["DOMAIN-SUFFIX,corp.example"],
            ),
            group("global", true, "anytls", &["DOMAIN-SUFFIX,example"]),
        ];
        let engine = RuleEngine::new(table(&groups));
        assert_eq!(
            engine
                .evaluate(&MatchContext::domain("vpn.corp.example"))
                .unwrap()
                .outbound,
            "docker-atrust"
        );

        let mut off = groups.clone();
        off[0].set_enabled(false);
        engine.reload(&off, None).unwrap();
        assert_eq!(
            engine
                .evaluate(&MatchContext::domain("vpn.corp.example"))
                .unwrap()
                .outbound,
            "anytls"
        );
    }

    #[test]
    fn active_fake_ip_filter_unions_only_enabled_groups() {
        let mut on = group(
            "company",
            true,
            "docker-atrust",
            &["DOMAIN-SUFFIX,corp.example"],
        );
        on.fake_ip_filter = vec!["+corp.example".into(), "*.sso.corp".into()];
        let mut off = group("ai", false, "anytls", &["DOMAIN-SUFFIX,openai.com"]);
        off.fake_ip_filter = vec!["*.unused.example".into()];

        let table = table(&[on, off]);
        let filters = table.active_fake_ip_filter();
        assert_eq!(filters, vec!["+corp.example", "*.sso.corp"]);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let table = table(&[group(
            "global",
            true,
            "anytls",
            &["", "   ", "# comment", "DOMAIN-SUFFIX,example.com"],
        )]);
        assert_eq!(table.group("global").unwrap().rules.len(), 1);
        assert!(table
            .evaluate(&MatchContext::domain("a.example.com"))
            .is_some());
    }

    #[test]
    fn set_default_outbound_keeps_groups() {
        let engine = RuleEngine::new(table(&[group(
            "global",
            true,
            "anytls",
            &["DOMAIN-SUFFIX,example.com"],
        )]));
        engine.set_default_outbound(Some("direct".into()));
        assert_eq!(
            engine
                .evaluate(&MatchContext::domain("x.invalid"))
                .unwrap()
                .outbound,
            "direct"
        );
        assert_eq!(engine.snapshot().groups().len(), 1);
    }

    #[test]
    fn ipv4_and_ipv6_cidr_edges() {
        assert!(IpCidr::parse("0.0.0.0/0")
            .unwrap()
            .contains(Ipv4Addr::new(1, 2, 3, 4).into()));
        assert!(IpCidr::parse("::/0")
            .unwrap()
            .contains(Ipv6Addr::LOCALHOST.into()));
        assert!(!IpCidr::parse("10.0.0.0/8")
            .unwrap()
            .contains(Ipv4Addr::new(11, 0, 0, 1).into()));
    }
}
