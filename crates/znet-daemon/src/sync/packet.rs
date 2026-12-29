//! Version 2 is an allowlist. No private configuration, credentials, device
//! identifiers or executable rule kinds can be represented by the wire format.
use super::*;
use crate::config::{OutboundConfig as Out, TransportKind};
use std::{collections::HashMap, net::SocketAddrV4};
use znet_core::{SceneRuleGroup, ServerAddr};
use znet_proxy::rules::{MatchContext, Rule, RuleKind};
use znet_stack::dns::FilterPattern;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub version: u8,
    pub lines: Vec<LineRef>,
    pub scenes: Vec<Scene>,
    pub groups: Vec<Group>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scene {
    pub id: String,
    pub name: String,
    pub line: String,
    pub rules: Vec<String>,
    #[serde(default)]
    pub excluded_process: usize,
    #[serde(default)]
    pub local_dns: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub scenes: Vec<Scene>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineRef {
    pub id: String,
    pub label: String,
    pub udp: bool,
    pub strict: bool,
    pub kind: Definition,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Definition {
    // A tagged unit variant would silently accept arbitrary extra fields.
    Direct {},
    Socks5 { server: SocketAddrV4 },
    Http { server: SocketAddrV4, tls: bool },
    PeerExit { server: SocketAddrV4 },
    Urltest { members: Vec<String> },
    Mapping { reason: Reason },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    Local,
    Credentials,
    NetworkInterface,
    Subscription,
    NotSelected,
    NoResolve,
    Group,
}

pub(super) fn rule(raw: &str) -> NetResult<Option<String>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') || raw.starts_with("//") {
        return Ok(None);
    }
    if raw.len() > 1024 || raw.chars().any(char::is_control) {
        return Err(bad("规则过长或包含控制字符"));
    }
    if raw
        .split(',')
        .next()
        .is_some_and(|v| v.trim().to_ascii_uppercase().starts_with("PROCESS-"))
    {
        return Ok(None);
    }
    let parsed = Rule::parse(raw).map_err(|_| bad("仅支持域名和 IP 网段规则"))?;
    let value = parsed.value();
    match parsed.kind() {
        RuleKind::IpCidr => {
            value
                .parse::<ipnet::IpNet>()
                .map_err(|_| bad("网段格式不正确"))?;
        }
        RuleKind::Domain | RuleKind::DomainSuffix if !ServerAddr::valid_domain(value) => {
            return Err(bad("域名格式不正确"))
        }
        RuleKind::DomainKeyword
            if value
                .chars()
                .any(|c| c.is_whitespace() || "@/:?#".contains(c)) =>
        {
            return Err(bad("域名关键词无效"))
        }
        RuleKind::ProcessName | RuleKind::ProcessPathRegex => return Ok(None),
        _ => {}
    }
    Ok(Some(format!(
        "{},{}{}",
        parsed.kind().as_str(),
        value,
        if parsed.no_resolve() {
            ",no-resolve"
        } else {
            ""
        }
    )))
}

fn label(text: &str) -> NetResult<()> {
    if text.is_empty()
        || text.len() > 256
        || text.trim() != text
        || text.chars().any(char::is_control)
        || text.contains("://")
    {
        return Err(bad("同步名称无效或包含地址"));
    }
    Ok(())
}

fn check_scene(
    s: &Scene,
    lines: &HashMap<&str, &LineRef>,
    seen: &mut HashSet<String>,
) -> NetResult<()> {
    label(&s.id)?;
    label(&s.name)?;
    if s.id.contains('/')
        || s.id == "__bypass__"
        || s.id.starts_with("sub:")
        || !seen.insert(s.id.clone())
        || !lines.contains_key(s.line.as_str())
    {
        return Err(bad("场景标识冲突或缺少线路引用"));
    }
    if s.rules.len() > 20000 || s.rules.iter().any(|r| !matches!(rule(r), Ok(Some(_)))) {
        return Err(bad("场景包含不可移植的规则"));
    }
    Ok(())
}

impl Bundle {
    pub fn validate(&self) -> NetResult<()> {
        if self.version != 2
            || self.lines.len() > 1024
            || self.scenes.len() + self.groups.len() > 4096
            || serde_json::to_vec(self)
                .map_err(|_| bad("同步包无效"))?
                .len()
                > MAX_PACKET
        {
            return Err(bad("不支持的同步版本或包过大，请缩小分享范围"));
        }
        let mut lines = HashMap::new();
        for line in &self.lines {
            label(&line.label)?;
            if line.id.len() > 32
                || !line.id.starts_with('r')
                || line.id.len() < 2
                || !line.id[1..].bytes().all(|c| c.is_ascii_digit())
                || lines.insert(line.id.as_str(), line).is_some()
            {
                return Err(bad("重复或非法的同步引用"));
            }
            if line.strict && !matches!(line.kind, Definition::Mapping { .. }) {
                return Err(bad("严格绑定必须在本机指定"));
            }
            match &line.kind {
                Definition::Socks5 { server }
                | Definition::Http { server, .. }
                | Definition::PeerExit { server } => {
                    if server.port() == 0
                        || server.ip().is_loopback()
                        || server.ip().is_unspecified()
                        || server.ip().is_multicast()
                        || server.ip().is_broadcast()
                        || znet_stack::dns::is_fake_ip((*server.ip()).into())
                        || (line.udp && matches!(line.kind, Definition::Http { .. }))
                    {
                        return Err(bad("组网端点不是有效的虚拟 IPv4 服务"));
                    }
                }
                Definition::Urltest { members } if members.is_empty() || members.len() > 256 => {
                    return Err(bad("测速组成员数无效"))
                }
                _ => {}
            }
        }
        for line in &self.lines {
            if let Definition::Urltest { members } = &line.kind {
                let mut seen = HashSet::new();
                for m in members {
                    let child = lines.get(m.as_str()).ok_or_else(|| bad("测速组缺少成员"))?;
                    if !seen.insert(m)
                        || child.strict
                        || matches!(child.kind, Definition::Urltest { .. })
                    {
                        return Err(bad("测速组存在重复、嵌套或严格绑定成员"));
                    }
                }
            }
        }
        let mut ids = HashSet::new();
        for s in &self.scenes {
            check_scene(s, &lines, &mut ids)?;
        }
        let mut groups = HashSet::new();
        for group in &self.groups {
            label(&group.id)?;
            label(&group.name)?;
            if group.id.contains('/')
                || group.id.starts_with("sub:")
                || !groups.insert(group.id.clone())
                || group.scenes.is_empty()
            {
                return Err(bad("分组标识无效或重复"));
            }
            let mut children = HashSet::new();
            for s in &group.scenes {
                check_scene(s, &lines, &mut children)?;
            }
        }
        Ok(())
    }
}

pub fn items(c: &ZnetConfig) -> Vec<Value> {
    let mut rows = Vec::new();
    for s in &c.scenes {
        rows.push(json!({"key":format!("scene:{}",s.id),"name":s.name,"count":s.rules.len()}));
    }
    for g in c.scene_groups.iter().filter(|g| !g.is_subscription()) {
        rows.push(json!({"key":format!("group:{}",g.id),"name":g.name,"count":g.scenes.len()}));
    }
    for o in &c.outbounds {
        rows.push(json!({"key":format!("line:{}",o.name()),"name":o.name(),"kind":o.kind()}));
    }
    for g in &c.urltest {
        rows.push(json!({"key":format!("line:{}",g.name),"name":g.name,"kind":"urltest"}));
    }
    rows
}

fn definition(o: &Out) -> Definition {
    use Definition::*;
    let local = Mapping {
        reason: Reason::Local,
    };
    match o {
        Out::DirectInterface { .. } => Mapping {
            reason: Reason::NetworkInterface,
        },
        Out::Direct {
            no_resolve: true, ..
        } => Mapping {
            reason: Reason::NoResolve,
        },
        Out::Direct { .. } => Direct {},
        Out::Socks5 {
            username: None,
            password: None,
            server,
            transport: TransportKind::Overlay,
            ..
        } => server
            .parse()
            .map(|server| Socks5 { server })
            .unwrap_or(local),
        Out::Http {
            username: None,
            password: None,
            server,
            transport: TransportKind::Overlay,
            tls,
            ..
        } => server
            .parse()
            .map(|server| Http { server, tls: *tls })
            .unwrap_or(local),
        Out::PeerExit {
            username: None,
            password: None,
            peer: std::net::IpAddr::V4(ip),
            port,
            ..
        } => PeerExit {
            server: SocketAddrV4::new(*ip, *port),
        },
        Out::Socks5 {
            transport: TransportKind::Direct,
            ..
        }
        | Out::Http {
            transport: TransportKind::Direct,
            ..
        } => local,
        _ => Mapping {
            reason: Reason::Credentials,
        },
    }
}

struct Exporter<'a> {
    cfg: &'a ZnetConfig,
    filters: Vec<FilterPattern>,
    filter_checks_left: usize,
    runtime: Option<&'a Runtime>,
    selected: &'a HashSet<String>,
    lines: Vec<LineRef>,
    names: HashMap<String, String>,
}

impl Exporter<'_> {
    fn reference(&mut self, name: &str) -> NetResult<String> {
        if let Some(id) = self.names.get(name) {
            return Ok(id.clone());
        }
        let id = format!("r{}", self.names.len() + 1);
        self.names.insert(name.to_owned(), id.clone());
        let explicit = self.selected.contains(&format!("line:{name}"));
        let source = self.cfg.outbounds.iter().find(|o| o.name() == name);
        let strict = matches!(source, Some(Out::DirectInterface { .. }));
        let mut label = name.to_owned();
        let mut udp = self
            .runtime
            .is_some_and(|r| r.router().supports_udp(Some(name)));
        let kind = if let Some(o) = source {
            if self.runtime.is_none() {
                udp = !matches!(
                    o,
                    Out::Http { .. }
                        | Out::Socks5 {
                            udp_associate: false,
                            ..
                        }
                );
            }
            if explicit || strict || (name == "direct" && matches!(o, Out::Direct { .. })) {
                definition(o)
            } else {
                Definition::Mapping {
                    reason: Reason::NotSelected,
                }
            }
        } else if let Some(g) = self.cfg.urltest.iter().find(|g| g.name == name) {
            if explicit {
                let nodes = g.nodes.clone();
                if nodes
                    .iter()
                    .any(|n| !self.cfg.outbounds.iter().any(|o| o.name() == n))
                {
                    return Err(bad("测速组只能引用静态线路"));
                }
                let members = nodes
                    .iter()
                    .map(|n| self.reference(n))
                    .collect::<NetResult<Vec<_>>>()?;
                udp = members
                    .iter()
                    .all(|id| self.lines.iter().any(|l| l.id == *id && l.udp));
                Definition::Urltest { members }
            } else {
                Definition::Mapping {
                    reason: Reason::Group,
                }
            }
        } else {
            if name.starts_with("sub:") {
                label = format!("订阅线路 {}", id);
            }
            Definition::Mapping {
                reason: Reason::Subscription,
            }
        };
        self.lines.push(LineRef {
            id: id.clone(),
            label,
            strict,
            udp,
            kind,
        });
        Ok(id)
    }
    // Fake-IP exceptions on any enabled scene also apply to the selected
    // scene. Only the need for confirmation may cross the device boundary.
    fn needs_local_dns(&mut self, rules: &[String]) -> bool {
        if self.cfg.dns.enabled && self.filters.is_empty() {
            return false;
        }
        for rule in rules.iter().filter_map(|raw| Rule::parse(raw).ok()) {
            if rule.kind() == RuleKind::IpCidr {
                continue;
            }
            // A v1 file can supply both lists. Bound comparisons for the whole
            // export, asking for confirmation if we cannot rule out overlap.
            if !self.cfg.dns.enabled || self.filter_checks_left < self.filters.len() {
                return true;
            }
            self.filter_checks_left -= self.filters.len();
            if self.filters.iter().any(|filter| {
                if filter.matches(rule.value()) {
                    return true;
                }
                if rule.kind() == RuleKind::Domain {
                    return false;
                }
                let pattern = match filter {
                    FilterPattern::Exact(name) => name,
                    // A keyword may occur in any subdomain or wildcard.
                    _ if rule.kind() == RuleKind::DomainKeyword => return true,
                    FilterPattern::Suffix(name) => name,
                    FilterPattern::Glob(name) => {
                        // e.g. git.*.example can match a host below corp.example.
                        let tail = name.rsplit(['*', '?']).next().unwrap_or_default();
                        if rule.value().ends_with(tail) {
                            return true;
                        }
                        name
                    }
                };
                rule.matches(&MatchContext::domain(pattern))
            }) {
                return true;
            }
        }
        false
    }

    fn scene(&mut self, s: &SceneRuleGroup) -> NetResult<Scene> {
        let mut rules = Vec::new();
        let mut excluded_process = 0;
        for raw in &s.rules {
            if let Some(portable) = rule(raw)? {
                rules.push(portable);
            } else if raw.trim().to_ascii_uppercase().starts_with("PROCESS-") {
                excluded_process += 1;
            }
        }
        let local_dns = !s.fake_ip_filter.is_empty() || self.needs_local_dns(&rules);
        Ok(Scene {
            id: s.id.clone(),
            name: s.name.clone(),
            line: self.reference(&s.outbound)?,
            rules,
            excluded_process,
            local_dns,
        })
    }
}

fn export_from(
    c: &ZnetConfig,
    rt: Option<&Runtime>,
    selected: &HashSet<String>,
) -> NetResult<Bundle> {
    let keys: HashSet<_> = items(c)
        .into_iter()
        .filter_map(|v| v["key"].as_str().map(str::to_owned))
        .collect();
    if selected.is_empty() || !selected.is_subset(&keys) {
        return Err(bad("请选择仍然存在的手工场景、分组或线路"));
    }
    let active = c
        .scenes
        .iter()
        .chain(c.scene_groups.iter().flat_map(|g| g.effective_scenes()))
        .filter(|s| s.enabled)
        .flat_map(|s| &s.fake_ip_filter);
    let filters = c
        .dns
        .fake_ip_filter
        .iter()
        .chain(active)
        .filter_map(|s| FilterPattern::parse(s))
        .collect();
    let mut ex = Exporter {
        cfg: c,
        filters,
        filter_checks_left: 1_000_000,
        runtime: rt,
        selected,
        lines: vec![],
        names: HashMap::new(),
    };
    let mut scenes = vec![];
    let mut groups = vec![];
    for s in &c.scenes {
        if selected.contains(&format!("scene:{}", s.id)) {
            scenes.push(ex.scene(s)?);
        }
    }
    for g in c.scene_groups.iter().filter(|g| !g.is_subscription()) {
        if selected.contains(&format!("group:{}", g.id)) {
            let children = g
                .scenes
                .iter()
                .map(|s| ex.scene(s))
                .collect::<NetResult<Vec<_>>>()?;
            groups.push(Group {
                id: g.id.clone(),
                name: g.name.clone(),
                scenes: children,
            });
        }
    }
    for name in c
        .outbounds
        .iter()
        .map(Out::name)
        .chain(c.urltest.iter().map(|g| g.name.as_str()))
    {
        if selected.contains(&format!("line:{name}")) {
            ex.reference(name)?;
        }
    }
    let bundle = Bundle {
        version: 2,
        lines: ex.lines,
        scenes,
        groups,
    };
    bundle.validate()?;
    Ok(bundle)
}

pub fn export(rt: &Runtime, selected: &HashSet<String>) -> NetResult<Bundle> {
    export_from(rt.config(), Some(rt), selected)
}

pub fn decode(rt: &Runtime, data: &Value) -> NetResult<(Bundle, bool)> {
    if data.get("version").and_then(Value::as_u64) == Some(1) {
        let old: crate::snapshot::ConfigSnapshot =
            serde_json::from_value(data.clone()).map_err(|_| bad("无法读取旧快照"))?;
        let mut safe = rt.config().clone();
        // v1 carries private filters. Use them only to flag dependencies,
        // never as settings to import or to return in the v2 response.
        safe.dns.fake_ip_filter = old.fake_ip_filter;
        safe.dns.enabled = true;
        safe.outbounds = old.outbounds;
        safe.urltest = old.urltest;
        safe.scenes = old.scenes;
        safe.scene_groups = old.scene_groups;
        let all = items(&safe)
            .into_iter()
            .filter_map(|v| v["key"].as_str().map(str::to_owned))
            .collect();
        Ok((export_from(&safe, None, &all)?, true))
    } else {
        let bundle: Bundle = serde_json::from_value(data.clone())
            .map_err(|_| bad("无法读取 v2 包，请检查版本和字段"))?;
        bundle.validate()?;
        Ok((bundle, false))
    }
}
