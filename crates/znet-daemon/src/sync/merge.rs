use super::packet::{Bundle, Definition, LineRef, Scene};
use super::*;
use crate::config::{OutboundConfig as Out, TransportKind, UrlTestGroupConfig};
use znet_core::{SceneGroup, SceneGroupSource, SceneRuleGroup};
use znet_proxy::rules::{Rule, RuleKind};

/// Choices are local only. A received bundle contains no authority to enable
/// anything, replace existing items, pick a physical interface or set defaults.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Choices {
    pub skip: HashSet<String>,
    pub mapping: BTreeMap<String, String>,
    pub create: BTreeMap<String, String>,
    pub replace: HashSet<String>,
    pub rename: BTreeMap<String, String>,
    pub enable: HashSet<String>,
    pub confirmed_dns: HashSet<String>,
}

pub struct Plan {
    pub candidate: ZnetConfig,
    pub changes: Vec<Value>,
    pub warnings: Vec<String>,
    pub applied: Vec<String>,
    pub mappings: BTreeMap<String, String>,
}

fn static_line(line: &LineRef, name: String) -> Option<Out> {
    Some(match &line.kind {
        Definition::Direct {} => Out::Direct {
            name,
            bind_interface: None,
            no_resolve: false,
        },
        Definition::Socks5 { server } => Out::Socks5 {
            name,
            server: server.to_string(),
            transport: TransportKind::Overlay,
            username: None,
            password: None,
            udp_associate: line.udp,
        },
        Definition::Http { server, tls } => Out::Http {
            name,
            server: server.to_string(),
            transport: TransportKind::Overlay,
            username: None,
            password: None,
            tls: *tls,
        },
        Definition::PeerExit { server } => Out::PeerExit {
            name,
            peer: (*server.ip()).into(),
            port: server.port(),
            username: None,
            password: None,
        },
        _ => return None,
    })
}

fn group_line(
    line: &LineRef,
    name: &str,
    mappings: &BTreeMap<String, String>,
    c: &ZnetConfig,
) -> Option<UrlTestGroupConfig> {
    let Definition::Urltest { members } = &line.kind else {
        return None;
    };
    let mut nodes = Vec::new();
    for id in members {
        let n = mappings.get(id)?;
        let node = c.outbounds.iter().find(|o| o.name() == n)?;
        if matches!(node, Out::DirectInterface { .. }) || nodes.contains(n) {
            return None;
        }
        nodes.push(n.clone());
    }
    serde_json::from_value(json!({"name":name,"nodes":nodes})).ok()
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.trim() == key
        && key.len() <= 256
        && !key.chars().any(char::is_control)
        && !key.starts_with("sub:")
        && key != "__bypass__"
}

fn map_line(
    state: &DaemonState,
    line: &LineRef,
    choices: &Choices,
    plan: &mut Plan,
    rt: &Runtime,
    names: &HashSet<String>,
) -> Result<(String, &'static str), String> {
    let c = &mut plan.candidate;
    if let Some(to) = choices.mapping.get(&line.id) {
        if choices.create.contains_key(&line.id) {
            return Err("请选择映射或另存其中一项".into());
        }
        if !rt.router().contains(to)
            || !names.contains(to)
            || rt.router().resolve_node(to).is_none()
        {
            return Err("本机线路不存在或没有可用成员".into());
        }
        let strict = crate::desktop_links::configured(c).find(|(n, _)| *n == to);
        if line.strict && strict.is_none() {
            return Err("严格线路只能映射到本机指定网卡的直连线路".into());
        }
        if line.udp && !rt.router().members_support_udp(to) {
            return Err("所选线路或成员不支持 UDP".into());
        }
        if let Some((_, id)) = strict {
            if rt.links().get(id).is_err() {
                return Err("指定网卡未就绪，请重新选择".into());
            }
        }
        return Ok((to.clone(), "mapped"));
    }
    let create = choices.create.get(&line.id);
    let to = create.unwrap_or(&line.label);
    if !valid_key(to) {
        return Err("请使用有效的本机线路名称".into());
    }
    let direct = matches!(line.kind, Definition::Direct {});
    if to == "direct" && !direct {
        return Err("内置直连不可被替换".into());
    }
    if let Some(item) = static_line(line, to.clone()) {
        if let Some(old) = c.outbounds.iter().find(|o| o.name() == to) {
            if old == &item
                || (direct
                    && matches!(
                        old,
                        Out::Direct {
                            no_resolve: false,
                            ..
                        }
                    ))
            {
                return Ok((to.clone(), "same"));
            }
            return Err("同名线路配置不同，保留本机。请另存或明确映射，不沿用旧凭据".into());
        }
        if create.is_none() {
            return Err("请选择本机线路或确认新建".into());
        }
        if names.contains(to) || rt.router().contains(to) {
            return Err("已存在同名出口，请另存".into());
        }
        c.outbounds.push(item);
    } else if let Some(g) = group_line(line, to, &plan.mappings, c) {
        if let Some(old) = c.urltest.iter().find(|o| o.name == *to) {
            if old.nodes == g.nodes {
                return Ok((to.clone(), "same"));
            }
            return Err("同名测速组成员不同，保留本机。请另存或明确映射".into());
        }
        if create.is_none() || names.contains(to) || rt.router().contains(to) {
            return Err("请另存测速组或选择已有组".into());
        }
        // URLTest can probe its members even when all imported scenes are off.
        for n in &g.nodes {
            ready(state, rt, c, n, true, line.udp)?;
        }
        c.urltest.push(g);
    } else {
        return Err("需要映射本机出口，或先补齐静态组成员".into());
    }
    Ok((to.clone(), "added"))
}

fn ready(
    state: &DaemonState,
    rt: &Runtime,
    c: &ZnetConfig,
    target: &str,
    needs_dns: bool,
    udp: bool,
) -> Result<(), String> {
    if let Some(g) = c.urltest.iter().find(|g| g.name == target) {
        for n in &g.nodes {
            if !c.outbounds.iter().any(|o| o.name() == n) {
                return Err("测速组成员需要静态线路".into());
            }
            ready(state, rt, c, n, needs_dns, udp)?;
        }
    }
    if let Some(out) = c.outbounds.iter().find(|o| o.name() == target) {
        if let Out::DirectInterface { interface_id, .. } = out {
            let path = rt.links().get(interface_id).map_err(|e| e.to_string())?;
            if needs_dns && path.interface.dns.is_empty() {
                return Err("指定线路缺少域名解析服务".into());
            }
        }
        if udp
            && matches!(
                out,
                Out::Http { .. }
                    | Out::Socks5 {
                        udp_associate: false,
                        ..
                    }
            )
        {
            return Err("组成员不支持 UDP".into());
        }
        if out.is_overlay() {
            if matches!(out, Out::Http { .. }) {
                return Err("共享出口发现仅确认 SOCKS5，HTTP 请在本机单独核对".into());
            }
            let addr = out
                .to_outbound()
                .ok()
                .and_then(|o| o.server())
                .and_then(|e| e.as_overlay_addr())
                .or_else(|| match out {
                    Out::PeerExit { peer, port, .. } => {
                        Some(std::net::SocketAddr::new(*peer, *port))
                    }
                    Out::Http { server, .. } | Out::Socks5 { server, .. } => server.parse().ok(),
                    _ => None,
                })
                .ok_or("无法确认对端服务地址")?;
            if !state.sync_exit_ready(addr, udp) {
                return Err("需先核对对端授权、共享端口与 UDP 能力，再重新比较".into());
            }
        }
    }
    Ok(())
}

// A local runtime rule can be valid without being portable (for example,
// a DNS service label with underscores). Keep the same slots as the undo
// journal, and do not activate or redirect the retained rules implicitly.
fn local_match(raw: &str) -> bool {
    let text = raw.trim();
    !text.is_empty()
        && !text.starts_with('#')
        && !text.starts_with("//")
        && !matches!(packet::rule(raw), Ok(Some(_)))
}

fn merge_rules(old: &[String], incoming: &[String]) -> Vec<String> {
    let mut next = incoming.iter();
    let mut result = Vec::new();
    for raw in old {
        let Ok(Some(portable)) = packet::rule(raw) else {
            result.push(raw.clone());
            continue;
        };
        if let Some(rule) = next.next() {
            if packet::rule(rule).ok().flatten().as_ref() == Some(&portable) {
                result.push(raw.clone());
            } else {
                result.push(rule.clone());
            }
        }
    }
    result.extend(next.cloned());
    result
}

struct Context<'a> {
    state: &'a DaemonState,
    rt: &'a Runtime,
    choices: &'a Choices,
    packet: &'a Bundle,
}

impl Context<'_> {
    fn scene(
        &self,
        plan: &Plan,
        source: &Scene,
        key: &str,
        id: &str,
        existing: Option<&SceneRuleGroup>,
    ) -> Result<SceneRuleGroup, String> {
        if !valid_key(id) || id.contains('/') {
            return Err("场景标识不合法".into());
        }
        if source.rules.is_empty() {
            return Err("没有可移植的规则，保留本机".into());
        }
        let to = plan.mappings.get(&source.line).ok_or("缺少本机线路映射")?;
        if let Some(local) = existing {
            if self.choices.enable.contains(key)
                && !local.enabled
                && local.rules.iter().any(|r| local_match(r))
            {
                return Err("启用会影响仅保留在本机的规则，请另存为新场景".into());
            }
            if local.outbound != *to && local.rules.iter().any(|r| local_match(r)) {
                return Err("更改出口会使保留的本机规则改道，请另存为新场景".into());
            }
        }
        let mut result = existing
            .cloned()
            .unwrap_or_else(|| SceneRuleGroup::new(id, &source.name, to));
        result.name = source.name.clone();
        result.outbound = to.clone();
        result.rules = merge_rules(&result.rules, &source.rules);
        if self.choices.enable.contains(key) {
            result.enabled = true;
        }
        Ok(result)
    }

    fn check_activation(
        &self,
        plan: &Plan,
        source: &Scene,
        key: &str,
        result: &SceneRuleGroup,
    ) -> Result<(), String> {
        if source.local_dns && !self.choices.confirmed_dns.contains(key) {
            return Err("来源依赖本机 DNS 例外，请先在本机核对解析策略".into());
        }
        let dns = result
            .rules
            .iter()
            .any(|s| Rule::parse(s).is_ok_and(|r| r.kind() != RuleKind::IpCidr));
        let udp = self
            .packet
            .lines
            .iter()
            .any(|l| l.id == source.line && l.udp);
        ready(
            self.state,
            self.rt,
            &plan.candidate,
            &result.outbound,
            dns,
            udp,
        )
    }

    fn scene_item(&self, plan: &mut Plan, s: &Scene, key: &str) -> Result<&'static str, String> {
        let id = self.choices.rename.get(key).unwrap_or(&s.id);
        let index = plan.candidate.scenes.iter().position(|o| &o.id == id);
        if index.is_some() && id != &s.id {
            return Err("另存名称已存在".into());
        }
        let old = index.map(|i| &plan.candidate.scenes[i]);
        let item = self.scene(plan, s, key, id, old)?;
        if old == Some(&item) {
            return Ok("same");
        }
        if item.enabled {
            self.check_activation(plan, s, key, &item)?;
        }
        if let Some(i) = index {
            if !self.choices.replace.contains(key) {
                return Ok("kept");
            }
            plan.candidate.scenes[i] = item;
            Ok("updated")
        } else {
            plan.candidate.scenes.push(item);
            Ok("added")
        }
    }
    fn group_item(
        &self,
        plan: &mut Plan,
        g: &packet::Group,
        key: &str,
    ) -> Result<&'static str, String> {
        let id = self.choices.rename.get(key).unwrap_or(&g.id);
        if !valid_key(id) || id.contains('/') {
            return Err("分组标识不合法".into());
        }
        let index = plan.candidate.scene_groups.iter().position(|o| &o.id == id);
        let old = index.map(|i| &plan.candidate.scene_groups[i]);
        if old.is_some_and(|o| o.is_subscription()) || (index.is_some() && id != &g.id) {
            return Err("不能覆盖托管组或另存到已有组".into());
        }
        let mut new = old.cloned().unwrap_or_else(|| SceneGroup {
            id: id.clone(),
            name: g.name.clone(),
            enabled: false,
            source: SceneGroupSource::Manual,
            scenes: vec![],
            skipped_rule_count: 0,
        });
        new.name = g.name.clone();
        if self.choices.enable.contains(key) {
            if !new.enabled
                && new.scenes.iter().any(|s| {
                    s.enabled
                        && (!g.scenes.iter().any(|i| i.id == s.id)
                            || s.rules.iter().any(|rule| local_match(rule)))
                })
            {
                return Err("启用分组会使未选择的本机场景或保留的本机规则生效，请另存".into());
            }
            new.enabled = true;
        }
        for s in &g.scenes {
            let pos = new.scenes.iter().position(|item| item.id == s.id);
            let existing = pos.map(|i| &new.scenes[i]);
            let item = self.scene(plan, s, key, &s.id, existing)?;
            // The parent's switch can activate an unchanged child.
            if new.enabled
                && item.enabled
                && (old.is_none_or(|group| !group.enabled) || existing != Some(&item))
            {
                self.check_activation(plan, s, key, &item)?;
            }
            if let Some(i) = pos {
                new.scenes[i] = item;
            } else {
                new.scenes.push(item);
            }
        }
        if old == Some(&new) {
            return Ok("same");
        }
        if let Some(i) = index {
            if !self.choices.replace.contains(key) {
                return Ok("kept");
            }
            plan.candidate.scene_groups[i] = new;
            Ok("updated")
        } else {
            let index = plan
                .candidate
                .scene_groups
                .iter()
                .position(|o| o.is_subscription())
                .unwrap_or(plan.candidate.scene_groups.len());
            plan.candidate.scene_groups.insert(index, new);
            Ok("added")
        }
    }
}

impl Plan {
    fn change(&mut self, key: String, result: Result<&'static str, String>) {
        if matches!(result, Ok("added" | "updated")) {
            self.applied.push(key.clone());
        }
        let value = match result {
            Ok(status) => json!({"key":key,"status":status}),
            Err(reason) => json!({"key":key,"status":"blocked","reason":reason}),
        };
        self.changes.push(value);
    }
}

pub fn build(
    state: &DaemonState,
    rt: &Runtime,
    base: &ZnetConfig,
    packet: &Bundle,
    choices: &Choices,
) -> NetResult<Plan> {
    let mut plan = Plan {
        candidate: base.clone(),
        changes: vec![],
        warnings: vec![],
        applied: vec![],
        mappings: BTreeMap::new(),
    };
    let ctx = Context {
        state,
        rt,
        choices,
        packet,
    };
    // all_node_names reads subscription caches from disk. Keep one catalog
    // for the bundle and reserve each newly accepted name as we go.
    let mut names: HashSet<_> = base.all_node_names().into_iter().collect();
    for group in [false, true] {
        for l in packet
            .lines
            .iter()
            .filter(|l| matches!(l.kind, Definition::Urltest { .. }) == group)
        {
            let key = format!("line:{}", l.id);
            let result = if choices.skip.contains(&key) {
                Ok("skipped")
            } else {
                map_line(state, l, choices, &mut plan, rt, &names).map(|(name, status)| {
                    names.insert(name.clone());
                    plan.mappings.insert(l.id.clone(), name);
                    status
                })
            };
            plan.change(key, result);
        }
    }
    for s in &packet.scenes {
        let key = format!("scene:{}", s.id);
        let result = if choices.skip.contains(&key) {
            Ok("skipped")
        } else {
            ctx.scene_item(&mut plan, s, &key)
        };
        plan.change(key, result);
    }
    for g in &packet.groups {
        let key = format!("group:{}", g.id);
        let result = if choices.skip.contains(&key) {
            Ok("skipped")
        } else {
            ctx.group_item(&mut plan, g, &key)
        };
        plan.change(key, result);
    }
    if plan.candidate.default_exit() != base.default_exit() {
        return Err(bad("本次同步不能修改默认出口"));
    }
    if plan.mappings.values().any(|n| n.starts_with("sub:")) {
        plan.warnings
            .push("订阅后续刷新可能移除节点或更换成员，需重新核对实际出口".into());
    }
    Ok(plan)
}
