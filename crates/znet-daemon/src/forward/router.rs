//! 命名线路、策略组选择和拨号回退。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use znet_core::{NetError, NetResult, Target};
use znet_proxy::urltest::UrlTest;
use znet_transport::{BoxDatagram, BoxStreamConn, Transport};

use super::line::DirectDiagnostics;
use super::{DirectFilter, Line};

/// 一个 `URLTest` 节点组：组名可被规则直接引用，拨号时选当前最快节点。
#[derive(Clone)]
pub struct UrlTestLine {
    /// 参与测速的线路名（与 `LineRouter::lines` 中的 key 对应）。
    pub nodes: Vec<String>,
    /// 缓存 + 探测结果；`run_once` 由 runtime 定时触发。
    pub test: Arc<UrlTest>,
}

#[derive(Clone)]
struct SelectLine {
    nodes: Vec<String>,
    selected: Arc<RwLock<String>>,
}

/// The UDP route selected for a new logical flow.
pub enum UdpDialPlan {
    Direct {
        requested_name: String,
        path_token: u64,
        transport: Arc<dyn Transport>,
    },
    Routed {
        requested_name: String,
    },
}

/// 命名线路表（含 `URLTest` 节点组）。
#[derive(Default, Clone)]
pub struct LineRouter {
    lines: HashMap<String, Line>,
    urltest: HashMap<String, UrlTestLine>,
    select: HashMap<String, SelectLine>,
    default: Option<String>,
}

impl std::fmt::Debug for LineRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineRouter")
            .field("lines", &self.names())
            .field("urltest", &self.urltest.keys().collect::<Vec<_>>())
            .field("default", &self.default)
            .finish()
    }
}

impl LineRouter {
    /// 空表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条线路；同名覆盖（配置热更新语义）。
    pub fn insert(&mut self, name: impl Into<String>, line: Line) -> &mut Self {
        self.lines.insert(name.into(), line);
        self
    }

    /// 登记一个 `URLTest` 节点组。
    pub fn insert_urltest(
        &mut self,
        name: impl Into<String>,
        nodes: Vec<String>,
        test: Arc<UrlTest>,
    ) -> &mut Self {
        self.urltest
            .insert(name.into(), UrlTestLine { nodes, test });
        self
    }

    pub fn insert_select(
        &mut self,
        name: impl Into<String>,
        nodes: Vec<String>,
        selected: impl Into<String>,
    ) -> &mut Self {
        self.select.insert(
            name.into(),
            SelectLine {
                nodes,
                selected: Arc::new(RwLock::new(selected.into())),
            },
        );
        self
    }

    pub fn select_member(&self, group: &str, node: &str) -> NetResult<()> {
        let group = self
            .select
            .get(group)
            .ok_or_else(|| NetError::Config(format!("unknown select group {group:?}")))?;
        if !group.nodes.iter().any(|member| member == node) || !self.lines.contains_key(node) {
            return Err(NetError::Config(format!("unknown select member {node:?}")));
        }
        *group.selected.write().expect("select lock poisoned") = node.to_owned();
        Ok(())
    }

    /// 设置默认线路名。
    pub fn set_default(&mut self, name: impl Into<String>) {
        self.default = Some(name.into());
    }

    /// 已登记的线路名（含 `URLTest` 组，排序后便于断言与展示）。
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.lines.keys().cloned().collect();
        names.extend(self.urltest.keys().cloned());
        names.extend(self.select.keys().cloned());
        names.sort();
        names
    }

    pub fn len(&self) -> usize {
        self.lines.len() + self.urltest.len() + self.select.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.urltest.is_empty() && self.select.is_empty()
    }

    /// 线路 / 组是否存在。
    pub fn contains(&self, name: &str) -> bool {
        self.lines.contains_key(name)
            || self.urltest.contains_key(name)
            || self.select.contains_key(name)
    }

    /// 线路类型（用于把命中线路写进连接记录）。
    pub fn kind_of(&self, name: &str) -> Option<&'static str> {
        self.lines
            .get(name)
            .map(Line::kind)
            .or_else(|| self.urltest.contains_key(name).then_some("urltest"))
            .or_else(|| self.select.contains_key(name).then_some("select"))
    }

    /// `URLTest` 组快照（诊断 / 控制面）。
    pub fn urltest(&self, name: &str) -> Option<&UrlTestLine> {
        self.urltest.get(name)
    }

    /// 把名字解析成**真实可拨号的线路名**。
    ///
    /// - 普通线路：原样返回；
    /// - `URLTest` 组：取缓存里最快且仍可用的节点；全部失败时退回组内第一条
    ///   已登记线路（保证「测速全挂」不会直接断网）。
    pub fn resolve_node(&self, name: &str) -> Option<String> {
        if self.lines.contains_key(name) {
            return Some(name.to_owned());
        }
        if let Some(group) = self.select.get(name) {
            let selected = group.selected.read().expect("select lock poisoned");
            if group.nodes.contains(&selected) && self.lines.contains_key(&*selected) {
                return Some(selected.clone());
            }
            return group
                .nodes
                .iter()
                .find(|node| self.lines.contains_key(*node))
                .cloned();
        }
        let group = self.urltest.get(name)?;
        if let Some(fastest) = group.test.fastest() {
            if group.nodes.iter().any(|node| node == &fastest) && self.lines.contains_key(&fastest)
            {
                return Some(fastest);
            }
        }
        group
            .nodes
            .iter()
            .find(|node| self.lines.contains_key(*node))
            .cloned()
    }

    /// `URLTest` 组的拨号候选顺序：首选节点在前，其余成员依次跟上。
    ///
    /// 首选 = 缓存里的最快可用节点，没有测速结果时退回组内第一条。全部候选
    /// 都失败时调用方保留最后一次错误，避免「测速全挂就彻底断网」。
    pub(super) fn urltest_candidates(&self, group: &UrlTestLine) -> Vec<String> {
        let mut candidates: Vec<String> = Vec::new();
        let registered = |node: &String| self.lines.contains_key(node);

        if let Some(fastest) = group.test.fastest() {
            if group.nodes.contains(&fastest) && registered(&fastest) {
                candidates.push(fastest);
            }
        }
        for node in &group.nodes {
            if !registered(node) || candidates.contains(node) {
                continue;
            }
            candidates.push(node.clone());
        }
        candidates
    }

    pub fn requested_name(&self, name: Option<&str>) -> NetResult<String> {
        match name {
            Some(name) => Ok(name.to_owned()),
            None => self
                .default
                .clone()
                .or_else(|| self.names().into_iter().next())
                .ok_or_else(|| NetError::Config("no line registered".into())),
        }
    }

    pub async fn dial_before(
        &self,
        name: Option<&str>,
        target: &Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<(String, BoxStreamConn)> {
        tokio::time::timeout_at(deadline, self.dial(name, target))
            .await?
            .map_err(io::Error::other)
    }

    /// 按名字或默认线路拨号，返回 `(逻辑线路名, 连接)`。
    ///
    /// 未知线路名直接报错：静默回落到默认出口会把「规则指向了不存在的线路」
    /// 这类配置错误藏起来。`URLTest` 组返回**组名**作为逻辑线路名，
    /// 实际节点只是本次拨号的选择，不改变规则归属。
    pub async fn dial(
        &self,
        name: Option<&str>,
        target: &Target,
    ) -> NetResult<(String, BoxStreamConn)> {
        self.dial_observed(name, target, None)
            .await
            .map(|(line, _, conn)| (line, conn))
    }

    pub(super) async fn dial_observed(
        &self,
        name: Option<&str>,
        target: &Target,
        diagnostics: Option<&DirectDiagnostics>,
    ) -> NetResult<(String, String, BoxStreamConn)> {
        self.dial_filtered(name, target, diagnostics, None).await
    }

    pub(crate) async fn dial_shared(
        &self,
        name: &str,
        target: &Target,
        filter: DirectFilter,
    ) -> NetResult<(String, BoxStreamConn)> {
        self.dial_filtered(Some(name), target, None, Some(filter))
            .await
            .map(|(line, _, conn)| (line, conn))
    }

    async fn dial_filtered(
        &self,
        name: Option<&str>,
        target: &Target,
        diagnostics: Option<&DirectDiagnostics>,
        filter: Option<DirectFilter>,
    ) -> NetResult<(String, String, BoxStreamConn)> {
        let requested = self.requested_name(name)?;
        if let Some(line) = self.lines.get(&requested) {
            let conn = line
                .connect_observed(
                    target,
                    diagnostics.map(|context| (context, requested.as_str())),
                    filter,
                )
                .await?;
            return Ok((requested.clone(), requested, conn));
        }
        if let Some(group) = self.urltest.get(&requested) {
            let candidates = self.urltest_candidates(group);
            if candidates.is_empty() {
                return Err(NetError::Config(format!(
                    "urltest group {requested:?} has no registered member; available: {:?}",
                    self.names()
                )));
            }
            // 首选节点建连失败时换下一个成员，并回报测速组，避免继续把
            // 流量往已经挂掉的节点上送（最多 3 次尝试）。
            let mut last_error = None;
            for node in candidates.iter().take(3) {
                let Some(line) = self.lines.get(node) else {
                    continue;
                };
                match line
                    .connect_observed(
                        target,
                        diagnostics.map(|context| (context, node.as_str())),
                        filter,
                    )
                    .await
                {
                    Ok(conn) => return Ok((requested, node.clone(), conn)),
                    Err(err) => {
                        group.test.report_failure(node);
                        last_error = Some(err);
                    }
                }
            }
            return Err(last_error.unwrap_or_else(|| {
                NetError::Config(format!(
                    "urltest group {requested:?} could not dial any member"
                ))
            }));
        }
        let node = self.resolve_node(&requested).ok_or_else(|| {
            NetError::Config(format!(
                "unknown or empty urltest group {requested:?}; available: {:?}",
                self.names()
            ))
        })?;
        let line = self.lines.get(&node).ok_or_else(|| {
            NetError::Config(format!("urltest node {node:?} is not a registered line"))
        })?;
        let conn = line
            .connect_observed(
                target,
                diagnostics.map(|context| (context, node.as_str())),
                filter,
            )
            .await?;
        Ok((requested, node, conn))
    }

    /// UDP 版本：`URLTest` 组同样选当前最快节点，AnyTLS 走 UoT。
    pub async fn dial_udp(
        &self,
        name: Option<&str>,
        remote: SocketAddr,
    ) -> NetResult<(String, BoxDatagram)> {
        let (name, line) = self.udp_line(name)?;
        Ok((name, line.connect_udp(remote).await?))
    }

    pub fn supports_udp(&self, name: Option<&str>) -> bool {
        self.udp_line(name)
            .is_ok_and(|(_, line)| line.supports_udp())
    }

    pub fn live_path(&self, token: u64) -> bool {
        token == 0 || self.lines.values().any(|line|
            matches!(line,Line::Interface{links,id} if links.get(id).is_ok_and(|p|p.token==token)))
    }
    pub(crate) fn members_support_udp(&self, name: &str) -> bool {
        let nodes = self
            .select
            .get(name)
            .map(|g| &g.nodes)
            .or_else(|| self.urltest.get(name).map(|g| &g.nodes));
        nodes.map_or_else(
            || self.supports_udp(Some(name)),
            |nodes| !nodes.is_empty() && nodes.iter().all(|n| self.supports_udp(Some(n))),
        )
    }

    pub fn path_description(&self, name: &str, default: Option<&str>) -> Option<String> {
        match self.lines.get(name)? {
            Line::Interface { links, id } => links.get(id).ok().map(|p| p.interface.label),
            Line::Direct { .. } => default.map(str::to_owned),
            Line::OverlayDirect { .. } => Some("EasyTier".into()),
            Line::Socks5 { proxy, .. } | Line::Http { proxy, .. } if proxy.is_overlay() => {
                Some("EasyTier".into())
            }
            Line::Socks5 { proxy, .. } | Line::Http { proxy, .. }
                if proxy
                    .as_endpoint()
                    .and_then(|p| p.as_socket_addr())
                    .is_some_and(|a| a.ip().is_loopback()) =>
            {
                Some("loopback".into())
            }
            _ => None,
        }
    }

    pub fn udp_member(&self, requested: &str, selected: &Line) -> String {
        if self.lines.contains_key(requested) {
            return requested.to_string();
        }
        self.lines
            .iter()
            .find(|(_, l)| std::ptr::eq(*l, selected))
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| requested.to_string())
    }

    pub fn plan_udp_dial(&self, name: Option<&str>) -> NetResult<UdpDialPlan> {
        self.plan_udp_dial_with_line(name).map(|(plan, _)| plan)
    }

    /// Also return the selected line so routed callers can dial without reselecting a group.
    pub fn plan_udp_dial_with_line(&self, name: Option<&str>) -> NetResult<(UdpDialPlan, &Line)> {
        let (requested_name, line) = self.udp_line(name)?;
        let plan = match line {
            Line::Interface { links, id } => {
                let path = links.get(id)?;
                UdpDialPlan::Direct {
                    requested_name,
                    transport: path.transport,
                    path_token: path.token,
                }
            }
            Line::Direct { transport, .. } => UdpDialPlan::Direct {
                requested_name,
                path_token: 0,
                transport: Arc::clone(transport),
            },
            _ => UdpDialPlan::Routed { requested_name },
        };
        Ok((plan, line))
    }

    pub async fn dial_udp_target(
        &self,
        name: Option<&str>,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<(String, BoxDatagram)> {
        let (name, line) = self.udp_line(name)?;
        Ok((name, line.connect_udp_target(target, logical_dest).await?))
    }

    pub(crate) fn udp_line(&self, name: Option<&str>) -> NetResult<(String, &Line)> {
        let requested = self.requested_name(name)?;
        let node = self.resolve_node(&requested).ok_or_else(|| {
            NetError::Config(format!(
                "unknown or empty urltest group {requested:?}; available: {:?}",
                self.names()
            ))
        })?;
        let line = self.lines.get(&node).ok_or_else(|| {
            NetError::Config(format!("urltest node {node:?} is not a registered line"))
        })?;
        Ok((requested, line))
    }
}
