//! Local two-phase configuration import. Only a server-held candidate can be
//! committed. No remote command has access to the local mutation interface.
mod grant;
mod journal;
mod merge;
mod packet;

use crate::{
    config::{ConfigFileLock, ZnetConfig},
    runtime::Runtime,
    state::DaemonState,
};
use journal::{Commit, Journal, Reverse};
pub use merge::Choices;
pub use packet::Bundle;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use znet_core::{NetError, NetResult};

/// Resolve the previous commit against the actual TOML before later writes.
pub fn reconcile(path: &Path) -> NetResult<()> {
    Journal::reconcile(path)
}

pub(crate) const CONFIRM: &str = r#"{"cmd":"sync-confirm","version":2}"#;
const MAX_PACKET: usize = 4 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(300);
fn bad(s: &str) -> NetError {
    NetError::Config(s.to_owned())
}
fn stale() -> NetError {
    bad("配置、映射或网络已变化，请重新比较")
}
fn hash_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn fingerprint(data: &impl Serialize) -> NetResult<String> {
    Ok(hash_bytes(
        &serde_json::to_vec(data).map_err(|_| bad("无法核对数据版本"))?,
    ))
}

#[derive(Default)]
pub(crate) struct Control {
    preview: Mutex<Option<Preview>>,
    grant: Mutex<Option<grant::Grant>>,
    network: std::sync::atomic::AtomicU64,
    exits: Mutex<HashMap<IpAddr, ExitEvidence>>,
    last_noop: Mutex<Option<String>>,
}

struct ExitEvidence {
    session: (u64, u64),
    peer: u64,
    time: Instant,
    created: SystemTime,
    ports: Vec<(u16, bool)>,
}

impl ExitEvidence {
    fn fresh(&self) -> bool {
        let limit = Duration::from_secs(30);
        self.time.elapsed() < limit && self.created.elapsed().is_ok_and(|age| age < limit)
    }
}

#[derive(PartialEq)]
struct Stamp {
    takeover_active: bool,
    epoch: u64,
    network: u64,
    overlay: u64,
    links: u64,
    config: String,
    disk: String,
    caches: BTreeMap<String, String>,
}

struct Preview {
    id: String,
    time: Instant,
    created: SystemTime,
    stamp: Stamp,
    source: Option<(Bundle, Choices)>,
    candidate: String,
    undo_id: Option<String>,
}

fn disk_stamp(
    state: &DaemonState,
    rt: &Runtime,
    c: &ZnetConfig,
    path: &Path,
) -> NetResult<(Stamp, Vec<u8>)> {
    let raw = std::fs::read(path)?;
    let disk = ZnetConfig::load(path)?;
    if disk != *c || raw != std::fs::read(path)? || state.exit() != c.default_exit() {
        return Err(bad("后台运行配置与磁盘不一致，请重新加载后比较"));
    }
    let mut caches = BTreeMap::new();
    for sub in &c.subscriptions {
        let path = c.subscription_cache_dir().join(format!("{}.json", sub.id));
        match std::fs::read(&path) {
            Ok(bytes) => {
                caches.insert(sub.id.clone(), hash_bytes(&bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok((
        Stamp {
            takeover_active: state.takeover_active(),
            epoch: state.epoch(),
            network: state
                .sync
                .network
                .load(std::sync::atomic::Ordering::Acquire),
            overlay: state.overlay_session(),
            links: rt.links().revision(),
            config: fingerprint(c)?,
            disk: hash_bytes(&raw),
            caches,
        },
        raw,
    ))
}

fn public_changes(
    old: &Runtime,
    new: &Runtime,
    plan: &mut merge::Plan,
    takeover_active: bool,
) -> Value {
    let before = old.rules().snapshot();
    let after = new.rules().snapshot();
    let rebuild =
        takeover_active && crate::desktop_links::gateway_plan_changed(old.config(), new.config());
    let lines_changed = old.config().outbounds != new.config().outbounds
        || old.config().urltest != new.config().urltest;
    let mut seen = HashMap::new();
    let mut order = Vec::new();
    let filters = before.active_fake_ip_filter() != after.active_fake_ip_filter();
    for (i, group) in after.groups().iter().enumerate() {
        let changed = before.group(&group.id).is_none_or(|old| {
            old.outbound != group.outbound
                || old.enabled != group.enabled
                || old
                    .rules
                    .iter()
                    .map(|r| r.raw())
                    .ne(group.rules.iter().map(|r| r.raw()))
        });
        if changed {
            order.push(json!({"position":i+1,"scene":group.id,"outbound":group.outbound,"enabled":group.enabled,
                "interface":new.router().path_description(&group.outbound,None)}));
        }
        if !group.enabled {
            continue;
        }
        for rule in &group.rules {
            if let Ok(Some(canonical)) = packet::rule(rule.raw()) {
                if let Some((id, was_changed)) = seen.get(&canonical) {
                    if (changed || *was_changed) && plan.warnings.len() < 20 {
                        plan.warnings.push(format!(
                            "{} 的 {} 已被前面的 {} 匹配",
                            group.id, canonical, id
                        ));
                    }
                } else {
                    seen.insert(canonical, (group.id.clone(), changed));
                }
            }
        }
    }
    if rebuild {
        plan.warnings
            .push("指定网卡的私网规则改变了系统旁路，需要重建接管并断开现有连接".into());
    } else if lines_changed {
        plan.warnings
            .push("静态线路或测速组变化会断开现有连接".into());
    }
    if filters {
        plan.warnings
            .push("本机生效的 DNS 例外将变化，请核对解析路径".into());
    }
    json!({"scope":if rebuild || lines_changed{"all"}else if plan.applied.is_empty(){"none"}else{"scenes"},
        "order":order,"dns_changed":filters,"changes":plan.changes,"warnings":plan.warnings,
        "applied":plan.applied,"mappings":plan.mappings})
}

impl DaemonState {
    fn sync_path(&self) -> NetResult<&Path> {
        self.config_path
            .as_deref()
            .ok_or_else(|| bad("本机配置路径不可用"))
    }

    fn sync_runtime(&self) -> NetResult<Arc<Runtime>> {
        self.runtime().ok_or_else(|| bad("后台运行配置不可用"))
    }

    pub(crate) fn unique_sync_peer(&self, ip: IpAddr) -> Option<u64> {
        if !self.remote_peer_online(ip) {
            return None;
        }
        let peers = self.peers();
        let mut matches = peers.iter().filter(|p| p.vip == Some(ip));
        let id = matches.next()?.peer_id;
        (id != 0
            && matches.next().is_none()
            && peers.iter().filter(|p| p.peer_id == id).count() == 1)
            .then_some(id)
    }

    pub(crate) fn sync_session(&self) -> (u64, u64) {
        (
            self.overlay_session(),
            self.sync.network.load(std::sync::atomic::Ordering::Acquire),
        )
    }
    pub(crate) fn remember_sync_exits(
        &self,
        ip: IpAddr,
        peer: u64,
        session: (u64, u64),
        exits: &[crate::exit_server::DiscoveredPeerExit],
    ) {
        if self.sync_session() != session || self.unique_sync_peer(ip) != Some(peer) {
            return;
        }
        let mut records = self.sync.exits.lock().unwrap();
        records.retain(|_, v| v.fresh());
        records.insert(
            ip,
            ExitEvidence {
                session,
                peer,
                time: Instant::now(),
                created: SystemTime::now(),
                ports: exits
                    .iter()
                    .filter(|e| !e.auth_required)
                    .map(|e| (e.port, e.udp))
                    .collect(),
            },
        );
    }
    fn sync_exit_ready(&self, addr: SocketAddr, udp: bool) -> bool {
        let session = self.sync_session();
        let peer = self.unique_sync_peer(addr.ip());
        self.sync
            .exits
            .lock()
            .unwrap()
            .get(&addr.ip())
            .is_some_and(|e| {
                e.session == session
                    && Some(e.peer) == peer
                    && e.fresh()
                    && e.ports
                        .iter()
                        .any(|(p, u)| *p == addr.port() && (!udp || *u))
            })
    }

    pub fn sync_catalog(&self) -> NetResult<Value> {
        let _guard = self.mutation.lock().unwrap();
        let rt = self.sync_runtime()?;
        let journal = Journal::load(self.sync_path()?)?;
        let mut available=rt.config().all_node_names().into_iter().filter(|n|rt.router().contains(n)).map(|n|{
            let binding=crate::desktop_links::configured(rt.config()).find(|(name,_)|*name==n);
            json!({"name":n,"udp":rt.router().members_support_udp(&n),"strict":binding.is_some(),
                "interface":rt.router().path_description(&n,None),"ready":rt.router().resolve_node(&n).is_some()&&binding.is_none_or(|(_,id)|rt.links().get(id).is_ok())})
        }).collect::<Vec<_>>();
        available.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        let exits = self
            .peers()
            .into_iter()
            .filter_map(|peer| {
                let vip = peer.vip?;
                (self.unique_sync_peer(vip) == Some(peer.peer_id))
                    .then_some(json!({"vip":vip,"name":peer.hostname}))
            })
            .collect::<Vec<_>>();
        Ok(
            json!({"version":2,"items":packet::items(rt.config()),"targets":available,"exit_peers":exits,
            "peers":self.sync_sources(),"session":(self.instance_id.as_str(),self.sync_session()),"grant":self.current_grant(), "network":rt.config().network.network_name,
            "undo_id":journal.last.filter(|c|!c.undo).map(|op|op.id)}),
        )
    }

    pub fn sync_export(&self, selection: &HashSet<String>) -> NetResult<Value> {
        let rt = self.sync_runtime()?;
        Ok(json!(packet::export(&rt, selection)?))
    }

    fn calculate(
        &self,
        rt: &Runtime,
        base: &ZnetConfig,
        source: Option<&(Bundle, Choices)>,
        undo: Option<&str>,
        journal: &Journal,
    ) -> NetResult<merge::Plan> {
        if let Some((data, choices)) = source {
            merge::build(self, rt, base, data, choices)
        } else {
            let prior = journal
                .last
                .as_ref()
                .filter(|p| !p.undo && Some(p.id.as_str()) == undo)
                .ok_or_else(|| bad("没有匹配的可撤销同步"))?;
            let candidate = prior.reverse.apply(base, rt)?;
            Ok(merge::Plan {
                candidate,
                applied: prior.applied.clone(),
                mappings: Default::default(),
                changes: prior
                    .applied
                    .iter()
                    .map(|k| json!({"key":k,"status":"undo"}))
                    .collect(),
                warnings: vec!["只撤销上次同步涉及的设置，已断开的连接无法恢复".into()],
            })
        }
    }

    pub fn sync_preview(
        &self,
        data: Option<&Value>,
        choices: &Choices,
        undo: Option<&str>,
    ) -> NetResult<Value> {
        let _guard = self.mutation.lock().unwrap();
        let path = self.sync_path()?;
        let rt = self.sync_runtime()?;
        let base = self.effective_config(&rt);
        let (stamp, _) = disk_stamp(self, &rt, &base, path)?;
        let journal = Journal::load(path)?;
        if undo.is_some() {
            self.ensure_writable()?;
        }
        let mut legacy = false;
        let source = if let Some(data) = data {
            let (bundle, v1) = packet::decode(&rt, data)?;
            legacy = v1;
            Some((bundle, choices.clone()))
        } else {
            None
        };
        let mut plan = self.calculate(&rt, &base, source.as_ref(), undo, &journal)?;
        let built = rt.prepare_rebuild(plan.candidate.clone())?;
        if built.subscriptions() != rt.subscriptions() {
            return Err(stale());
        }
        if journal.unknown.is_some() {
            plan.warnings
                .push("此前有一次中断后无法确认的同步，已按当前磁盘内容重新比较。".into());
        }
        if legacy {
            plan.warnings.push(
                "旧快照可能缺失线路与场景，不能推断为删除。已忽略旧版 DNS、旁路和共享设置".into(),
            );
        }
        let mut report = public_changes(&rt, &built, &mut plan, stamp.takeover_active);
        let id = crate::private_state::new_id()?;
        report["id"] = json!(id);
        report["expires_in"] = json!(TTL.as_secs());
        let total = self.connections();
        report["connections"] = json!(total);
        report["affected"] = json!(match report["scope"].as_str() {
            Some("all") => total,
            Some("scenes") => self.preview_scene_changes(&rt, &built),
            _ => 0,
        });
        report["legacy"] = json!(legacy);
        if let Some((bundle, _)) = &source {
            report["bundle"] = json!(bundle);
        }
        if serde_json::to_vec(&report)
            .map_err(|_| bad("同步预览编码失败"))?
            .len()
            > 7 * 1024 * 1024
        {
            return Err(bad("预览过大，请拆分分享范围"));
        }
        *self.sync.preview.lock().unwrap() = Some(Preview {
            id,
            time: Instant::now(),
            created: SystemTime::now(),
            stamp,
            candidate: fingerprint(&plan.candidate)?,
            source,
            undo_id: undo.map(str::to_string),
        });
        Ok(report)
    }

    pub fn sync_apply(&self, id: &str) -> NetResult<Value> {
        let _guard = self.mutation.lock().unwrap();
        let path = self.sync_path()?;
        self.ensure_writable()?;
        let lock = ConfigFileLock::acquire(path)?;
        let mut journal = Journal::load(path)?;
        if let Some(result) = journal.result(id) {
            return Ok(result);
        }
        if self.sync.last_noop.lock().unwrap().as_deref() == Some(id) {
            return Ok(noop(id));
        }
        let mut previews = self.sync.preview.lock().unwrap();
        let preview = previews
            .as_ref()
            .filter(|p| {
                p.id == id && p.time.elapsed() < TTL && p.created.elapsed().is_ok_and(|t| t < TTL)
            })
            .ok_or_else(stale)?;
        let rt = self.sync_runtime()?;
        let base = self.effective_config(&rt);
        let (stamp, bytes) = disk_stamp(self, &rt, &base, path)?;
        if stamp != preview.stamp {
            return Err(stale());
        }
        let plan = self.calculate(
            &rt,
            &base,
            preview.source.as_ref(),
            preview.undo_id.as_deref(),
            &journal,
        )?;
        if fingerprint(&plan.candidate)? != preview.candidate {
            return Err(stale());
        }
        if plan.candidate == base {
            *self.sync.last_noop.lock().unwrap() = Some(id.to_string());
            *previews = None;
            return Ok(noop(id));
        }
        let reverse = if preview.undo_id.is_some() {
            Reverse::default()
        } else {
            Reverse::diff(&base, &plan.candidate, &rt)?
        };
        let encoded =
            toml::to_string_pretty(&plan.candidate).map_err(|_| bad("无法生成本机配置"))?;
        let mut expected = Vec::new();
        if cfg!(windows) {
            expected.extend_from_slice(b"\xef\xbb\xbf");
        }
        expected.extend_from_slice(encoded.as_bytes());
        let commit = Commit {
            id: id.to_owned(),
            before: stamp.disk.clone(),
            after: hash_bytes(&expected),
            applied: plan.applied,
            undo: preview.undo_id.is_some(),
            cancelled: None,
            reverse,
        };
        let result = self.apply_with_writer(plan.candidate, None, |candidate| {
            if disk_stamp(self, &rt, &base, path)?.0 != stamp {
                return Err(stale());
            }
            journal.pending = Some(commit);
            journal.save(path)?;
            if let Err(err) = lock.save_checked(candidate, Some(&bytes)) {
                journal.pending = None;
                journal.rejected = Some(id.to_string());
                let _ = journal.save(path);
                return Err(err);
            }
            Ok(())
        })?;
        let mut done = journal.pending.take().expect("writer completed");
        done.cancelled = Some(result.connections_cancelled);
        journal.unknown = None;
        journal.last = Some(done);
        *previews = None;
        // If acknowledgement persistence fails, restart resolves the pending
        // entry using the exact bytes of the newly committed file.
        let mut receipt = journal.result(id).expect("committed receipt");
        if journal.save(path).is_err() {
            receipt["warning"] = json!("配置已生效，重启后将按文件核对提交结果");
        }
        Ok(receipt)
    }

    pub fn sync_result(&self, id: &str) -> NetResult<Value> {
        if self.sync.last_noop.lock().unwrap().as_deref() == Some(id) {
            return Ok(noop(id));
        }
        let _guard = match self.mutation.try_lock() {
            Ok(g) => g,
            Err(_) => return Ok(json!({"state":"busy","id":id})),
        };
        let journal = Journal::load(self.sync_path()?)?;
        if let Some(result) = journal.result(id) {
            return Ok(result);
        }
        let state = if self
            .sync
            .preview
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|p| p.id == id)
        {
            "not-committed"
        } else {
            "unknown"
        };
        Ok(json!({"id":id,"state":state}))
    }
}

fn noop(id: &str) -> Value {
    json!({"id":id,"state":"unchanged","applied":[],"connections_cancelled":0})
}

#[cfg(test)]
pub(crate) mod tests;
