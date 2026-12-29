//! One durable pending commit, one last successful commit. Only store the
//! reverse edits to public rule fields. Credentials, private process matches,
//! user DNS settings and subscription caches never enter the journal.
use super::*;
use crate::private_state;
use std::path::{Path, PathBuf};
use znet_core::SceneRuleGroup;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub pending: Option<Commit>,
    pub last: Option<Commit>,
    pub rejected: Option<String>,
    pub unknown: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub id: String,
    pub before: String,
    pub after: String,
    pub undo: bool,
    pub applied: Vec<String>,
    pub cancelled: Option<usize>,
    pub reverse: Reverse,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reverse {
    lines: BTreeMap<String, String>,
    urltest: BTreeMap<String, String>,
    scenes: Vec<SceneEdit>,
    groups: Vec<GroupEdit>,
    #[serde(default)]
    previous_targets: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct GroupEdit {
    id: String,
    expected: String,
    previous: Option<(String, bool)>,
    children: Vec<SceneEdit>,
}
#[derive(Serialize, Deserialize)]
struct SceneEdit {
    id: String,
    expected: String,
    previous: Option<Previous>,
}
#[derive(Serialize, Deserialize)]
struct Previous {
    name: String,
    enabled: bool,
    outbound: String,
    // None is a slot for the unchanged local rule at this position.
    rules: Vec<Option<String>>,
}

fn protected(raw: &str) -> bool {
    !matches!(packet::rule(raw), Ok(Some(_)))
}
fn scenes(before: &[SceneRuleGroup], after: &[SceneRuleGroup]) -> NetResult<Vec<SceneEdit>> {
    let mut edits = Vec::new();
    for s in after {
        let old = before.iter().find(|o| o.id == s.id);
        if old == Some(s) {
            continue;
        }
        let previous = old.map(|o| Previous {
            name: o.name.clone(),
            enabled: o.enabled,
            outbound: o.outbound.clone(),
            rules: o
                .rules
                .iter()
                .map(|r| (!protected(r)).then(|| r.clone()))
                .collect(),
        });
        edits.push(SceneEdit {
            id: s.id.clone(),
            expected: fingerprint(s)?,
            previous,
        });
    }
    Ok(edits)
}
fn undo_scenes(edits: &[SceneEdit], rows: &mut Vec<SceneRuleGroup>) -> NetResult<()> {
    for edit in edits {
        let pos = rows
            .iter()
            .position(|s| s.id == edit.id)
            .ok_or_else(stale)?;
        let row = &mut rows[pos];
        if fingerprint(row)? != edit.expected {
            return Err(stale());
        }
        if let Some(old) = &edit.previous {
            let mut local = row.rules.iter().filter(|s| protected(s));
            let mut rules = Vec::new();
            for value in &old.rules {
                rules.push(match value {
                    Some(s) => s.clone(),
                    None => local.next().ok_or_else(stale)?.clone(),
                });
            }
            if local.next().is_some() {
                return Err(stale());
            }
            row.rules = rules;
            row.name = old.name.clone();
            row.enabled = old.enabled;
            row.outbound = old.outbound.clone();
        } else {
            rows.remove(pos);
        }
    }
    Ok(())
}

impl Reverse {
    // Undo restores a reference by name. Pin the definitions behind that
    // reference, including group members, without recording private endpoints.
    // Latencies, subscription timestamps and unrelated lines may still change.
    fn target_digest(&self, c: &ZnetConfig, rt: &Runtime) -> NetResult<Option<String>> {
        let mut names = self
            .scenes
            .iter()
            .chain(self.groups.iter().flat_map(|g| &g.children))
            .filter_map(|edit| edit.previous.as_ref().map(|s| s.outbound.clone()))
            .collect::<std::collections::BTreeSet<_>>();
        if names.is_empty() {
            return Ok(None);
        }
        let groups = c
            .urltest
            .iter()
            .filter(|g| names.contains(&g.name))
            .map(|g| (&g.name, g))
            .collect::<BTreeMap<_, _>>();
        names.extend(groups.values().flat_map(|g| g.nodes.iter().cloned()));
        let lines = c
            .outbounds
            .iter()
            .filter(|o| names.contains(o.name()))
            .map(|o| (o.name(), o))
            .collect::<BTreeMap<_, _>>();

        let mut subscriptions = BTreeMap::new();
        for name in names.iter().filter(|n| n.starts_with("sub:")) {
            let Some(sub) = c
                .subscriptions
                .iter()
                .find(|s| crate::state::subscription_matches(name, &s.id))
            else {
                return Err(stale());
            };
            let router = rt.router();
            let members = match router.urltest(name) {
                Some(group) => group.nodes.clone(),
                None => router.resolve_node(name).into_iter().collect(),
            };
            subscriptions.insert(name, (&sub.url, router.kind_of(name), members));
        }
        let members = subscriptions
            .values()
            .flat_map(|(_, _, nodes)| nodes)
            .collect::<HashSet<_>>();
        let nodes = rt
            .subscriptions()
            .values()
            .flat_map(|cache| &cache.nodes)
            .filter(|node| members.contains(&node.outbound_name))
            .map(|node| (&node.outbound_name, &node.outbound))
            .collect::<BTreeMap<_, _>>();
        fingerprint(&(groups, lines, subscriptions, nodes)).map(Some)
    }

    pub fn diff(before: &ZnetConfig, after: &ZnetConfig, rt: &Runtime) -> NetResult<Self> {
        let mut diff = Self {
            scenes: scenes(&before.scenes, &after.scenes)?,
            ..Self::default()
        };
        for line in &after.outbounds {
            if !before.outbounds.iter().any(|n| n.name() == line.name()) {
                diff.lines.insert(line.name().into(), fingerprint(line)?);
            }
        }
        for group in &after.urltest {
            if !before.urltest.iter().any(|g| g.name == group.name) {
                diff.urltest.insert(group.name.clone(), fingerprint(group)?);
            }
        }
        for group in &after.scene_groups {
            let old = before.scene_groups.iter().find(|g| g.id == group.id);
            if old == Some(group) {
                continue;
            }
            diff.groups.push(GroupEdit {
                id: group.id.clone(),
                expected: fingerprint(group)?,
                previous: old.map(|g| (g.name.clone(), g.enabled)),
                children: if let Some(old) = old {
                    scenes(&old.scenes, &group.scenes)?
                } else {
                    vec![]
                },
            });
        }
        diff.previous_targets = diff.target_digest(before, rt)?;
        Ok(diff)
    }
    pub fn apply(&self, base: &ZnetConfig, rt: &Runtime) -> NetResult<ZnetConfig> {
        if self.previous_targets != self.target_digest(base, rt)? {
            return Err(bad("原场景引用的线路已变化或无法核对，请手动确认后恢复"));
        }
        let mut c = base.clone();
        undo_scenes(&self.scenes, &mut c.scenes)?;
        for edit in &self.groups {
            let pos = c
                .scene_groups
                .iter()
                .position(|s| s.id == edit.id)
                .ok_or_else(stale)?;
            let group = &mut c.scene_groups[pos];
            if group.is_subscription() || fingerprint(group)? != edit.expected {
                return Err(stale());
            }
            if let Some((name, enabled)) = &edit.previous {
                group.name = name.clone();
                group.enabled = *enabled;
                undo_scenes(&edit.children, &mut group.scenes)?;
            } else {
                c.scene_groups.remove(pos);
            }
        }
        for (id, sha) in &self.urltest {
            let pos = c
                .urltest
                .iter()
                .position(|g| &g.name == id)
                .ok_or_else(stale)?;
            if &fingerprint(&c.urltest[pos])? != sha {
                return Err(stale());
            }
            c.urltest.remove(pos);
        }
        for (id, sha) in &self.lines {
            let pos = c
                .outbounds
                .iter()
                .position(|o| o.name() == id)
                .ok_or_else(stale)?;
            if &fingerprint(&c.outbounds[pos])? != sha {
                return Err(stale());
            }
            c.outbounds.remove(pos);
        }
        if c.default_exit() != base.default_exit() {
            return Err(stale());
        }
        c.validate()?;
        Ok(c)
    }
}

fn location(config: &Path) -> PathBuf {
    let mut name = config.as_os_str().to_owned();
    name.push(".sync-v2.json");
    PathBuf::from(name)
}
impl Journal {
    pub fn load(path: &Path) -> NetResult<Self> {
        let mut journal = private_state::read::<Self>(&location(path))?.unwrap_or_default();
        // Do not replay a write. The atomically replaced TOML is the authority.
        if let Some(pending) = journal.pending.take() {
            let hash = hash_bytes(&std::fs::read(path)?);
            if pending.after == hash {
                journal.last = Some(pending);
            } else if pending.before == hash {
                journal.rejected = Some(pending.id);
            } else {
                journal.unknown = Some(pending.id);
                journal.last = None;
            }
        }
        Ok(journal)
    }
    pub fn reconcile(path: &Path) -> NetResult<()> {
        if !private_state::read::<Self>(&location(path))?.is_some_and(|j| j.pending.is_some()) {
            return Ok(());
        }
        let _writer = ConfigFileLock::acquire(path)?;
        Self::load(path)?.save(path)
    }
    pub fn save(&self, path: &Path) -> NetResult<()> {
        private_state::save(&location(path), self)
    }
    pub fn result(&self, id: &str) -> Option<Value> {
        if let Some(done) = self.last.as_ref().filter(|o| o.id == id) {
            return Some(json!({"id":id,"state":"committed","applied":done.applied,
                "connections_cancelled":done.cancelled,"undo":done.undo}));
        }
        self.rejected
            .as_ref()
            .filter(|o| o.as_str() == id)
            .map(|_| json!({"id":id,"state":"not-committed"}))
    }
}
