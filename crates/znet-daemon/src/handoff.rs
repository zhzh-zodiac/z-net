//! Short, local maintenance window for replacing an owned desktop daemon.
//! A service that outlives an app update never enters this window.
use crate::{
    config::{ConfigFileLock, ZnetConfig},
    private_state,
    state::{DaemonState, Phase},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use znet_core::{NetError, NetResult};

fn fail(reason: &str) -> NetError {
    NetError::Config(reason.into())
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn file(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".handoff-v1.json");
    PathBuf::from(name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    id: String,
    created: u64,
    mode: String,
    owner: String,
    version: String,
    target: String,
    strict: bool,
    config: String,
    requested: bool,
    was_active: bool,
    was_online: bool,
}

impl Transfer {
    fn current(&self) -> bool {
        now().checked_sub(self.created).is_some_and(|n| n < 600)
    }
}

#[derive(Default)]
pub(crate) struct Window {
    active: Mutex<Option<Transfer>>,
    verified: AtomicBool,
    no_network: AtomicBool,
}

fn semantic_hash(c: &ZnetConfig) -> NetResult<String> {
    // Map iteration order (e.g. subscription region selections) varies across
    // processes. Keep array order, which determines rule and line priority.
    let mut canonical = serde_json::to_value(c).map_err(|_| fail("无法核对配置"))?;
    canonical.sort_all_objects();
    // The user can still switch off takeover during transfer.
    canonical["daemon"]["auto_takeover"] = false.into();
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&canonical).map_err(|_| fail("无法核对配置"))?,
    )))
}

pub fn check_file(path: &Path) -> NetResult<Value> {
    let c = ZnetConfig::load_validated(path)?;
    let rt =
        crate::runtime::Runtime::build(c, std::sync::Arc::new(znet_transport::OsTransport::new()))?;
    let config = rt.config();
    Ok(
        json!({"version":znet_updater::VERSION,"config":semantic_hash(config)?,
        "auto_takeover":config.daemon.auto_takeover,"network_enabled":config.network.enabled,
        "strict":crate::desktop_links::configured(config).next().is_some(),"handoff":1}),
    )
}

impl DaemonState {
    pub fn set_network_verified(&self, verified: bool) {
        self.handoff.verified.store(verified, Ordering::Release);
    }
    pub fn set_waiting_network(&self, waiting: bool) {
        self.handoff.no_network.store(waiting, Ordering::Release);
    }
    pub fn waiting_network(&self) -> bool {
        self.handoff.no_network.load(Ordering::Acquire) && self.takeover_requested()
    }
    pub fn network_verified(&self) -> bool {
        self.handoff.verified.load(Ordering::Acquire)
    }

    fn transfer_path(&self) -> NetResult<&Path> {
        self.config_path
            .as_deref()
            .ok_or_else(|| fail("后台未配置持久化路径"))
    }

    /// Explicit emergency reset supersedes an installation, and never resumes
    /// the old takeover. The installer will not receive a matching receipt.
    pub(crate) fn abort_upgrade_for_reset(&self) -> NetResult<()> {
        let _lock = self.mutation.lock().unwrap();
        let mut current = self.handoff.active.lock().unwrap();
        if current.is_some() {
            std::fs::remove_file(file(self.transfer_path()?))?;
            *current = None;
        }
        Ok(())
    }

    pub(crate) fn ensure_writable(&self) -> NetResult<()> {
        if self
            .handoff
            .active
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(Transfer::current)
        {
            return Err(fail("后台正在升级交接，请稍后重试"));
        }
        Ok(())
    }

    /// Called before starting the takeover loop. A marker may suppress an
    /// automatic restart. It can never turn a disabled disk preference on.
    pub fn startup_intent(&self, c: &ZnetConfig) -> NetResult<bool> {
        let Some(t) = private_state::read::<Transfer>(&file(self.transfer_path()?))? else {
            return Ok(c.daemon.auto_takeover);
        };
        if !t.current() {
            return Ok(c.daemon.auto_takeover);
        }
        if t.mode != self.launch_mode
            || t.config != semantic_hash(c)?
            || ![t.version.as_str(), t.target.as_str()]
                .contains(&znet_updater::VERSION.trim_start_matches('v'))
        {
            return Err(fail("升级时配置、版本或运行方式发生变化，请检查上次安装"));
        }
        let start = c.daemon.auto_takeover && t.requested;
        *self.handoff.active.lock().unwrap() = Some(t);
        Ok(start)
    }

    pub fn upgrade_status(&self) -> NetResult<Value> {
        let _guard = self.mutation.lock().unwrap();
        self.upgrade_snapshot()
    }

    fn upgrade_snapshot(&self) -> NetResult<Value> {
        let rt = self.runtime().ok_or_else(|| fail("未加载配置"))?;
        let c = self.effective_config(&rt);
        let disk = ZnetConfig::load(self.transfer_path()?)?;
        if disk != c {
            return Err(fail("磁盘与运行配置不一致，请先重新加载"));
        }
        let status = self.status();
        let verified = self.network_verified();
        let waiting = self.waiting_network();
        let local = if status.restore_error.is_some() || status.phase == Phase::RestoreFailed {
            "restore-failed"
        } else if self.launch_mode == "dry-run"
            && !status.takeover
            && matches!(status.phase, Phase::Paused | Phase::Degraded)
        {
            "dry-run"
        } else if status.phase == Phase::Paused && !status.takeover && !status.takeover_requested {
            "paused"
        } else if waiting
            && status.phase == Phase::Paused
            && !status.takeover
            && status.takeover_requested
        {
            "offline"
        } else if status.phase == Phase::Running
            && status.takeover
            && status.tun.is_some()
            && verified
            && status.takeover_requested
        {
            "running"
        } else {
            "waiting"
        };
        let active = self.handoff.active.lock().unwrap();
        let op = active.as_ref().filter(|t| t.current());
        Ok(
            json!({"instance_id":self.instance_id,"pid":std::process::id(),"launch_mode":self.launch_mode,
            "version":znet_updater::VERSION.trim_start_matches('v'),"state":local,
            "config":semantic_hash(&c)?,"auto_takeover":status.auto_takeover,"requested":status.takeover_requested,
            "strict":crate::desktop_links::configured(&c).next().is_some(),"overlay":status.overlay_running&&status.overlay_snapshot_fresh,
            "network_enabled":c.network.enabled,"handoff":op.map(|t|&t.id)}),
        )
    }

    pub fn prepare_upgrade(&self, id: &str, mode: &str, version: &str) -> NetResult<Value> {
        let target = version.trim_start_matches('v');
        if id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || mode != self.launch_mode
            || !matches!(mode, "service" | "standalone" | "dry-run")
            || target.parse::<znet_updater::Version>().is_err()
        {
            return Err(fail("无效版本、操作号或后台归属不符"));
        }
        let _guard = self.takeover_intent.lock().unwrap();
        let _mutation = self.mutation.lock().unwrap();
        self.ensure_writable()?;
        if self.reset_in_progress() {
            return Err(fail("正在修复网络"));
        }
        let path = self.transfer_path()?;
        let _lock = ConfigFileLock::acquire(path)?;
        let old = self.upgrade_snapshot()?;
        if !matches!(
            old["state"].as_str(),
            Some("running" | "paused" | "offline" | "dry-run")
        ) {
            return Err(fail("网络尚未完成核对，暂不能升级"));
        }
        let version = znet_updater::VERSION.trim_start_matches('v');
        if version
            .parse::<znet_updater::Version>()
            .is_ok_and(|v| target.parse::<znet_updater::Version>().is_ok_and(|t| t < v))
        {
            return Err(fail("不能自动降级后台"));
        }
        let t = Transfer {
            id: id.into(),
            created: now(),
            version: version.into(),
            target: target.into(),
            mode: mode.into(),
            owner: self.instance_id.clone(),
            config: old["config"].as_str().unwrap().into(),
            strict: old["strict"] == true,
            requested: old["requested"] == true,
            was_active: old["state"] == "running",
            was_online: old["overlay"] == true,
        };
        private_state::save(&file(path), &t)?;
        *self.handoff.active.lock().unwrap() = Some(t);
        self.invalidate_sync_transport();
        self.pause_for_upgrade();
        Ok(old)
    }

    /// Finish only after the new daemon verifies its own data plane. Cancelling
    /// before stop may restore intent, but never overrides a newer switch-off.
    pub fn finish_upgrade(&self, id: &str, cancel: bool) -> NetResult<Value> {
        let _guard = self.takeover_intent.lock().unwrap();
        let _mutation = self.mutation.lock().unwrap();
        if self.reset_in_progress() {
            return Err(fail("正在修复网络"));
        }
        let report = self.upgrade_snapshot()?;
        let mut current = self.handoff.active.lock().unwrap();
        let t = current
            .as_ref()
            .filter(|t| t.id == id && t.current())
            .ok_or_else(|| fail("升级操作已失效"))?;
        let same_owner = t.owner == self.instance_id;
        let requested = t.requested && report["auto_takeover"] == true;
        if report["state"] == "restore-failed"
            || report["config"] != t.config
            || report["strict"] != t.strict
            || (!cancel && (same_owner || report["version"] != t.target))
            || (cancel && !same_owner && report["version"] != t.version)
        {
            return Err(fail("无法确认升级版本、还原或配置，请保留备份"));
        }
        if !same_owner
            && (report["requested"] != requested
                || !matches!(
                    report["state"].as_str(),
                    Some("paused" | "running" | "offline" | "dry-run")
                )
                || (t.was_active
                    && requested
                    && !matches!(report["state"].as_str(), Some("running" | "offline"))))
        {
            return Err(fail("新后台尚未验证接管状态"));
        }
        std::fs::remove_file(file(self.transfer_path()?))?;
        let pending = report["state"] == "offline" || (t.was_online && report["overlay"] != true);
        *current = None;
        drop(current);
        if same_owner && requested {
            self.resume_after_cancel();
        }
        Ok(
            json!({"id":id,"state":if pending{"pending"}else if cancel{"cancelled"}else{"verified"}}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Runtime;
    use std::sync::Arc;
    const OP: &str = "1234567890abcdef1234567890abcdef";
    struct Profile(PathBuf);
    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }
    fn profile() -> Profile {
        let dir =
            std::env::temp_dir().join(format!("znet-handoff-{}", private_state::new_id().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("config.toml");
        let c = ZnetConfig::parse(
            r#"
[network]
network_name="local"
instance_name="test"
virtual_ipv4="10.144.0.4/24"
network_secret="confidential"
[daemon]
auto_takeover=true
[[outbounds]]
type="direct"
name="direct"
"#,
        )
        .unwrap();
        c.save_atomic(&path).unwrap();
        Profile(path)
    }
    fn launch(p: &Profile, mode: &'static str) -> NetResult<DaemonState> {
        let c = ZnetConfig::load_validated(&p.0)?;
        let runtime = Runtime::build(c.clone(), Arc::new(znet_transport::MockTransport::new()))?;
        let mut state = DaemonState::new()
            .with_runtime(Arc::new(runtime))
            .with_config_path(p.0.clone());
        state.launch_mode = mode;
        state.set_takeover_desired(state.startup_intent(&c)?);
        state.set_phase(Phase::Paused);
        Ok(state)
    }
    fn running(s: &DaemonState) {
        s.set_phase(Phase::Running);
        s.set_tun("test");
        s.set_takeover_active(true);
        s.set_network_verified(true);
    }
    #[test]
    fn region_selection_order_is_stable_across_checks_and_restarts() {
        let profile = profile();
        let mut config = ZnetConfig::load_validated(&profile.0).unwrap();
        let sub = znet_sub::SubscriptionConfig {
            id: "office".into(),
            region_selections: znet_sub::REGIONS
                .iter()
                .map(|(region, _)| (region.to_string(), format!("sub:office/{region}")))
                .collect(),
            ..Default::default()
        };
        config.subscriptions.push(sub);
        config.save_atomic(&profile.0).unwrap();
        let check = check_file(&profile.0).unwrap();
        let old = launch(&profile, "service").unwrap();
        running(&old);
        assert_eq!(old.upgrade_status().unwrap()["config"], check["config"]);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        let new = launch(&profile, "service").unwrap();
        running(&new);
        assert_eq!(new.upgrade_status().unwrap()["config"], check["config"]);
        assert_eq!(new.finish_upgrade(OP, false).unwrap()["state"], "verified");
        let mut changed = config.clone();
        changed.subscriptions[0]
            .region_selections
            .insert("hk".into(), "sub:office/changed".into());
        assert_ne!(semantic_hash(&changed).unwrap(), check["config"]);
    }

    #[test]
    fn only_verified_matching_owner_can_finish_and_newer_disable_wins() {
        let profile = profile();
        let old = launch(&profile, "service").unwrap();
        assert!(!check_file(&profile.0)
            .unwrap()
            .to_string()
            .contains("confidential"));
        running(&old);
        assert!(old
            .prepare_upgrade(OP, "standalone", znet_updater::VERSION)
            .is_err());
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        assert!(old.sync_apply(OP).is_err());
        assert!(old.set_takeover_persisted(true).is_err());
        assert!(old.finish_upgrade(OP, false).is_err());
        assert!(!std::fs::read_to_string(file(&profile.0))
            .unwrap()
            .contains("confidential"));
        old.set_takeover_persisted(false).unwrap();
        assert!(launch(&profile, "dry-run").is_err());
        let new = launch(&profile, "service").unwrap();
        assert!(!new.takeover_requested());
        assert_eq!(new.finish_upgrade(OP, false).unwrap()["state"], "verified");
        assert!(!file(&profile.0).exists());
    }
    #[test]
    fn switch_off_keeps_external_edits_and_blocks_the_stale_handoff() {
        let profile = profile();
        let old = launch(&profile, "service").unwrap();
        running(&old);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        let mut edit = ZnetConfig::load_validated(&profile.0).unwrap();
        edit.network.instance_name = "other".into();
        edit.save_atomic(&profile.0).unwrap();
        old.set_takeover_persisted(false).unwrap();
        let saved = ZnetConfig::load_validated(&profile.0).unwrap();
        assert!(!saved.daemon.auto_takeover);
        assert_eq!(saved.network.instance_name, "other");
        assert!(old.finish_upgrade(OP, false).is_err());
        assert!(launch(&profile, "service").is_err());
    }

    #[test]
    fn paused_intent_survives_handoff_but_next_normal_start_uses_preference() {
        let profile = profile();
        let old = launch(&profile, "service").unwrap();
        old.pause_takeover();
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        let new = launch(&profile, "service").unwrap();
        assert!(!new.takeover_requested());
        new.finish_upgrade(OP, false).unwrap();
        assert!(launch(&profile, "service").unwrap().takeover_requested());
    }
    #[test]
    fn takeover_requires_live_tun_and_route_dns_readback_or_explicit_offline() {
        for offline in [false, true] {
            let p = profile();
            let old = launch(&p, "service").unwrap();
            running(&old);
            old.prepare_upgrade(OP, "service", znet_updater::VERSION)
                .unwrap();
            let new = launch(&p, "service").unwrap();
            new.set_phase(Phase::Degraded);
            assert!(new.finish_upgrade(OP, false).is_err());
            if offline {
                new.set_phase(Phase::Paused);
                new.set_waiting_network(true);
                assert_eq!(new.finish_upgrade(OP, false).unwrap()["state"], "pending");
            } else {
                running(&new);
                new.set_network_verified(false);
                assert!(new.finish_upgrade(OP, false).is_err());
                new.set_network_verified(true);
                assert_eq!(new.finish_upgrade(OP, false).unwrap()["state"], "verified");
            }
        }
    }
    #[test]
    fn a_new_takeover_cannot_inherit_an_old_health_check() {
        let p = profile();
        let state = launch(&p, "service").unwrap();
        running(&state);
        assert_eq!(state.upgrade_status().unwrap()["state"], "running");
        state.set_phase(Phase::Restoring);
        state.set_restore_error(None);
        state.set_takeover_active(true);
        state.set_phase(Phase::Running);
        assert_eq!(state.upgrade_status().unwrap()["state"], "waiting");
        assert!(state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .is_err());
        state.set_network_verified(true);
        assert_eq!(state.upgrade_status().unwrap()["state"], "running");
        state.set_takeover_active(false);
        state.set_waiting_network(true);
        state.set_phase(Phase::Stopping);
        assert_ne!(state.upgrade_status().unwrap()["state"], "offline");
        assert!(state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .is_err());
    }

    #[test]
    fn maintenance_blocks_dns_edits_but_allows_emergency_reset() {
        let p = profile();
        let state = launch(&p, "service").unwrap();
        running(&state);
        state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        let before = std::fs::read(&p.0).unwrap();
        assert!(state.add_fake_ip_filter("corp.example").is_err());
        assert_eq!(before, std::fs::read(&p.0).unwrap());
        let _guard = state.begin_reset().unwrap();
        state.abort_upgrade_for_reset().unwrap();
        assert!(!file(&p.0).exists());
        assert!(!state.takeover_requested());
        assert!(state.finish_upgrade(OP, true).is_err());
    }

    #[test]
    fn refused_handoff_with_failed_restore_and_cancel_does_not_change_disk() {
        let p = profile();
        let state = launch(&p, "service").unwrap();
        running(&state);
        let before = std::fs::read(&p.0).unwrap();
        state.set_restore_error(Some("external owner".into()));
        assert!(state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .is_err());
        state.set_restore_error(None);
        running(&state);
        state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        assert!(!state.takeover_requested());
        assert!(state.finish_upgrade("other", true).is_err());
        state.finish_upgrade(OP, true).unwrap();
        assert!(state.takeover_requested());
        assert_eq!(before, std::fs::read(&p.0).unwrap());
    }
}
