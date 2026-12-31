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
    fn remaining_secs(&self) -> u64 {
        now()
            .checked_sub(self.created)
            .map_or(0, |age| 600u64.saturating_sub(age))
    }

    fn current(&self) -> bool {
        self.mode == "service" || self.remaining_secs() > 0
    }
}

// Keep the v1 transfer byte-compatible with installed daemons. The receipt
// survives its removal and binds interrupted network verification to this install.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceReceipt {
    transfer: Option<Transfer>,
    fault: Option<String>,
    #[serde(default)]
    committed: bool,
    #[serde(default)]
    rolling_back: bool,
    // Only a v2 owner can honor a fault without disabling its saved preference.
    #[serde(default)]
    prepared_v2: Option<String>,
    // A successful stop must outlive the UI and the installer process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stopped: Option<String>,
    // Exact post-reset digest. The backup and any surviving v1 marker keep
    // their original digest until rollback completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reset_config: Option<String>,
}

fn receipt(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".service-upgrade.json");
    PathBuf::from(name)
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Both commands run under the installer's maintenance lock. Only retirement
/// runs offline, after the service exits and system networking is restored.
fn service_operation<'a>(
    marker: Option<&'a Transfer>,
    record: &'a ServiceReceipt,
) -> NetResult<Option<&'a Transfer>> {
    let rollback = if record.rolling_back {
        Some(
            record
                .transfer
                .as_ref()
                .ok_or_else(|| fail("缺少回滚记录"))?,
        )
    } else {
        None
    };
    if let (Some(a), Some(b)) = (marker, rollback) {
        if a.id != b.id || b.mode != "service" || a.config != b.config {
            return Err(fail("交接与回滚记录不一致"));
        }
    }
    let operation = marker.or(rollback);
    if operation.is_some_and(|t| t.mode != "service" || !valid_id(&t.id)) {
        return Err(fail("无法确认后台交接归属"));
    }
    Ok(operation)
}

pub fn record_service_stop(path: &Path) -> NetResult<bool> {
    let _lock = ConfigFileLock::acquire(path)?;
    let marker = private_state::read::<Transfer>(&file(path))?;
    let mut record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    if let Some(t) = service_operation(marker.as_ref(), &record)? {
        record.stopped = Some(t.id.clone());
        private_state::save(&receipt(path), &record)?;
        return Ok(true);
    }
    Ok(false)
}

fn retire_service(path: &Path) -> NetResult<()> {
    let _lock = ConfigFileLock::acquire(path)?;
    let marker = private_state::read::<Transfer>(&file(path))?;
    let mut record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    let Some(t) = service_operation(marker.as_ref(), &record)? else {
        return Ok(());
    };
    if record.stopped.as_deref() != Some(t.id.as_str()) {
        return Err(fail("后台交接已变化，请重新确认停服"));
    }
    // Keep the profile, backups and fault pause. A crash before unlink can
    // replay this operation, and can never turn it into a successful commit.
    record.transfer = Some(t.clone());
    record.rolling_back = false;
    record.reset_config = None;
    record.committed = false;
    private_state::save(&receipt(path), &record)?;
    if marker.is_some() {
        std::fs::remove_file(file(path))?;
    }
    Ok(())
}

fn rollback_binding<'a>(record: &'a ServiceReceipt, config: &'a str) -> &'a str {
    if record.rolling_back && record.reset_config.as_deref() == Some(config) {
        if let Some(t) = &record.transfer {
            return &t.config;
        }
    }
    config
}

pub fn end_rollback(path: &Path, id: &str) -> NetResult<()> {
    if !valid_id(id) {
        return Err(fail("无效的后台操作号"));
    }
    let _lock = ConfigFileLock::acquire(path)?;
    let mut record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    if file(path).try_exists()? {
        return Err(fail("交接仍在进行"));
    }
    if record.committed || !record.transfer.as_ref().is_some_and(|t| t.id == id) {
        return Err(fail("回滚操作号不符"));
    }
    record.rolling_back = false;
    record.reset_config = None;
    private_state::save(&receipt(path), &record)
}

pub fn service_committed(path: &Path, id: &str) -> NetResult<bool> {
    let _lock = ConfigFileLock::acquire(path)?;
    let record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    Ok(record.committed
        && record.transfer.is_some_and(|t| t.id == id)
        && private_state::read::<Transfer>(&file(path))?.is_none())
}

/// Caller holds the machine lease after offline network restoration.
/// Never take over an operation identified by age alone.
pub fn offline_service(path: &Path, id: &str, action: &str) -> NetResult<()> {
    if action == "--retire-service" {
        return retire_service(path);
    }
    if !valid_id(id) {
        return Err(fail("无效的后台操作号"));
    }
    let lock = ConfigFileLock::acquire(path)?;
    let bytes = std::fs::read(path)?;
    let mut c = ZnetConfig::load_validated(path)?;
    let config = semantic_hash(&c)?;
    let version = znet_updater::VERSION.trim_start_matches('v');
    let marker = file(path);
    let current = private_state::read::<Transfer>(&marker)?;
    let mut record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    let config = rollback_binding(&record, &config).to_owned();
    if record.rolling_back
        && (action != "--rollback-service"
            || !record
                .transfer
                .as_ref()
                .is_some_and(|t| t.id == id && t.config == config))
    {
        return Err(fail("请先完成上次回滚"));
    }
    if current.is_none() && record.rolling_back {
        return Ok(());
    }
    if current.is_none() && record.transfer.as_ref().is_some_and(|t| t.id == id) {
        return Err(fail("后台已确认，请核对当前服务，不可重复切换"));
    }
    if let Some(t) = &current {
        if t.id != id
            || t.mode != "service"
            || t.config != config
            || (action != "--rollback-service" && t.target != version)
        {
            return Err(fail("交接归属、版本或配置不符，保留现场"));
        }
    }
    match action {
        "--stage-service" if current.is_none() => {
            let t = Transfer {
                id: id.into(),
                created: now(),
                mode: "service".into(),
                owner: "installer".into(),
                version: version.into(),
                target: version.into(),
                strict: crate::desktop_links::configured(&c).next().is_some(),
                config,
                requested: c.daemon.auto_takeover && record.fault.is_none(),
                was_active: false,
                was_online: false,
            };
            private_state::save(&marker, &t)
        }
        "--stage-service" => Ok(()),
        "--verify-service" => current
            .map(|_| ())
            .ok_or_else(|| fail("缺少原服务的交接记录")),
        "--rollback-service" => {
            let t = current.ok_or_else(|| fail("交接记录不存在，拒绝回退"))?;
            // v1 does not know about fault pauses. A rollback must remain
            // paused even across a subsequent launchd / SCM restart.
            let pause_old = t.owner != "installer" && c.daemon.auto_takeover;
            if pause_old {
                record.fault = Some("后台升级已回退，请手动重试接管".into());
            }
            record.rolling_back = true;
            record.committed = false;
            record.transfer = Some(t);
            private_state::save(&receipt(path), &record)?;
            if pause_old && record.prepared_v2.as_deref() != Some(id) {
                c.daemon.auto_takeover = false;
                lock.save_checked(&c, Some(&bytes))?;
            }
            std::fs::remove_file(marker)?;
            Ok(())
        }
        _ => Err(fail("未知后台操作")),
    }
}

#[derive(Default)]
pub(crate) struct Window {
    active: Mutex<Option<Transfer>>,
    verified: AtomicBool,
    no_network: AtomicBool,
    trial: AtomicBool,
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
    // A v1 process can drop an expired operation from its live status.
    // Distinguish expiry from a future timestamp after a clock adjustment.
    let marker = private_state::read::<Transfer>(&file(path))?;
    let record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
    let rollback = if record.rolling_back {
        record
            .transfer
            .as_ref()
            .ok_or_else(|| fail("缺少回滚记录"))?
            .id
            .as_str()
    } else {
        ""
    };
    // A restored v1 service ignores the receipt and can already accept edits.
    // Bind its original backup to the receipt, never to a later profile. The
    // installers must still prove that the original program is back in place.
    let rollback_v1_config = record
        .transfer
        .as_ref()
        .filter(|t| {
            record.rolling_back
                && !record.committed
                && marker.is_none()
                && t.mode == "service"
                && t.owner != "installer"
                && record.prepared_v2.as_deref() != Some(t.id.as_str())
        })
        .map_or("", |t| t.config.as_str());
    let digest = semantic_hash(config)?;
    let stop_requested = record.stopped.as_ref().is_some_and(|id| {
        marker
            .as_ref()
            .is_some_and(|t| t.mode == "service" && &t.id == id)
            || rollback == id.as_str()
    });
    let remaining = marker.as_ref().map_or(0, Transfer::remaining_secs);
    let expired = marker
        .as_ref()
        .is_some_and(|t| now().checked_sub(t.created).is_some_and(|age| age >= 600));
    Ok(
        json!({"version":znet_updater::VERSION,"config":digest, "rollback_config":rollback_binding(&record, &digest),
        "auto_takeover":config.daemon.auto_takeover,"network_enabled":config.network.enabled,
        "strict":crate::desktop_links::configured(config).next().is_some(),"handoff":1,
        "service_protocol":2, "stop_requested":stop_requested, "rollback_id":rollback, "rollback_v1_config":rollback_v1_config, "handoff_present":marker.is_some(),"handoff_expired":expired,"handoff_remaining_secs":remaining}),
    )
}

impl DaemonState {
    // Serialize with explicit on/off requests, including a late switch-off
    // while a blocking health check was running.
    pub(crate) fn set_service_fault(&self, reason: Option<&str>) -> NetResult<()> {
        if self.launch_mode != "service" {
            return Ok(());
        }
        let _lock = ConfigFileLock::acquire(self.transfer_path()?)?;
        let path = receipt(self.transfer_path()?);
        let mut record = private_state::read::<ServiceReceipt>(&path)?.unwrap_or_default();
        record.fault = reason.map(|v| v.chars().take(512).collect());
        private_state::save(&path, &record)?;
        self.handoff
            .trial
            .store(reason.is_some(), Ordering::Release);
        Ok(())
    }

    // The installer may finish rollback while this process stays alive.
    // A damaged receipt must not silently reopen configuration writes.
    pub(crate) fn rollback_pending(&self) -> bool {
        self.launch_mode == "service"
            && self.config_path.as_deref().is_some_and(|path| {
                private_state::read::<ServiceReceipt>(&receipt(path))
                    .map(|r| r.is_some_and(|v| v.rolling_back))
                    .unwrap_or(true)
            })
    }

    pub(crate) fn service_handoff_pending(&self) -> bool {
        self.launch_mode == "service"
            && (self.rollback_pending() || self.handoff.active.lock().unwrap().is_some())
    }

    pub fn begin_network_trial(&self) -> NetResult<()> {
        let _intent = self.takeover_intent.lock().unwrap();
        if self.takeover_requested() {
            self.set_service_fault(Some("上次接管核验中断，请重试接管"))?;
        }
        Ok(())
    }

    pub fn complete_network_trial(&self) -> NetResult<()> {
        if self.handoff.trial.load(Ordering::Acquire) {
            let _intent = self.takeover_intent.lock().unwrap();
            if self.takeover_requested() && self.network_verified() {
                self.set_service_fault(None)?;
            }
        }
        Ok(())
    }

    pub fn end_network_trial(&self) -> NetResult<()> {
        let _intent = self.takeover_intent.lock().unwrap();
        if self.handoff.trial.load(Ordering::Acquire) {
            self.set_service_fault(None)?;
        }
        Ok(())
    }

    pub fn fail_network_trial(&self, reason: &str) -> NetResult<()> {
        let _intent = self.takeover_intent.lock().unwrap();
        if !self.takeover_requested() {
            return Ok(());
        }
        self.pause_for_upgrade();
        self.set_takeover_error(Some(reason.to_owned()));
        self.set_service_fault(Some(reason))
    }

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

    pub(crate) fn persist_rollback_reset(&self, disabled: &ZnetConfig) -> NetResult<()> {
        let path = self.transfer_path()?;
        let lock = ConfigFileLock::acquire(path)?;
        let bytes = std::fs::read(path)?;
        let mut config = ZnetConfig::load_validated(path)?;
        let mut record = private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
        let marker = private_state::read::<Transfer>(&file(path))?;
        let t = service_operation(marker.as_ref(), &record)?.ok_or_else(|| fail("缺少回滚记录"))?;
        if !self.reset_in_progress()
            || !record.rolling_back
            || record.committed
            || t.config != rollback_binding(&record, &semantic_hash(&config)?)
        {
            return Err(fail("回滚状态或磁盘配置已变化"));
        }
        config.daemon.auto_takeover = false;
        config.network.enabled = false;
        if &config != disabled {
            return Err(fail("网络还原期间配置已变化"));
        }
        // Journal first so either side of an interrupted profile rename is valid.
        record.reset_config = Some(semantic_hash(&config)?);
        private_state::save(&receipt(path), &record)?;
        lock.save_checked(&config, Some(&bytes))?;
        Ok(())
    }

    /// Explicit emergency reset supersedes an installation, and never resumes
    /// the old takeover. The installer will not receive a matching receipt.
    pub(crate) fn abort_upgrade_for_reset(&self) -> NetResult<()> {
        let _lock = self.mutation.lock().unwrap();
        let mut current = self.handoff.active.lock().unwrap();
        if current.is_some() && !self.rollback_pending() {
            std::fs::remove_file(file(self.transfer_path()?))?;
            *current = None;
        }
        Ok(())
    }

    pub(crate) fn ensure_writable(&self) -> NetResult<()> {
        if self.rollback_pending() {
            return Err(fail("后台回滚尚未完成，请先继续修复"));
        }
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
        let mut desired = c.daemon.auto_takeover;
        let record = if self.launch_mode == "service" {
            private_state::read::<ServiceReceipt>(&receipt(self.transfer_path()?))?
                .unwrap_or_default()
        } else {
            ServiceReceipt::default()
        };
        if record.rolling_back {
            desired = false;
        } else if desired {
            if let Some(reason) = &record.fault {
                self.set_takeover_error(Some(reason.clone()));
                desired = false;
            }
        }
        let Some(t) = private_state::read::<Transfer>(&file(self.transfer_path()?))? else {
            return Ok(desired);
        };
        if !t.current() {
            return Ok(desired);
        }
        if t.mode != self.launch_mode
            || t.config != rollback_binding(&record, &semantic_hash(c)?)
            || ![t.version.as_str(), t.target.as_str()]
                .contains(&znet_updater::VERSION.trim_start_matches('v'))
        {
            return Err(fail("升级时配置、版本或运行方式发生变化，请检查上次安装"));
        }
        let start = t.mode != "service" && desired && t.requested;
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
        let ready = self.launch_mode == "service"
            && !self.rollback_pending()
            && op.is_none()
            && !matches!(status.phase, Phase::Stopped | Phase::Stopping);
        Ok(json!({"service_protocol":2,"service_ready":ready,
            "instance_id":self.instance_id,"pid":std::process::id(),"launch_mode":self.launch_mode,
            "version":znet_updater::VERSION.trim_start_matches('v'),"state":local,
            "config":semantic_hash(&c)?,"auto_takeover":status.auto_takeover,"requested":status.takeover_requested,
            "strict":crate::desktop_links::configured(&c).next().is_some(),"overlay":status.overlay_running&&status.overlay_snapshot_fresh,
            "network_enabled":c.network.enabled,"handoff":op.map(|t|&t.id)}))
    }

    pub fn prepare_upgrade(&self, id: &str, mode: &str, version: &str) -> NetResult<Value> {
        let target = version.trim_start_matches('v');
        if !valid_id(id)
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
        // Snapshot an unverified request in the transfer BEFORE pausing.
        // A script-local flag would be lost if the installer were killed.
        let waiting = mode == "service"
            && old["state"] == "waiting"
            && old["requested"] == true
            && matches!(
                self.status().phase,
                Phase::Running | Phase::Starting | Phase::Paused | Phase::Degraded
            );
        if !waiting
            && !matches!(
                old["state"].as_str(),
                Some("running" | "paused" | "offline" | "dry-run")
            )
        {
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
        if mode == "service" {
            let mut record =
                private_state::read::<ServiceReceipt>(&receipt(path))?.unwrap_or_default();
            if record.rolling_back || record.transfer.as_ref().is_some_and(|last| last.id == id) {
                return Err(fail("后台操作号已使用或回滚尚未完成"));
            }
            record.prepared_v2 = Some(id.to_owned());
            private_state::save(&receipt(path), &record)?;
        }
        private_state::save(&file(path), &t)?;
        *self.handoff.active.lock().unwrap() = Some(t);
        self.invalidate_sync_transport();
        self.pause_for_upgrade();
        Ok(old)
    }

    /// A system service commits at the authenticated paused control plane.
    /// Standalone client handoffs still require the original data-plane proof.
    pub fn finish_upgrade(&self, id: &str, cancel: bool) -> NetResult<Value> {
        let _guard = self.takeover_intent.lock().unwrap();
        let _mutation = self.mutation.lock().unwrap();
        if self.reset_in_progress() || self.rollback_pending() {
            return Err(fail("正在修复网络或回滚后台"));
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
        let service = !same_owner && t.mode == "service";
        if service && report["state"] != "paused" {
            return Err(fail("后台尚未暂停或还原尚未完成"));
        }
        if !service
            && !same_owner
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
        if service && !cancel {
            let profile = self.transfer_path()?;
            let _lock = ConfigFileLock::acquire(profile)?;
            let path = receipt(profile);
            let mut record = private_state::read::<ServiceReceipt>(&path)?.unwrap_or_default();
            if record.rolling_back {
                return Err(fail("回滚尚未完成"));
            }
            // v1 cannot distinguish an installer pause from a concurrent
            // user off. Never write auto_takeover=true from a stale snapshot.
            record.committed = true;
            record.transfer = Some(t.clone());
            private_state::save(&path, &record)?;
            // Serialize marker removal with the installer's receipt probe.
            std::fs::remove_file(file(profile))?;
        } else {
            std::fs::remove_file(file(self.transfer_path()?))?;
        }
        let pending = report["state"] == "offline" || (t.was_online && report["overlay"] != true);
        *current = None;
        drop(current);
        if (same_owner || (service && !cancel)) && requested {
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
    // Generated by the pinned release binaries in test-service-migration.py.
    // Keep the originals intact for the two native installer re-entry tests.
    #[test]
    #[ignore = "requires v0.0.43 and v0.0.45 release checkouts"]
    fn consume_released_v1_transfers() {
        const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let root = PathBuf::from(std::env::var_os("ZNET_V1_DIR").unwrap());
        for case in [
            "normal",
            "off-before",
            "off-after",
            "expired",
            "rollback",
            "historical",
        ] {
            let source = root.join(case).join("config.toml");
            let p = profile();
            std::fs::copy(&source, &p.0).unwrap();
            let t = private_state::read::<Value>(&file(&source))
                .unwrap()
                .unwrap();
            assert_eq!(
                t["version"],
                if case == "historical" {
                    "0.0.43"
                } else {
                    "0.0.45"
                }
            );
            assert_eq!(t["id"], ID);
            crate::config::write_private_state(
                &file(&p.0),
                &std::fs::read_to_string(file(&source)).unwrap(),
            )
            .unwrap();
            assert_eq!(
                std::fs::read(file(&p.0)).unwrap(),
                std::fs::read(file(&source)).unwrap()
            );
            let check = check_file(&p.0).unwrap();
            assert_eq!(check["config"], t["config"]);
            assert_eq!(check["handoff_present"], true);
            if case == "expired" {
                assert_eq!(check["handoff_remaining_secs"], 0);
                assert_eq!(check["handoff_expired"], true);
            }
            if matches!(case, "expired" | "rollback" | "historical") {
                offline_service(&p.0, ID, "--rollback-service").unwrap();
                assert!(!file(&p.0).exists());
                offline_service(&p.0, ID, "--rollback-service").unwrap();
                assert_eq!(check_file(&p.0).unwrap()["rollback_v1_config"], t["config"]);
                if case == "rollback" {
                    let mut edited = ZnetConfig::load_validated(&p.0).unwrap();
                    edited.network.instance_name = "edited".into();
                    edited.save_atomic(&p.0).unwrap();
                    let current = check_file(&p.0).unwrap();
                    assert_ne!(current["config"], t["config"]);
                    assert_eq!(current["rollback_v1_config"], t["config"]);
                    assert!(offline_service(&p.0, ID, "--rollback-service").is_err());
                }
                let bytes = std::fs::read(&p.0).unwrap();
                end_rollback(&p.0, ID).unwrap();
                assert_eq!(std::fs::read(&p.0).unwrap(), bytes);
                assert_eq!(check_file(&p.0).unwrap()["rollback_v1_config"], "");
                assert!(!service_committed(&p.0, ID).unwrap());
            } else {
                offline_service(&p.0, ID, "--verify-service").unwrap();
                let candidate = launch(&p, "service").unwrap();
                assert_eq!(candidate.upgrade_status().unwrap()["handoff"], ID);
                assert!(!candidate.takeover_requested());
                assert_eq!(
                    candidate.finish_upgrade(ID, false).unwrap()["state"],
                    "verified"
                );
                assert!(service_committed(&p.0, ID).unwrap());
                assert!(offline_service(&p.0, ID, "--rollback-service").is_err());
            }
            assert!(!ZnetConfig::load(&p.0).unwrap().daemon.auto_takeover);
            let restarted = launch(&p, "service").unwrap();
            assert!(!restarted.takeover_requested());
            assert_eq!(restarted.upgrade_status().unwrap()["service_ready"], true);
        }
    }
    #[test]
    fn future_marker_is_not_proof_of_v1_expiry() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        let mut t = private_state::read::<Transfer>(&file(&p.0))
            .unwrap()
            .unwrap();
        t.created = now() + 3600;
        private_state::save(&file(&p.0), &t).unwrap();
        let status = check_file(&p.0).unwrap();
        assert_eq!(status["handoff_present"], true);
        assert_eq!(status["handoff_expired"], false);
    }
    #[test]
    fn service_transfer_survives_the_legacy_time_limit() {
        let p = profile();
        assert_eq!(check_file(&p.0).unwrap()["handoff_remaining_secs"], 0);
        let old = launch(&p, "service").unwrap();
        running(&old);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        drop(old);
        let check = check_file(&p.0).unwrap();
        assert!((1..=600).contains(&check["handoff_remaining_secs"].as_u64().unwrap()));
        assert!(!check.to_string().contains(OP));
        let path = file(&p.0);
        let mut marker = private_state::read::<Transfer>(&path).unwrap().unwrap();
        marker.created = now() - 600;
        private_state::save(&path, &marker).unwrap();
        assert_eq!(check_file(&p.0).unwrap()["handoff_remaining_secs"], 0);
        assert!(path.exists());
        assert_eq!(check_file(&p.0).unwrap()["handoff_present"], true);
        let new = launch(&p, "service").unwrap();
        assert_eq!(new.upgrade_status().unwrap()["handoff"], OP);
        assert!(!new.takeover_requested());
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
        assert!(!new.takeover_requested());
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
    fn service_commits_before_network_and_fault_survives_restart() {
        let p = profile();
        let old = launch(&p, "service").unwrap();
        running(&old);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        let new = launch(&p, "service").unwrap();
        assert!(!new.takeover_requested());
        new.set_phase(Phase::Degraded);
        assert!(new.finish_upgrade(OP, false).is_err());
        new.set_phase(Phase::Paused);
        assert_eq!(new.finish_upgrade(OP, false).unwrap()["state"], "verified");
        assert!(new.takeover_requested());
        assert!(service_committed(&p.0, OP).unwrap());
        assert_eq!(new.upgrade_status().unwrap()["service_ready"], true);
        assert!(offline_service(&p.0, OP, "--rollback-service").is_err());
        new.begin_network_trial().unwrap();
        assert!(!launch(&p, "service").unwrap().takeover_requested());
        new.fail_network_trial("no route").unwrap();
        assert!(ZnetConfig::load(&p.0).unwrap().daemon.auto_takeover);
        let retry = launch(&p, "service").unwrap();
        assert!(!retry.takeover_requested());
        retry.set_takeover_persisted(true).unwrap();
        retry.begin_network_trial().unwrap();
        running(&retry);
        retry.complete_network_trial().unwrap();
        assert!(launch(&p, "service").unwrap().takeover_requested());
        assert!(retry
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .is_err());
    }

    #[test]
    fn waiting_migration_only_resumes_if_preference_is_still_on() {
        for disable in [true, false] {
            let p = profile();
            let old = launch(&p, "service").unwrap();
            running(&old);
            old.set_network_verified(false);
            assert_eq!(old.upgrade_status().unwrap()["state"], "waiting");
            let accepted = old
                .prepare_upgrade(OP, "service", znet_updater::VERSION)
                .unwrap();
            assert_eq!(accepted["requested"], true);
            assert!(!old.takeover_requested());
            assert!(
                private_state::read::<Transfer>(&file(&p.0))
                    .unwrap()
                    .unwrap()
                    .requested
            );
            if disable {
                old.set_takeover_persisted(false).unwrap();
            }
            drop(old);
            // No installer flag survives the cut after prepare.
            offline_service(&p.0, OP, "--verify-service").unwrap();
            let new = launch(&p, "service").unwrap();
            assert!(!new.takeover_requested());
            new.finish_upgrade(OP, false).unwrap();
            assert_eq!(new.takeover_requested(), !disable);
        }
    }

    #[test]
    fn rollback_is_not_a_receipt_and_keeps_legacy_daemon_paused() {
        let p = profile();
        let old = launch(&p, "service").unwrap();
        running(&old);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        drop(old);
        // v1 only wrote the transfer. Simulate its on-disk layout.
        std::fs::remove_file(receipt(&p.0)).unwrap();
        offline_service(&p.0, OP, "--verify-service").unwrap();
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        assert!(!service_committed(&p.0, OP).unwrap());
        assert!(!ZnetConfig::load(&p.0).unwrap().daemon.auto_takeover);
        assert!(!file(&p.0).exists());
        assert!(offline_service(&p.0, OP, "--stage-service").is_err());
    }

    #[test]
    fn modern_rollback_preserves_preference_but_blocks_unattended_takeover() {
        let p = profile();
        let old = launch(&p, "service").unwrap();
        running(&old);
        old.prepare_upgrade(OP, "service", znet_updater::VERSION)
            .unwrap();
        drop(old);
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        assert_eq!(check_file(&p.0).unwrap()["rollback_v1_config"], "");
        end_rollback(&p.0, OP).unwrap();
        assert!(ZnetConfig::load(&p.0).unwrap().daemon.auto_takeover);
        assert!(!launch(&p, "service").unwrap().takeover_requested());
    }

    #[test]
    fn interrupted_rollback_is_replayable_only_for_its_original_operation() {
        let p = profile();
        let other = "ffffffffffffffffffffffffffffffff";
        offline_service(&p.0, OP, "--stage-service").unwrap();
        let mut transfer = private_state::read::<Transfer>(&file(&p.0))
            .unwrap()
            .unwrap();
        transfer.target = "0.0.1".into();
        private_state::save(&file(&p.0), &transfer).unwrap();
        // A newer package may roll back this operation but cannot commit it.
        assert!(offline_service(&p.0, OP, "--verify-service").is_err());
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        assert_eq!(check_file(&p.0).unwrap()["rollback_id"], OP);
        assert!(!launch(&p, "service").unwrap().takeover_requested());
        assert!(offline_service(&p.0, other, "--stage-service").is_err());
        assert!(end_rollback(&p.0, other).is_err());
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        end_rollback(&p.0, OP).unwrap();
        assert_eq!(check_file(&p.0).unwrap()["rollback_id"], "");
        offline_service(&p.0, other, "--stage-service").unwrap();
    }

    #[test]
    fn v1_pause_cannot_be_promoted_to_on_during_or_after_prepare() {
        for when in ["before", "after", "restart"] {
            let p = profile();
            let old = launch(&p, "service").unwrap();
            old.set_takeover_persisted(false).unwrap();
            if when == "before" {
                old.set_takeover_persisted(false).unwrap();
            }
            old.prepare_upgrade(OP, "service", znet_updater::VERSION)
                .unwrap();
            if when == "after" {
                old.set_takeover_persisted(false).unwrap();
            }
            drop(old);
            let new = launch(&p, "service").unwrap();
            if when == "restart" {
                new.set_takeover_persisted(false).unwrap();
            }
            new.finish_upgrade(OP, false).unwrap();
            assert!(!new.takeover_requested());
            assert!(!ZnetConfig::load(&p.0).unwrap().daemon.auto_takeover);
        }
    }

    #[test]
    fn live_service_is_read_only_until_installer_finishes_rollback() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        let restored = launch(&p, "service").unwrap();
        assert!(restored.service_handoff_pending());
        assert_eq!(restored.upgrade_status().unwrap()["service_ready"], false);
        assert!(restored.set_takeover_persisted(true).is_err());
        assert!(restored
            .reload_config(&ZnetConfig::load(&p.0).unwrap())
            .is_err());
        restored.set_takeover_persisted(false).unwrap();
        assert!(restored.rollback_pending());
        end_rollback(&p.0, OP).unwrap();
        assert!(!restored.service_handoff_pending());
        assert_eq!(restored.upgrade_status().unwrap()["service_ready"], true);
        restored.set_takeover_persisted(true).unwrap();
    }

    #[test]
    fn incomplete_commit_can_resume_but_unreadable_receipt_is_not_a_rejection() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        let marker = private_state::read::<Transfer>(&file(&p.0)).unwrap();
        let record = ServiceReceipt {
            committed: true,
            transfer: marker,
            ..Default::default()
        };
        private_state::save(&receipt(&p.0), &record).unwrap();
        assert!(!service_committed(&p.0, OP).unwrap());
        let resumed = launch(&p, "service").unwrap();
        resumed.finish_upgrade(OP, false).unwrap();
        assert!(service_committed(&p.0, OP).unwrap());
        std::fs::write(receipt(&p.0), b"{").unwrap();
        assert!(service_committed(&p.0, OP).is_err());
    }

    #[test]
    fn rollback_record_survives_interruption_before_marker_removal() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        let marker = private_state::read::<Transfer>(&file(&p.0)).unwrap();
        let record = ServiceReceipt {
            rolling_back: true,
            transfer: marker,
            ..Default::default()
        };
        private_state::save(&receipt(&p.0), &record).unwrap();
        assert!(end_rollback(&p.0, OP).is_err());
        let snapshot = check_file(&p.0).unwrap();
        assert_eq!(snapshot["rollback_v1_config"], "");
        assert_eq!(snapshot["rollback_id"], OP);
        assert_eq!(snapshot["handoff_present"], true);
        let restarted = launch(&p, "service").unwrap();
        assert_eq!(restarted.upgrade_status().unwrap()["handoff"], OP);
        assert!(!restarted.takeover_requested());
        drop(restarted);
        offline_service(&p.0, OP, "--rollback-service").unwrap();
        assert!(!file(&p.0).exists());
        assert!(!service_committed(&p.0, OP).unwrap());
        end_rollback(&p.0, OP).unwrap();
    }

    #[test]
    fn explicit_stop_and_retirement_are_scoped_to_one_interrupted_install() {
        for rolling in [false, true] {
            let p = profile();
            let before = std::fs::read(&p.0).unwrap();
            assert!(!record_service_stop(&p.0).unwrap());
            offline_service(&p.0, OP, "--stage-service").unwrap();
            assert!(offline_service(&p.0, "", "--retire-service").is_err());
            assert!(record_service_stop(&p.0).unwrap());
            if rolling {
                offline_service(&p.0, OP, "--rollback-service").unwrap();
            }
            assert_eq!(check_file(&p.0).unwrap()["stop_requested"], true);
            assert!(record_service_stop(&p.0).unwrap());
            for _ in 0..2 {
                offline_service(&p.0, "", "--retire-service").unwrap();
            }
            let info = check_file(&p.0).unwrap();
            assert_eq!(info["rollback_id"], "");
            assert_eq!(info["handoff_present"], false);
            assert!(!service_committed(&p.0, OP).unwrap());
            let next = "abcdef1234567890abcdef1234567890";
            offline_service(&p.0, next, "--stage-service").unwrap();
            assert_eq!(check_file(&p.0).unwrap()["stop_requested"], false);
            assert!(offline_service(&p.0, "", "--retire-service").is_err());
            launch(&p, "service")
                .unwrap()
                .finish_upgrade(next, false)
                .unwrap();
            assert!(service_committed(&p.0, next).unwrap());
            assert_eq!(std::fs::read(&p.0).unwrap(), before);
        }
    }

    #[test]
    fn uninstall_refuses_a_foreign_or_changed_operation() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        assert!(record_service_stop(&p.0).unwrap());
        let mut t = private_state::read::<Transfer>(&file(&p.0))
            .unwrap()
            .unwrap();
        t.mode = "standalone".into();
        private_state::save(&file(&p.0), &t).unwrap();
        assert!(record_service_stop(&p.0).is_err());
        assert!(retire_service(&p.0).is_err());
        t.mode = "service".into();
        t.id = private_state::new_id().unwrap();
        private_state::save(&file(&p.0), &t).unwrap();
        assert!(retire_service(&p.0).is_err());
        assert!(file(&p.0).exists());
    }

    #[test]
    fn emergency_reset_keeps_rollback_replayable_even_with_both_records() {
        for dual in [false, true] {
            let p = profile();
            let mut c = ZnetConfig::load(&p.0).unwrap();
            c.network.enabled = true;
            c.save_atomic(&p.0).unwrap();
            offline_service(&p.0, OP, "--stage-service").unwrap();
            let t = private_state::read::<Transfer>(&file(&p.0))
                .unwrap()
                .unwrap();
            offline_service(&p.0, OP, "--rollback-service").unwrap();
            if dual {
                private_state::save(&file(&p.0), &t).unwrap();
            }
            let state = launch(&p, "service").unwrap();
            state.set_network_reset_hook(Arc::new(|| znet_platform::NetworkResetReport {
                executed: vec!["mock cleanup".into()],
                succeeded: 1,
                warnings: vec![],
            }));
            let response = crate::handle(&state, &crate::Request::ResetNetwork);
            assert!(response.is_ok(), "{:?}", response.error);
            assert_eq!(response.data.unwrap()["system_reset_executed"], true);
            assert!(state.add_fake_ip_filter("corp.example").is_err());
            assert!(state.finish_upgrade(OP, true).is_err());
            drop(state);
            let info = check_file(&p.0).unwrap();
            assert_eq!(info["handoff_present"], dual);
            assert_eq!(info["rollback_id"], OP);
            assert_eq!(info["rollback_config"], t.config);
            assert_ne!(info["config"], t.config);
            assert_eq!(info["network_enabled"], false);
            assert_eq!(info["auto_takeover"], false);
            assert!(!launch(&p, "service").unwrap().takeover_requested());
            let mut edited = ZnetConfig::load(&p.0).unwrap();
            edited.network.instance_name = "edited".into();
            edited.save_atomic(&p.0).unwrap();
            assert!(offline_service(&p.0, OP, "--rollback-service").is_err());
            c.network.enabled = false;
            c.daemon.auto_takeover = false;
            c.save_atomic(&p.0).unwrap();
            offline_service(&p.0, OP, "--rollback-service").unwrap();
            end_rollback(&p.0, OP).unwrap();
            assert!(!launch(&p, "service").unwrap().takeover_requested());
        }
    }

    #[test]
    fn stopped_service_requires_matching_operation_even_after_expiry() {
        let p = profile();
        offline_service(&p.0, OP, "--stage-service").unwrap();
        let mut t = private_state::read::<Transfer>(&file(&p.0))
            .unwrap()
            .unwrap();
        t.created = 0;
        private_state::save(&file(&p.0), &t).unwrap();
        let new = launch(&p, "service").unwrap();
        assert!(!new.takeover_requested());
        assert!(offline_service(
            &p.0,
            "ffffffffffffffffffffffffffffffff",
            "--rollback-service"
        )
        .is_err());
        new.set_takeover_persisted(false).unwrap();
        new.finish_upgrade(OP, false).unwrap();
        assert!(!new.takeover_requested());
    }

    #[test]
    fn a_new_takeover_cannot_inherit_an_old_health_check() {
        let p = profile();
        let state = launch(&p, "service").unwrap();
        running(&state);
        assert_eq!(state.upgrade_status().unwrap()["state"], "running");
        state.set_phase(Phase::Restoring);
        assert!(state
            .prepare_upgrade(OP, "service", znet_updater::VERSION)
            .is_err());
        state.set_restore_error(None);
        state.set_takeover_active(true);
        state.set_phase(Phase::Running);
        assert_eq!(state.upgrade_status().unwrap()["state"], "waiting");
        assert!(!state.network_verified());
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
