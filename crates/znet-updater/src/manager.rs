use crate::{
    http::Client,
    manifest::{platform, Manifest},
    verify, Result, BETA_FEED, DEFAULT_FEED, PUBLIC_KEY, VERSION,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

#[path = "manager_desktop.rs"]
mod desktop;
pub use desktop::desktop_staging;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub channel: String,
    pub auto_check: bool,
    pub check_interval_hours: u64,
    #[serde(deserialize_with = "deserialize_feed")]
    pub feed_url: String,
    #[serde(deserialize_with = "deserialize_fallbacks")]
    pub fallback_urls: Vec<String>,
    pub ignored_version: Option<String>,
}

const OLD_STABLE: &str = "https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json";
const OLD_BETA: &str = "https://github.com/Alioth-AI/z-net/releases/download/beta/beta.json";

// Only the exact previous built-ins are aliases. Never rewrite arbitrary URLs.
fn migrate_feed(raw: String) -> String {
    match raw.as_str() {
        OLD_STABLE => DEFAULT_FEED.into(),
        OLD_BETA => BETA_FEED.into(),
        _ => raw,
    }
}

fn deserialize_feed<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    String::deserialize(d).map(migrate_feed)
}

fn deserialize_fallbacks<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    Ok(Vec::<String>::deserialize(d)?
        .into_iter()
        .map(migrate_feed)
        .collect())
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            channel: "stable".into(),
            auto_check: true,
            check_interval_hours: 24,
            feed_url: DEFAULT_FEED.into(),
            fallback_urls: Vec::new(),
            ignored_version: None,
        }
    }
}
impl UpdateConfig {
    /// Only for znet.toml. A rolled-back daemon rejects new URLs at startup.
    /// Omit the default and preserve explicit legacy choices using its aliases.
    pub fn serialize_saved<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        fn alias(url: &str) -> &str {
            match url {
                DEFAULT_FEED => OLD_STABLE,
                BETA_FEED => OLD_BETA,
                _ => url,
            }
        }
        let mut fields = serializer.serialize_map(None)?;
        fields.serialize_entry("enabled", &self.enabled)?;
        fields.serialize_entry("channel", &self.channel)?;
        fields.serialize_entry("auto_check", &self.auto_check)?;
        fields.serialize_entry("check_interval_hours", &self.check_interval_hours)?;
        if let Some(version) = &self.ignored_version {
            fields.serialize_entry("ignored_version", version)?;
        }
        if self.feed_url != DEFAULT_FEED {
            fields.serialize_entry("feed_url", alias(&self.feed_url))?;
        }
        if !self.fallback_urls.is_empty() {
            let urls: Vec<_> = self.fallback_urls.iter().map(|url| alias(url)).collect();
            fields.serialize_entry("fallback_urls", &urls)?;
        }
        fields.end()
    }

    pub fn validate(&self) -> Result<()> {
        if !["stable", "beta"].contains(&self.channel.as_str())
            || self.check_interval_hours == 0
            || self.check_interval_hours > 8760
        {
            return Err("invalid update channel/interval".into());
        }
        for raw in std::iter::once(&self.feed_url).chain(&self.fallback_urls) {
            verify::feed_url(raw)?;
        }
        Ok(())
    }
    pub fn feed(&self) -> &str {
        if self.channel == "beta" && self.feed_url == DEFAULT_FEED {
            BETA_FEED
        } else {
            &self.feed_url
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub state: String,
    pub current_version: String,
    pub manifest: Option<Manifest>,
    pub downloaded: u64,
    pub total: u64,
    pub path: Option<PathBuf>,
    pub platform: Option<String>,
    pub error: Option<String>,
    pub signature_verified: bool,
    #[serde(default)]
    pub signature_present: bool,
    #[serde(default)]
    pub service_update_ready: bool,
    pub last_check: u64,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            state: "idle".into(),
            current_version: VERSION.into(),
            manifest: None,
            downloaded: 0,
            total: 0,
            path: None,
            platform: None,
            error: None,
            signature_verified: false,
            signature_present: false,
            service_update_ready: false,
            last_check: 0,
        }
    }
}
/// Snapshot 只用于展示，下载只接受与验签时的源绑定的清单。
#[derive(Clone)]
struct VerifiedManifest {
    manifest: Manifest,
    feed: Url,
    raw: Vec<u8>,
    signature: String,
}

impl VerifiedManifest {
    fn verify(
        bytes: &[u8],
        sig: Option<&str>,
        key: &str,
        feed: Url,
        channel: &str,
    ) -> Result<Self> {
        verify::signature(bytes, sig, key)?;
        let manifest = Manifest::parse(bytes)?;
        if manifest.channel != channel {
            return Err("manifest channel mismatch".into());
        }
        for asset in manifest.platforms.values() {
            verify::url(&asset.url, &feed)?;
        }
        Ok(Self {
            manifest,
            feed,
            raw: bytes.to_vec(),
            signature: sig.ok_or("missing signature")?.to_owned(),
        })
    }
}

#[derive(Clone)]
pub struct Manager {
    inner: Arc<Mutex<Snapshot>>,
    cancel: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
    directory: PathBuf,
    private_staging: bool,
    verified: Arc<Mutex<Option<VerifiedManifest>>>,
    public_key: Arc<str>,
    client: Option<Client>,
}
struct Busy(Arc<AtomicBool>);
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
impl Manager {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Snapshot::default())),
            cancel: Arc::new(AtomicBool::new(false)),
            busy: Arc::new(AtomicBool::new(false)),
            directory,
            private_staging: false,
            verified: Arc::new(Mutex::new(None)),
            public_key: PUBLIC_KEY.into(),
            client: None,
        }
    }
    pub fn with_client(mut self, client: Client) -> Self {
        self.client = Some(client);
        self
    }
    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }
    /// Serialize a persisted configuration change with checking/downloading.
    pub fn configure(&self, persist: impl FnOnce() -> Result<()>) -> Result<()> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("update operation already running".into());
        }
        let _busy = Busy(self.busy.clone());
        persist()?;
        *self.verified.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.edit(|s| {
            let last = s.last_check;
            *s = Snapshot::default();
            s.last_check = last;
        });
        Ok(())
    }
    pub fn start_check(&self, config: UpdateConfig) -> Result<()> {
        config.validate()?;
        verify::require_key(&self.public_key)?;
        let busy = self.begin("checking")?;
        let manager = self.clone();
        tokio::spawn(async move {
            let result = manager.cancellable(manager.check_inner(&config)).await;
            let _ = manager.failure(result);
            drop(busy);
        });
        Ok(())
    }
    pub fn start_download(&self, platform: Option<String>) -> Result<()> {
        self.start_component_download(platform, VERSION.to_owned())
    }

    /// A desktop UI may be older than the independently installed daemon.
    /// This affects only eligibility to download a signed local desktop asset.
    pub fn start_client_download(&self, platform: Option<String>, current: String) -> Result<()> {
        if !cfg!(any(windows, target_os = "macos")) {
            return Err("desktop updates unavailable".into());
        }
        current.parse::<crate::Version>()?;
        self.start_component_download(platform, current)
    }

    fn start_component_download(&self, platform: Option<String>, current: String) -> Result<()> {
        verify::require_key(&self.public_key)?;
        let busy = self.begin("downloading")?;
        let manager = self.clone();
        tokio::spawn(async move {
            let result = manager.download_inner(platform.as_deref(), &current).await;
            let _ = manager.failure(result);
            drop(busy);
        });
        Ok(())
    }
    async fn cancellable<T>(
        &self,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {result=&mut work => return result, _=tokio::time::sleep(std::time::Duration::from_millis(100)) => self.cancelled()?,}
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn edit(&self, f: impl FnOnce(&mut Snapshot)) {
        f(&mut self.inner.lock().unwrap_or_else(|e| e.into_inner()));
    }
    fn begin(&self, state: &str) -> Result<Busy> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("update operation already running".into());
        }
        self.cancel.store(false, Ordering::SeqCst);
        self.edit(|s| {
            s.state = state.into();
            s.error = None;
        });
        Ok(Busy(self.busy.clone()))
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
    fn cancelled(&self) -> Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            Err("update cancelled".into())
        } else {
            Ok(())
        }
    }
    fn failure<T>(&self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r {
            self.edit(|s| {
                s.state = "failed".into();
                s.error = Some(e.clone());
            });
        }
        r
    }
    pub async fn check(&self, config: &UpdateConfig) -> Result<Snapshot> {
        let _busy = self.begin("checking")?;
        let result = self.cancellable(self.check_inner(config)).await;
        self.failure(result)
    }
    async fn check_inner(&self, config: &UpdateConfig) -> Result<Snapshot> {
        *self.verified.lock().unwrap_or_else(|e| e.into_inner()) = None;
        config.validate()?;
        if !config.enabled {
            return Err("updates disabled".into());
        }
        self.edit(|s| {
            s.manifest = None;
            s.path = None;
            s.platform = None;
            s.signature_verified = false;
            s.signature_present = false;
            s.service_update_ready = false;
            s.downloaded = 0;
            s.total = 0;
        });
        verify::require_key(&self.public_key)?;
        let client = self.client.clone().unwrap_or_default();
        let mut last = "no feed".to_owned();
        for raw in
            std::iter::once(config.feed()).chain(config.fallback_urls.iter().map(String::as_str))
        {
            self.cancelled()?;
            let feed = verify::feed_url(raw)?;
            let result = self.check_feed(&client, feed, &config.channel).await;
            match result {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
    async fn check_feed(&self, client: &Client, feed: Url, channel: &str) -> Result<Snapshot> {
        let bytes = client.bytes(feed.as_str(), &feed, 1024 * 1024).await?;
        let mut signature_url = feed.clone();
        signature_url.set_path(&format!("{}.sig", feed.path()));
        let sig = client
            .bytes(signature_url.as_str(), &feed, 4096)
            .await
            .map_err(|e| format!("manifest signature download failed: {e}"))?;
        let sig = std::str::from_utf8(&sig).map_err(|_| "invalid manifest signature encoding")?;
        let verified =
            VerifiedManifest::verify(&bytes, Some(sig), &self.public_key, feed, channel)?;
        let manifest = verified.manifest.clone();
        let newer = verify::newer(&manifest.version, VERSION)?;
        self.cancelled()?;
        *self.verified.lock().unwrap_or_else(|e| e.into_inner()) = Some(verified);
        self.edit(|s| {
            s.state = if newer { "available" } else { "up-to-date" }.into();
            s.total = platform(std::env::consts::OS, std::env::consts::ARCH, false)
                .ok()
                .and_then(|key| manifest.platforms.get(key))
                .map(|a| a.size)
                .unwrap_or(0);
            s.service_update_ready = platform(std::env::consts::OS, std::env::consts::ARCH, false)
                .is_ok_and(|key| verify::service_metadata(&manifest, key).is_ok());
            s.manifest = Some(manifest);
            s.signature_verified = true;
            s.signature_present = true;
            s.last_check = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
        });
        Ok(self.snapshot())
    }
    pub async fn download(&self, requested: Option<&str>) -> Result<Snapshot> {
        let _busy = self.begin("downloading")?;
        let result = self.download_inner(requested, VERSION).await;
        self.failure(result)
    }
    async fn download_inner(&self, requested: Option<&str>, current: &str) -> Result<Snapshot> {
        verify::require_key(&self.public_key)?;
        let verified = self
            .verified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or("check for updates first")?;
        let VerifiedManifest { manifest, feed, .. } = &verified;
        if !verify::newer(&manifest.version, current)? {
            return Err("refusing same version or downgrade".into());
        }
        let key = requested.unwrap_or(platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            false,
        )?);
        if platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            key.ends_with("installer"),
        )? != key
        {
            return Err("asset platform mismatch".into());
        }
        let asset = manifest
            .platforms
            .get(key)
            .ok_or("release has no asset for this platform")?;
        self.prepare_directory()?;
        let path = desktop::archive(&self.directory, key, &asset.sha256);
        let service_ready = verify::service_metadata(manifest, key).is_ok();
        self.edit(|s| s.service_update_ready = service_ready);
        if path.is_symlink() || (path.exists() && !path.is_file()) {
            return Err("unsafe staged archive".into());
        }
        self.cancelled()?;
        if path.exists() && verify::file(&path, &asset.sha256, asset.size).is_ok() {
            self.cancelled()?;
            if key != "linux-x86_64" && !self.private_staging {
                verified.persist(&path)?;
            }
            self.edit(|s| {
                s.path = Some(path);
                s.state = "ready".into();
                s.platform = Some(key.into());
                s.total = asset.size;
                s.downloaded = asset.size;
            });
            return Ok(self.snapshot());
        }
        let part = desktop::temporary(&path)?;
        self.edit(|s| {
            s.path = None;
            s.total = asset.size;
            s.downloaded = 0;
            s.platform = Some(key.into());
        });
        let client = self.client.clone().unwrap_or_default();
        let result = async {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part)
                .map_err(|e| e.to_string())?;
            self.cancellable(client.get(&asset.url, feed, asset.size, &mut out, |n| {
                self.cancelled()?;
                self.edit(|s| s.downloaded = n);
                Ok(())
            }))
            .await?;
            out.sync_all().map_err(|e| e.to_string())?;
            drop(out);
            self.cancelled()?;
            self.edit(|s| s.state = "verifying".into());
            verify::file(&part, &asset.sha256, asset.size)?;
            self.cancelled()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| e.to_string())?;
            }
            std::fs::rename(&part, &path).map_err(|e| e.to_string())?;
            if let Ok(entries) = std::fs::read_dir(&self.directory) {
                for entry in entries.flatten() {
                    let candidate = entry.path();
                    // Keep signed pairs for interrupted cross-restart handoffs.
                    if candidate != path
                        && candidate.is_file()
                        && candidate
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|name| {
                                let Some((digest, _)) = name.split_once('-') else {
                                    return false;
                                };
                                crate::manifest::valid_digest(digest)
                                    && desktop::archive(&self.directory, key, digest) == candidate
                            })
                    {
                        let _ = std::fs::remove_file(candidate);
                    }
                }
            }
            if key != "linux-x86_64" && !self.private_staging {
                verified.persist(&path)?;
            }
            self.edit(|s| {
                s.path = Some(path);
                s.state = "ready".into();
            });
            Ok(self.snapshot())
        }
        .await;
        if result.is_err() {
            let _ = std::fs::remove_file(part);
        }
        result
    }
    fn prepare_directory(&self) -> Result<()> {
        if self.private_staging {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .recursive(true)
                .create(&self.directory)
                .map_err(|e| e.to_string())?;
            if self.directory.is_symlink() || !self.directory.is_dir() {
                return Err("unsafe private staging directory".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::metadata(&self.directory)
                    .map_err(|e| e.to_string())?
                    .permissions()
                    .mode()
                    & 0o022
                    != 0
                {
                    return Err("private cache is writable by other users".into());
                }
            }
            return Ok(());
        }
        if !self.directory.exists() {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o755);
            }
            #[cfg(windows)]
            {
                builder.recursive(true);
            }
            builder.create(&self.directory).map_err(|e| e.to_string())?;
        }
        if self.directory.is_symlink() {
            return Err("unsafe staging directory".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::metadata(&self.directory)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o022
                != 0
            {
                return Err("staging directory is writable by other users".into());
            }
            // Privileged services stage read-only archives for the desktop user.
            std::fs::set_permissions(&self.directory, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
            if is_not_world_traversable(&self.directory) {
                return Err(format!(
                    "staging directory is not traversable by desktop user: {}",
                    self.directory.display()
                ));
            }
        }
        Ok(())
    }
}
fn is_windows_service_temp_dir(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    normalized.contains("\\windows\\temp")
        || normalized.contains("\\windows\\systemtemp")
        || normalized.contains("\\systemprofile\\appdata\\local\\temp")
}

fn is_macos_root_temp_dir(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/var/folders/zz/") || s.starts_with("/private/var/folders/zz/")
}

/// 判断目录自身及其完整祖先链（直到 `/`）是否都可被其他用户穿越，且为真实目录。
/// 任一祖先权限缺失、元数据读取失败或不是目录都返回 `false`（保守处理）。
#[cfg(unix)]
fn is_world_traversable_dir(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    for ancestor in path.ancestors() {
        let Ok(meta) = std::fs::metadata(ancestor) else {
            return false;
        };
        if !meta.is_dir() || meta.permissions().mode() & 0o001 == 0 {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn is_not_world_traversable(path: &Path) -> bool {
    // 必须同时校验原路径祖先链（GUI 实际用来访问的路径）和 canonicalize 后的真实目标祖先链，
    // 防止 `/private_dir/link -> /tmp/public_dir` 或 `/public_dir/link -> /private_dir/child` 任一方向漏检。
    if !is_world_traversable_dir(path) {
        return true;
    }
    match std::fs::canonicalize(path) {
        Ok(resolved) => !is_world_traversable_dir(&resolved),
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn is_not_world_traversable(_path: &Path) -> bool {
    false
}

fn is_usable_shared_dir(candidate: &Path) -> bool {
    if is_not_world_traversable(candidate) {
        return false;
    }
    use ring::rand::SecureRandom;
    let mut nonce = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut nonce).is_err() {
        return false;
    }
    let probe = candidate.join(format!(".znet-stage-probe-{}", hex::encode(nonce)));
    match std::fs::create_dir(&probe) {
        Ok(()) => {
            let _ = std::fs::remove_dir(&probe);
            true
        }
        Err(_) => false,
    }
}

fn shared_unix_temp_dir() -> PathBuf {
    for candidate in [Path::new("/private/tmp"), Path::new("/tmp")] {
        if is_usable_shared_dir(candidate) {
            return candidate.to_path_buf();
        }
    }
    // 极端环境下两个候选都不可用：退回 `/tmp`，后续创建暂存目录时会显式返回错误。
    PathBuf::from("/tmp")
}

fn staging_base(temp_dir: &Path, exe_dir: Option<&Path>, windows: bool) -> PathBuf {
    if windows {
        if is_windows_service_temp_dir(temp_dir) {
            if let Some(dir) = exe_dir {
                return dir.join("updates");
            }
        }
        return temp_dir.to_path_buf();
    }
    if is_macos_root_temp_dir(temp_dir) || is_not_world_traversable(temp_dir) {
        return shared_unix_temp_dir();
    }
    temp_dir.to_path_buf()
}

pub fn default_staging() -> PathBuf {
    use ring::rand::SecureRandom;
    let mut nonce = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .expect("system random source");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf));
    let base = staging_base(&std::env::temp_dir(), exe_dir.as_deref(), cfg!(windows));
    base.join(format!("znet-update-{}", hex::encode(nonce)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::{response, server};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    #[tokio::test]
    async fn staging_cancel_hash_and_reuse() {
        let Ok(key) = platform(std::env::consts::OS, std::env::consts::ARCH, false) else {
            return;
        };
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let directory = default_staging();
        let routes = BTreeMap::from([("/asset".into(), response(b"fixture"))]);
        let (client, feed, handle) = server(routes).await;
        let signing = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut manager = Manager::new(directory.clone()).with_client(client);
        manager.public_key = hex::encode(signing.public_key().as_ref()).into();
        let install = |path: &str, sha256: String| {
            let manifest = Manifest {
                schema_version: 1,
                version: "999999.0.0".into(),
                tag: "v999999.0.0".into(),
                channel: "stable".into(),
                pub_date: "".into(),
                notes: "".into(),
                platforms: BTreeMap::from([(
                    key.into(),
                    crate::manifest::Asset {
                        url: feed.join(path).unwrap().into(),
                        sha256,
                        size: 7,
                        service_files: None,
                    },
                )]),
            };
            let bytes = serde_json::to_vec(&manifest).unwrap();
            let sig = hex::encode(signing.sign(&bytes).as_ref());
            let verified = VerifiedManifest::verify(
                &bytes,
                Some(&sig),
                &manager.public_key,
                feed.clone(),
                "stable",
            )
            .unwrap();
            *manager.verified.lock().unwrap() = Some(verified);
        };
        install("/asset", hex::encode(Sha256::digest(b"fixture")));
        let ready = manager.download(None).await.unwrap();
        assert_eq!(ready.state, "ready");
        assert_eq!(
            std::fs::read(ready.path.as_ref().unwrap()).unwrap(),
            b"fixture"
        );
        let again = manager.download(None).await.unwrap();
        assert_eq!(ready.path, again.path);
        let path = ready.path.unwrap();
        if key != "linux-x86_64" {
            let mut name = path.as_os_str().to_owned();
            name.push(".json");
            std::fs::remove_file(&name).unwrap();
            name.push(".sig");
            std::fs::remove_file(&name).unwrap();
        }
        std::fs::remove_file(path).unwrap();
        install("/asset", "0".repeat(64));
        assert!(manager
            .download(None)
            .await
            .unwrap_err()
            .contains("SHA-256"));
        assert_eq!(manager.snapshot().state, "failed");
        install("/slow", "0".repeat(64));
        manager.start_download(None).unwrap();
        assert!(manager.start_download(None).is_err());
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        manager.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while manager.is_busy() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(manager.snapshot().error.unwrap().contains("cancelled"));
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        std::fs::remove_dir_all(directory).unwrap();
        handle.abort();
    }
    #[tokio::test]
    async fn disabled_and_invalid_config() {
        let manager = Manager::new(default_staging());
        let config = UpdateConfig {
            enabled: false,
            ..Default::default()
        };
        assert!(manager
            .check(&config)
            .await
            .unwrap_err()
            .contains("disabled"));
        assert!(UpdateConfig {
            feed_url: "http://bad".into(),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert_eq!(
            UpdateConfig {
                channel: "beta".into(),
                ..Default::default()
            }
            .feed(),
            BETA_FEED
        );
    }
}

#[cfg(test)]
mod feed_tests {
    use super::*;
    use crate::http::tests::{response, server};
    use std::collections::BTreeMap;

    #[test]
    fn built_in_feeds_use_the_source_repository() {
        let mut config: UpdateConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            config.feed(),
            "https://github.com/zhzh-zodiac/z-net/releases/latest/download/latest.json"
        );
        config.channel = "beta".into();
        assert_eq!(
            config.feed(),
            "https://github.com/zhzh-zodiac/z-net/releases/download/beta/beta.json"
        );
        for channel in ["stable", "beta"] {
            let config: UpdateConfig = serde_json::from_value(serde_json::json!({
                "channel": channel,
                "feed_url": "https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json",
                "fallback_urls": ["https://github.com/Alioth-AI/z-net/releases/download/beta/beta.json"],
            })).unwrap();
            config.validate().unwrap();
            assert_eq!(
                config.feed(),
                if channel == "beta" {
                    BETA_FEED
                } else {
                    DEFAULT_FEED
                }
            );
            assert_eq!(config.fallback_urls, [BETA_FEED]);
            assert!(!serde_json::to_string(&config)
                .unwrap()
                .contains("Alioth-AI"));
        }
        let unexpected: UpdateConfig = serde_json::from_value(serde_json::json!({
            "feed_url": "https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json?other"
        })).unwrap();
        assert!(unexpected.validate().is_err());
    }

    #[tokio::test]
    async fn manifest_check_and_missing_signature_policy() {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "version": "999999.0.0", "tag": "v999999.0.0",
            "channel": "stable", "pub_date": "2026-12-14T00:00:00Z", "notes": "notes",
            "platforms": {"linux-x86_64": {
                "url": "https://github.com/zhzh-zodiac/z-net/asset",
                "size": 1,
                "sha256": "a".repeat(64)
            }}
        }))
        .unwrap();
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut manager = Manager::new(default_staging());
        manager.public_key = hex::encode(key.public_key().as_ref()).into();
        for data in [None, Some(b"tampered".as_slice()), Some(bytes.as_slice())] {
            let mut routes = BTreeMap::from([("/latest.json".into(), response(&bytes))]);
            if let Some(data) = data {
                let sig = hex::encode(key.sign(data).as_ref());
                routes.insert("/latest.json.sig".into(), response(sig.as_bytes()));
            }
            let (client, feed, handle) = server(routes).await;
            let result = manager.check_feed(&client, feed, "stable").await;
            handle.abort();
            if data == Some(bytes.as_slice()) {
                let snapshot = result.unwrap();
                assert!(snapshot.signature_verified && snapshot.signature_present);
                assert_eq!(snapshot.state, "available");
                manager.configure(|| Ok(())).unwrap();
            } else {
                assert!(result.unwrap_err().contains("signature"));
            }
            assert!(manager
                .download(None)
                .await
                .unwrap_err()
                .contains("check for updates"));
        }
    }

    #[tokio::test]
    async fn no_key_allows_startup_but_blocks_all_update_entry_points() {
        let mut manager = Manager::new(default_staging());
        manager.public_key = "".into();
        let config = UpdateConfig::default();
        config.validate().unwrap();
        let message = "updater public key is not configured";
        assert_eq!(manager.check(&config).await.unwrap_err(), message);
        assert_eq!(manager.download(None).await.unwrap_err(), message);
        assert_eq!(manager.start_check(config).unwrap_err(), message);
        assert_eq!(manager.start_download(None).unwrap_err(), message);
        assert!(UpdateConfig {
            fallback_urls: vec!["https://evil.test/latest.json".into()],
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn windows_service_temp_dir_stages_under_exe_updates() {
        let exe_dir = Path::new(r"C:\Program Files\z-net");
        assert_eq!(
            staging_base(Path::new(r"C:\Windows\TEMP"), Some(exe_dir), true),
            exe_dir.join("updates")
        );
        assert_eq!(
            staging_base(Path::new(r"C:\Windows\SystemTemp"), Some(exe_dir), true),
            exe_dir.join("updates")
        );
        assert_eq!(
            staging_base(
                Path::new(r"C:\Windows\System32\config\systemprofile\AppData\Local\Temp"),
                Some(exe_dir),
                true
            ),
            exe_dir.join("updates")
        );
        let user_temp = Path::new(r"C:\Users\alice\AppData\Local\Temp");
        assert_eq!(
            staging_base(user_temp, Some(exe_dir), true),
            user_temp.to_path_buf()
        );
        assert_eq!(
            staging_base(
                Path::new("/tmp"),
                Some(Path::new("/usr/local/libexec/znet")),
                false
            ),
            PathBuf::from("/tmp")
        );
        let shared = shared_unix_temp_dir();
        assert_eq!(
            staging_base(
                Path::new("/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T"),
                Some(Path::new("/usr/local/libexec/znet")),
                false
            ),
            shared
        );
        assert_eq!(
            staging_base(
                Path::new("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T"),
                Some(Path::new("/usr/local/libexec/znet")),
                false
            ),
            shared
        );
    }

    #[cfg(unix)]
    fn unique_test_dir(tag: &str) -> PathBuf {
        use ring::rand::SecureRandom;
        let mut nonce = [0u8; 8];
        ring::rand::SystemRandom::new().fill(&mut nonce).unwrap();
        shared_unix_temp_dir().join(format!("znet-{tag}-{}", hex::encode(nonce)))
    }

    #[cfg(unix)]
    #[test]
    fn unix_non_traversable_temp_dir_falls_back_to_shared_tmp() {
        use std::os::unix::fs::PermissionsExt;
        let private_dir = unique_test_dir("private-self");
        std::fs::create_dir_all(&private_dir).unwrap();
        std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let chosen = staging_base(&private_dir, None, false);
        assert_eq!(chosen, shared_unix_temp_dir());
        let _ = std::fs::remove_dir_all(&private_dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_child_dir_under_private_parent_falls_back_to_shared_tmp() {
        use std::os::unix::fs::PermissionsExt;
        let parent = unique_test_dir("private-parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        // 对照：父子均 0755 且位于可穿越共享目录下时不回退。
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(staging_base(&child, None, false), child);

        // 父目录改为 0700 后，尽管子目录仍 0755，应识别祖先不可穿越并回退。
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let chosen = staging_base(&child, None, false);
        assert_eq!(chosen, shared_unix_temp_dir());
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_to_private_parent_child_falls_back_to_shared_tmp() {
        use std::os::unix::fs::PermissionsExt;
        let base = unique_test_dir("symlink");
        let parent = base.join("parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&child, &link).unwrap();
        let chosen = staging_base(&link, None, false);
        assert_eq!(chosen, shared_unix_temp_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_inside_private_parent_to_public_target_falls_back() {
        use std::os::unix::fs::PermissionsExt;
        let public_target = unique_test_dir("public-target");
        let private_parent = unique_test_dir("private-link-parent");
        std::fs::create_dir_all(&public_target).unwrap();
        std::fs::create_dir_all(&private_parent).unwrap();
        std::fs::set_permissions(&public_target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&private_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = private_parent.join("link");
        std::os::unix::fs::symlink(&public_target, &link).unwrap();
        let chosen = staging_base(&link, None, false);
        assert_eq!(chosen, shared_unix_temp_dir());
        let _ = std::fs::remove_dir_all(&private_parent);
        let _ = std::fs::remove_dir_all(&public_target);
    }

    #[cfg(unix)]
    #[test]
    fn unix_missing_temp_dir_falls_back_conservatively() {
        let missing = unique_test_dir("missing");
        assert!(!missing.exists());
        let chosen = staging_base(&missing, None, false);
        assert_eq!(chosen, shared_unix_temp_dir());
    }
}
