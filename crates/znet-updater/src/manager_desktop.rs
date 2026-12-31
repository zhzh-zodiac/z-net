//! Ordinary-user desktop updates. No daemon, installer or service IPC here.
//! A second CLI process can resume the exact check even without connectivity.
use super::*;
use std::io::{Read, Write};

pub fn desktop_staging() -> Result<PathBuf> {
    let (base, suffix) = match std::env::consts::OS {
        "macos" => ("HOME", "Library/Caches/z-net/updates"),
        "windows" => ("LOCALAPPDATA", "z-net/updates"),
        _ => return Err("desktop updates unavailable".into()),
    };
    let root = std::env::var_os(base)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("missing user update directory")?;
    Ok(root.join(suffix))
}

pub(super) fn archive(directory: &Path, key: &str, digest: &str) -> PathBuf {
    let ext = if key.ends_with("installer") {
        "exe"
    } else if key.ends_with("portable") {
        "zip"
    } else {
        "tar.gz"
    };
    directory.join(format!("{digest}-{key}.{ext}"))
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(super) fn temporary(path: &Path) -> Result<PathBuf> {
    use ring::rand::SecureRandom;
    let mut nonce = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "random source unavailable")?;
    Ok(path.with_extension(format!("{}.part", hex::encode(nonce))))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = temporary(path)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|e| e.to_string())
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > limit {
        return Err("invalid cached update metadata".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut data))
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > limit {
        return Err("oversized cached update metadata".into());
    }
    Ok(data)
}

impl VerifiedManifest {
    pub(super) fn persist(&self, path: &Path) -> Result<()> {
        // A torn pair after a crash will never verify. A fresh check repairs it.
        write_atomic(&sidecar(path, ".json"), &self.raw)?;
        write_atomic(&sidecar(path, ".json.sig"), self.signature.as_bytes())
    }

    fn cached(path: &Path, config: &UpdateConfig, key: &str) -> Result<Self> {
        let bytes = read_limited(&sidecar(path, ".json"), 1024 * 1024)?;
        let sig = read_limited(&sidecar(path, ".json.sig"), 4096)?;
        let sig = std::str::from_utf8(&sig).map_err(|_| "invalid cached signature encoding")?;
        Self::verify(
            &bytes,
            Some(sig),
            key,
            verify::feed_url(config.feed())?,
            &config.channel,
        )
    }
}

impl Manager {
    /// Run on a dedicated ordinary-user manager. `digest` pins a previous
    /// check for a download, never allowing a newer feed to change the choice.
    pub async fn desktop_update(
        mut self,
        config: &UpdateConfig,
        key: &str,
        current: &str,
        download: bool,
        digest: Option<&str>,
    ) -> Result<Snapshot> {
        config.validate()?;
        if !config.enabled || !cfg!(any(windows, target_os = "macos")) {
            return Err("desktop updates unavailable".into());
        }
        if platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            key.ends_with("-installer"),
        )? != key
        {
            return Err("asset platform mismatch".into());
        }
        current.parse::<crate::Version>()?;
        self.private_staging = true;
        self.prepare_directory()?;
        let verified = if let Some(hash) = digest {
            if !download || !crate::manifest::valid_digest(hash) {
                return Err("invalid pinned update digest".into());
            }
            let path = archive(&self.directory, key, hash);
            let cached = VerifiedManifest::cached(&path, config, &self.public_key)?;
            if cached
                .manifest
                .platforms
                .get(key)
                .is_none_or(|a| a.sha256 != hash)
            {
                return Err("cached update does not match the selected package".into());
            }
            cached
        } else {
            self.check(config).await?;
            self.verified
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or("missing verified update")?
        };
        let asset = verified
            .manifest
            .platforms
            .get(key)
            .ok_or("missing desktop asset")?;
        let newer = verify::newer(&verified.manifest.version, current)?;
        if digest.is_none() && newer {
            verified.persist(&archive(&self.directory, key, &asset.sha256))?;
        }
        self.edit(|s| {
            s.current_version = current.into();
            s.platform = Some(key.into());
            s.total = asset.size;
            s.state = if newer { "available" } else { "up-to-date" }.into();
            s.signature_verified = true;
            s.signature_present = true;
            s.service_update_ready = verify::service_metadata(&verified.manifest, key).is_ok();
            s.manifest = Some(verified.manifest.clone());
        });
        if !download || !newer {
            return Ok(self.snapshot());
        }
        *self.verified.lock().unwrap_or_else(|e| e.into_inner()) = Some(verified);
        let _busy = self.begin("downloading")?;
        self.download_inner(Some(key), current).await
    }
}
