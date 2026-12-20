//! Headless installation. All new binaries are prepared on the destination filesystem.
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path},
    process::{Command, Stdio},
};
const BINARIES: [&str; 4] = ["znetd", "znet-cli", "easytier-core", "easytier-cli"];
pub fn safe_path(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains('\\')
        && Path::new(raw)
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        && !raw.split('/').any(|p| p == "..")
}
/// Extract only regular binaries from a bounded ustar archive. Links and extended headers
/// are rejected before any destination binary is touched. gzip is a system utility.
pub fn unpack(archive: &Path, destination: &Path) -> Result<()> {
    fs::create_dir(destination).map_err(|e| e.to_string())?;
    let mut child = Command::new("gzip")
        .arg("-dc")
        .arg("--")
        .arg(archive)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let result = (|| {
        let mut reader = child.stdout.take().ok_or("gzip stdout unavailable")?;
        let mut header = [0u8; 512];
        let mut total = 0u64;
        loop {
            reader.read_exact(&mut header).map_err(|e| e.to_string())?;
            if header.iter().all(|b| *b == 0) {
                std::io::copy(&mut reader.take(1024 * 1024), &mut std::io::sink())
                    .map_err(|e| e.to_string())?;
                break;
            }
            let text = |bytes: &[u8]| -> Result<String> {
                std::str::from_utf8(bytes.split(|b| *b == 0).next().unwrap_or_default())
                    .map(|s| s.trim().to_owned())
                    .map_err(|e| e.to_string())
            };
            let name = text(&header[..100])?;
            let prefix = text(&header[345..500])?;
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let expected = u64::from_str_radix(text(&header[148..156])?.trim(), 8)
                .map_err(|_| "bad tar checksum")?;
            let actual: u64 = header
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    if (148..156).contains(&i) {
                        32
                    } else {
                        *b as u64
                    }
                })
                .sum();
            if expected != actual {
                return Err("invalid tar header checksum".into());
            }
            let kind = header[156];
            let size = u64::from_str_radix(text(&header[124..136])?.trim(), 8)
                .map_err(|_| "bad tar size")?;
            total = total.checked_add(size).ok_or("tar size overflow")?;
            if total > 2 * 1024 * 1024 * 1024 {
                return Err("archive too large".into());
            }
            // Safely skip PAX extended metadata headers (GNU tar default on modern Linux).
            if matches!(kind, b'x' | b'g') {
                let n = std::io::copy(&mut reader.by_ref().take(size), &mut std::io::sink())
                    .map_err(|e| e.to_string())?;
                if n != size {
                    return Err("truncated archive".into());
                }
                let padding = (512 - size % 512) % 512;
                let mut discard = vec![0; padding as usize];
                reader.read_exact(&mut discard).map_err(|e| e.to_string())?;
                continue;
            }
            if !safe_path(&path) {
                return Err("unsafe archive path".into());
            }
            if ![0, b'0', b'5'].contains(&kind) {
                return Err("archive links/extensions are forbidden".into());
            }
            let name = Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or("invalid archive filename")?;
            if kind != b'5' && BINARIES.contains(&name) {
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(destination.join(name))
                    .map_err(|e| e.to_string())?;
                let n = std::io::copy(&mut reader.by_ref().take(size), &mut out)
                    .map_err(|e| e.to_string())?;
                if n != size {
                    return Err("truncated archive".into());
                }
                out.flush().map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    out.set_permissions(fs::Permissions::from_mode(0o755))
                        .map_err(|e| e.to_string())?;
                }
            } else {
                let n = std::io::copy(&mut reader.by_ref().take(size), &mut std::io::sink())
                    .map_err(|e| e.to_string())?;
                if n != size {
                    return Err("truncated archive".into());
                }
            }
            let padding = (512 - size % 512) % 512;
            let mut discard = vec![0; padding as usize];
            reader.read_exact(&mut discard).map_err(|e| e.to_string())?;
        }
        for binary in ["znetd", "znet-cli"] {
            if !destination.join(binary).is_file() {
                return Err(format!("archive missing {binary}"));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    result?;
    if !status.success() {
        return Err("gzip failed".into());
    }
    Ok(())
}
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum UpdatePhase {
    Preparing,
    Prepared,
    Applying,
    Verifying,
    Committed,
    RollingBack,
}

#[derive(Debug, Serialize, Deserialize)]
struct Backup {
    existed: bool,
    sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdateJournal {
    phase: UpdatePhase,
    files: BTreeMap<String, Backup>,
}

const JOURNAL: &str = "journal.json";

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn copy_synced(source: &Path, destination: &Path) -> Result<()> {
    fs::copy(source, destination)
        .and_then(|_| {
            fs::OpenOptions::new()
                .read(true)
                .write(cfg!(windows))
                .open(destination)?
                .sync_all()
        })
        .map_err(|e| format!("prepare {}: {e}", destination.display()))
}

fn sha256(path: &Path) -> Result<String> {
    if path.is_symlink() || !path.is_file() {
        return Err(format!("missing or unsafe backup: {}", path.display()));
    }
    let mut input = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    std::io::copy(&mut input, &mut hash).map_err(|e| e.to_string())?;
    Ok(hex::encode(hash.finalize()))
}

impl UpdateJournal {
    fn persist(&mut self, lock: &Path, phase: UpdatePhase) -> Result<()> {
        self.phase = phase;
        let tmp = lock.join("journal.partial");
        remove_if_present(&tmp)?;
        let data = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let mut file = fs::File::create_new(&tmp).map_err(|e| e.to_string())?;
        file.write_all(&data)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(tmp, lock.join(JOURNAL)).map_err(|e| e.to_string())?;
        sync_directory(lock)
    }

    fn prepare(source: &Path, bin: &Path, lock: &Path) -> Result<Self> {
        let mut journal = Self {
            phase: UpdatePhase::Preparing,
            files: BTreeMap::new(),
        };
        journal.persist(lock, UpdatePhase::Preparing)?;
        for name in BINARIES {
            let new = source.join(name);
            if !new.is_file() {
                continue;
            }
            let target = bin.join(name);
            let existed = target.try_exists().map_err(|e| e.to_string())?;
            if target.is_symlink() || (existed && !target.is_file()) {
                return Err("unsafe binary destination".into());
            }
            let digest = if existed {
                let partial = lock.join(format!("{name}.partial"));
                copy_synced(&target, &partial)?;
                let digest = sha256(&partial)?;
                fs::rename(partial, lock.join(format!("{name}.bak"))).map_err(|e| e.to_string())?;
                Some(digest)
            } else {
                None
            };
            journal.files.insert(
                name.into(),
                Backup {
                    existed,
                    sha256: digest,
                },
            );
            copy_synced(&new, &lock.join(name))?;
        }
        sync_directory(lock)?;
        journal.persist(lock, UpdatePhase::Prepared)?;
        Ok(journal)
    }

    fn rollback(&mut self, lock: &Path, bin: &Path) -> Result<()> {
        // Validate the entire set before touching even one destination. Never
        // consume a .bak: a second crash must leave every rollback replayable.
        for (name, backup) in &self.files {
            if !BINARIES.contains(&name.as_str()) || backup.existed != backup.sha256.is_some() {
                return Err(format!("invalid backup record for {name}"));
            }
            if let Some(expected) = &backup.sha256 {
                let path = lock.join(format!("{name}.bak"));
                if sha256(&path)? != *expected {
                    return Err(format!("backup SHA-256 mismatch for {name}"));
                }
            }
        }
        self.persist(lock, UpdatePhase::RollingBack)?;
        for (name, backup) in &self.files {
            let target = bin.join(name);
            if backup.existed {
                let temp = lock.join(format!("{name}.restore"));
                remove_if_present(&temp)?;
                copy_synced(&lock.join(format!("{name}.bak")), &temp)?;
                fs::rename(temp, target).map_err(|e| format!("restore {name}: {e}"))?;
            } else {
                remove_if_present(&target)?;
            }
        }
        sync_directory(bin)?;
        // The old installation is durable. Interrupted lock cleanup is now harmless.
        self.persist(lock, UpdatePhase::Prepared)
    }
}

fn recover_stale_lock(lock: &Path, bin: &Path) -> Result<()> {
    if lock.is_symlink() || !lock.is_dir() {
        return Err("unsafe update lock".into());
    }
    let pid = fs::read_to_string(lock.join(".pid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if pid_alive(pid) {
        return Err(format!("another update process (pid {pid}) is running"));
    }
    let path = lock.join(JOURNAL);
    if path.is_symlink() {
        return Err("unsafe update journal".into());
    }
    if path.try_exists().map_err(|e| e.to_string())? {
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        let mut journal: UpdateJournal =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid update journal: {e}"))?;
        if matches!(
            journal.phase,
            UpdatePhase::Applying | UpdatePhase::Verifying | UpdatePhase::RollingBack
        ) {
            journal.rollback(lock, bin)?;
        }
    }
    fs::remove_dir_all(lock).map_err(|e| format!("failed to clear stale lock: {e}"))?;
    sync_directory(bin)
}

/// The callbacks allow deterministic restart/health and rollback tests without systemd.
pub fn replace(
    source: &Path,
    bin: &Path,
    mut restart: impl FnMut() -> Result<()>,
    mut healthy: impl FnMut() -> Result<()>,
) -> Result<()> {
    // Serialize stale recovery too, including the gap between mkdir and .pid.
    #[cfg(unix)]
    let directory = fs::File::open(bin).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .map_err(|e| format!("installation locked: {e}"))?;
    let lock = bin.join(".znet-update-lock");
    if lock.try_exists().map_err(|e| e.to_string())? {
        recover_stale_lock(&lock, bin)?;
    }
    fs::create_dir(&lock).map_err(|e| format!("installation locked: {e}"))?;
    let mut journal = match (|| {
        fs::write(lock.join(".pid"), std::process::id().to_string()).map_err(|e| e.to_string())?;
        sync_directory(bin)?;
        UpdateJournal::prepare(source, bin, &lock)
    })() {
        Ok(journal) => journal,
        Err(err) => {
            let _ = fs::remove_dir_all(&lock);
            return Err(err);
        }
    };
    journal.persist(&lock, UpdatePhase::Applying)?;
    let apply = (|| {
        for name in journal.files.keys() {
            fs::rename(lock.join(name), bin.join(name)).map_err(|e| e.to_string())?;
        }
        sync_directory(bin)?;
        journal.persist(&lock, UpdatePhase::Verifying)?;
        restart()?;
        healthy()?;
        journal.persist(&lock, UpdatePhase::Committed)
    })();
    if let Err(error) = apply {
        if let Err(err) = journal.rollback(&lock, bin).and_then(|_| restart()) {
            return Err(format!(
                "{error}; rollback incomplete (backup kept at {}): {err}",
                lock.display()
            ));
        }
        fs::remove_dir_all(&lock).map_err(|e| e.to_string())?;
        sync_directory(bin)?;
        return Err(format!("{error}; previous version restored"));
    }
    fs::remove_dir_all(&lock).map_err(|e| e.to_string())?;
    sync_directory(bin)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback() {
        let root = std::env::temp_dir().join(format!("znet-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(root.join("src/znetd"), b"new").unwrap();
        fs::write(root.join("bin/znetd"), b"old").unwrap();
        assert!(replace(
            &root.join("src"),
            &root.join("bin"),
            || Ok(()),
            || Err("unhealthy".into())
        )
        .unwrap_err()
        .contains("restored"));
        assert_eq!(fs::read(root.join("bin/znetd")).unwrap(), b"old");
        replace(&root.join("src"), &root.join("bin"), || Ok(()), || Ok(())).unwrap();
        assert_eq!(fs::read(root.join("bin/znetd")).unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn paths() {
        for path in ["../bad", "/tmp/bad", "a/../../bad", "a\\bad"] {
            assert!(!safe_path(path));
        }
        assert!(safe_path("z-net-linux-x86_64/znetd"));
    }
    #[test]
    fn interrupted_preparation_and_legacy_lock_never_replace_live_files() {
        for phase in [
            None,
            Some(UpdatePhase::Preparing),
            Some(UpdatePhase::Prepared),
            Some(UpdatePhase::Committed),
        ] {
            let bin = crate::manager::default_staging();
            let lock = bin.join(".znet-update-lock");
            fs::create_dir_all(&lock).unwrap();
            fs::write(bin.join("znetd"), b"live").unwrap();
            fs::write(lock.join("znetd.bak"), b"incomplete").unwrap();
            fs::write(lock.join("znetd.partial"), b"part").unwrap();
            if let Some(phase) = phase {
                UpdateJournal {
                    phase,
                    files: BTreeMap::new(),
                }
                .persist(&lock, phase)
                .unwrap();
            }
            recover_stale_lock(&lock, &bin).unwrap();
            assert_eq!(fs::read(bin.join("znetd")).unwrap(), b"live");
            assert!(!lock.exists());
            fs::remove_dir_all(bin).unwrap();
        }
    }

    fn interrupted(phase: UpdatePhase) -> std::path::PathBuf {
        let bin = crate::manager::default_staging();
        let source = bin.join("src");
        let lock = bin.join(".znet-update-lock");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir(&lock).unwrap();
        for name in ["znet-cli", "znetd", "easytier-core"] {
            fs::write(source.join(name), b"new").unwrap();
            if name != "easytier-core" {
                fs::write(bin.join(name), b"original").unwrap();
            }
        }
        let mut journal = UpdateJournal::prepare(&source, &bin, &lock).unwrap();
        journal.persist(&lock, phase).unwrap();
        for name in journal.files.keys() {
            fs::rename(lock.join(name), bin.join(name)).unwrap();
        }
        bin
    }

    #[test]
    fn stale_apply_verify_and_rollback_restore_old_and_remove_new_files() {
        for phase in [
            UpdatePhase::Applying,
            UpdatePhase::Verifying,
            UpdatePhase::RollingBack,
        ] {
            let bin = interrupted(phase);
            let lock = bin.join(".znet-update-lock");
            fs::write(lock.join("journal.partial"), b"unfinished").unwrap();
            if matches!(phase, UpdatePhase::RollingBack) {
                fs::remove_file(bin.join("easytier-core")).unwrap();
                fs::write(bin.join("znet-cli"), b"original").unwrap();
            }
            recover_stale_lock(&lock, &bin).unwrap();
            assert_eq!(fs::read(bin.join("znetd")).unwrap(), b"original");
            assert_eq!(fs::read(bin.join("znet-cli")).unwrap(), b"original");
            assert!(!bin.join("easytier-core").exists());
            assert!(!lock.exists());
            fs::remove_dir_all(bin).unwrap();
        }
    }

    #[test]
    fn corrupt_backup_blocks_the_whole_rollback_and_keeps_evidence() {
        let bin = interrupted(UpdatePhase::Applying);
        let lock = bin.join(".znet-update-lock");
        fs::write(lock.join("znetd.bak"), b"tampered").unwrap();
        assert!(recover_stale_lock(&lock, &bin)
            .unwrap_err()
            .contains("SHA-256 mismatch"));
        for name in ["znet-cli", "znetd", "easytier-core"] {
            assert_eq!(fs::read(bin.join(name)).unwrap(), b"new");
        }
        assert!(lock.join(JOURNAL).is_file());
        assert!(lock.join("znet-cli.bak").is_file());
        fs::remove_dir_all(bin).unwrap();
    }
}
