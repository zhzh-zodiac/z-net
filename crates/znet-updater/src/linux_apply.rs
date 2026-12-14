//! Headless installation. All new binaries are prepared on the destination filesystem.
use crate::Result;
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

fn recover_stale_lock(lock: &Path, bin: &Path) -> Result<()> {
    let pid_file = lock.join(".pid");
    let pid = fs::read_to_string(&pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if pid_alive(pid) {
        return Err(format!("another update process (pid {pid}) is running"));
    }
    for name in BINARIES {
        let backup = lock.join(format!("{name}.bak"));
        if backup.is_file() {
            let target = bin.join(name);
            fs::rename(&backup, &target).map_err(|e| format!("stale rollback failed: {e}"))?;
        }
    }
    fs::remove_dir_all(lock).map_err(|e| format!("failed to clear stale lock: {e}"))?;
    Ok(())
}

/// The callbacks allow deterministic restart/health and rollback tests without systemd.
pub fn replace(
    source: &Path,
    bin: &Path,
    mut restart: impl FnMut() -> Result<()>,
    mut healthy: impl FnMut() -> Result<()>,
) -> Result<()> {
    let lock = bin.join(".znet-update-lock");
    if let Err(err) = fs::create_dir(&lock) {
        if lock.is_dir() {
            recover_stale_lock(&lock, bin)?;
            fs::create_dir(&lock).map_err(|e| format!("installation locked: {e}"))?;
        } else {
            return Err(format!("installation locked: {err}"));
        }
    }
    let _ = fs::write(lock.join(".pid"), std::process::id().to_string());
    let result = (|| {
        let mut prepared = Vec::new();
        for name in BINARIES {
            if source.join(name).is_file() {
                let target = bin.join(name);
                let backup = lock.join(format!("{name}.bak"));
                if target.exists() {
                    if target.is_symlink() || !target.is_file() {
                        return Err("unsafe binary destination".into());
                    }
                    fs::copy(&target, &backup).map_err(|e| e.to_string())?;
                }
                let new = lock.join(name);
                fs::copy(source.join(name), &new).map_err(|e| e.to_string())?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&new)
                    .and_then(|f| f.sync_all())
                    .map_err(|e| e.to_string())?;
                prepared.push((target, backup, new));
            }
        }
        let mut installed = 0;
        let apply = (|| {
            for (target, _, new) in &prepared {
                fs::rename(new, target).map_err(|e| e.to_string())?;
                installed += 1;
            }
            restart()?;
            healthy()
        })();
        if let Err(error) = apply {
            let mut rollback_errors = Vec::new();
            for (target, backup, _) in prepared.iter().take(installed).rev() {
                let r = if backup.exists() {
                    fs::rename(backup, target)
                } else {
                    fs::remove_file(target)
                };
                if let Err(e) = r {
                    rollback_errors.push(e.to_string());
                }
            }
            if let Err(e) = restart() {
                rollback_errors.push(e);
            }
            if !rollback_errors.is_empty() {
                return Err(format!(
                    "{error}; rollback incomplete (backup kept at {}): {}",
                    lock.display(),
                    rollback_errors.join(", ")
                ));
            }
            return Err(format!("{error}; previous version restored"));
        }
        Ok(())
    })();
    // Preserve backups when rollback was incomplete.
    if !result
        .as_ref()
        .err()
        .is_some_and(|e: &String| e.contains("rollback incomplete"))
    {
        let _ = fs::remove_dir_all(lock);
    }
    result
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
    fn recovers_stale_lock_with_backup() {
        let root = std::env::temp_dir().join(format!("znet-stale-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("bin/.znet-update-lock")).unwrap();
        fs::write(root.join("src/znetd"), b"v2").unwrap();
        fs::write(root.join("bin/znetd"), b"partial").unwrap();
        fs::write(root.join("bin/.znet-update-lock/.pid"), b"999999").unwrap();
        fs::write(root.join("bin/.znet-update-lock/znetd.bak"), b"v1").unwrap();
        replace(&root.join("src"), &root.join("bin"), || Ok(()), || Ok(())).unwrap();
        assert_eq!(fs::read(root.join("bin/znetd")).unwrap(), b"v2");
        assert!(!root.join("bin/.znet-update-lock").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
