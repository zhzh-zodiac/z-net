//! The protected receipt connects a client confirmation to a signed payload.
//! The installer owns the detailed handoff journal, preferences and rollback.
use super::*;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use tempfile::{NamedTempFile, TempDir};

#[derive(Serialize, Deserialize, Debug)]
struct Receipt {
    target: Target,
    digest: String,
    previous: Status,
    // Never derive a directory or a command from a client identifier.
    stage: String,
    complete: bool,
}

impl Receipt {
    fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join("operation.json");
        if !path.try_exists().map_err(err)? {
            return Ok(None);
        }
        let receipt: Self = serde_json::from_reader(regular(&path)?.take(16384)).map_err(err)?;
        if !receipt.stage.starts_with("payload-")
            || !receipt
                .stage
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("invalid protected stage".into());
        }
        Ok(Some(receipt))
    }
    fn save(&self, dir: &Path) -> Result<(), String> {
        let mut file = NamedTempFile::new_in(dir).map_err(err)?;
        serde_json::to_writer(&mut file, self).map_err(err)?;
        file.as_file().sync_all().map_err(err)?;
        file.persist(dir.join("operation.json")).map_err(err)?;
        #[cfg(unix)]
        File::open(dir).and_then(|d| d.sync_all()).map_err(err)?;
        Ok(())
    }
    fn matches(&self, t: &Target, hash: &str) -> bool {
        self.target.id == t.id
            && self.target.version == t.version
            && self.target.platform == t.platform
            && self.digest == hash
    }
    fn verified(&self, dir: &Path) -> Result<PathBuf, String> {
        let path = dir.join(&self.stage);
        if !path.symlink_metadata().map_err(err)?.is_dir() {
            return Err("service stage missing".into());
        }
        let pkg = Package::load(&self.target, &path.join("release"))?;
        if digest(&pkg) != self.digest {
            return Err("service receipt mismatch".into());
        }
        for entry in &pkg.files {
            check(&path, entry)?
        }
        Ok(path)
    }
}

fn digest(pkg: &Package) -> String {
    hex::encode(Sha256::digest(&pkg.raw))
}
fn check(dir: &Path, entry: &ServiceFile) -> Result<(), String> {
    let f = regular(&dir.join(&entry.name))?;
    let mut hasher = Sha256::new();
    if std::io::copy(&mut f.take(entry.size + 1), &mut hasher).map_err(err)? != entry.size
        || hex::encode(hasher.finalize()) != entry.sha256
    {
        return Err(format!("service integrity check failed: {}", entry.name));
    }
    Ok(())
}

fn stage(dir: &Path, pkg: &Package, r: &mut impl Read) -> Result<TempDir, String> {
    let tmp = tempfile::Builder::new()
        .prefix("payload-")
        .tempdir_in(dir)
        .map_err(err)?;
    for (name, data) in [
        ("release.json", pkg.raw.as_slice()),
        ("release.json.sig", pkg.signature.as_bytes()),
    ] {
        let mut out = File::create_new(tmp.path().join(name)).map_err(err)?;
        out.write_all(data)
            .and_then(|_| out.sync_all())
            .map_err(err)?;
    }
    for entry in &pkg.files {
        let mut out = File::create_new(tmp.path().join(&entry.name)).map_err(err)?;
        if std::io::copy(&mut r.take(entry.size), &mut out).map_err(err)? != entry.size {
            return Err("service transfer interrupted".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(err)?;
        }
        out.sync_all().map_err(err)?;
        drop(out);
        check(tmp.path(), entry)?;
    }
    #[cfg(unix)]
    File::open(tmp.path())
        .and_then(|d| d.sync_all())
        .map_err(err)?;
    Ok(tmp)
}

fn version_check(dir: &Path, target: &str) -> Result<(), String> {
    // All files including Windows DLLs have been verified before this point.
    let bin = dir.join(if cfg!(windows) { "znetd.exe" } else { "znetd" });
    let mut child = std::process::Command::new(bin)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .arg("--version")
        .spawn()
        .map_err(err)?;
    let start = std::time::Instant::now();
    while child.try_wait().map_err(err)?.is_none() {
        if start.elapsed() > std::time::Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("candidate version check timed out".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let output = child.wait_with_output().map_err(err)?;
    if !output.status.success()
        || String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .nth(1)
            != Some(target)
    {
        return Err("signed service version mismatch".into());
    }
    Ok(())
}

fn lease(dir: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options.open(dir.join("transaction.lock")).map_err(err)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: lock a live fd. Closing the file releases the lease on process exit.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("maintenance busy".into());
        }
    }
    Ok(file)
}

fn available(dir: &Path) -> Result<u64, String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(err)?;
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: statvfs initializes the output on success.
        let st = unsafe {
            if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
                return Err(err(std::io::Error::last_os_error()));
            }
            stat.assume_init()
        };
        Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let path = dir.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
        let mut size = 0;
        // SAFETY: the NUL terminated path and output are valid during the call.
        if unsafe {
            GetDiskFreeSpaceExW(
                path.as_ptr(),
                &mut size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(err(std::io::Error::last_os_error()));
        }
        Ok(size)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = dir;
        Err("unsupported platform".into())
    }
}

// A version match alone cannot confirm an interrupted installation. The
// service manager must still point to this operation's exact signed bytes.
fn confirm(dir: &Path, receipt: &mut Receipt, status: &Status) -> Result<(), String> {
    if receipt.target.version != status.version {
        return Err("service version changed".into());
    }
    let folder = platform::installed(&receipt.target.id)?;
    let pkg = Package::load(&receipt.target, &dir.join(&receipt.stage).join("release"))?;
    if digest(&pkg) != receipt.digest {
        return Err("service manifest changed".into());
    }
    for entry in &pkg.files {
        check(&folder, entry)?;
    }
    if !status.pending_start && !receipt.complete {
        receipt.complete = true;
        receipt.save(dir)?;
    }
    Ok(())
}
fn done(status: Status, receipt: Option<&Receipt>) -> Reply {
    Reply::Done {
        operation: receipt.map(|r| r.target.id.clone()),
        status,
    }
}

fn apply(
    dir: &Path,
    stream: &mut (impl Read + Write),
    target: Target,
    mut prior: Option<Receipt>,
) -> Result<Reply, String> {
    let pkg = Package::verify(&target, recv(stream, 1024 * 1024)?, recv(stream, 4096)?)?;
    let hash = digest(&pkg);
    let before = platform::perform(Action::Status, None, "")?;
    if let Some(old) = &mut prior {
        if old.matches(&target, &hash) && before.version == target.version {
            confirm(dir, old, &before)?;
            return Ok(done(before, Some(old)));
        }
        if !old.matches(&target, &hash)
            && (old.target.id == target.id
                || (!old.complete
                    && before.version != old.target.version
                    && before.version != old.previous.version
                    // An administrator can repair a damaged installation with
                    // a newer official package. Do not strand that new owner.
                    && !verify::newer(&before.version,&old.target.version)?))
        {
            return Err("conflicting maintenance transaction".into());
        }
    }
    if before.pending_start || !verify::newer(&target.version, &before.version)? {
        return Err("pending service verification or non-increasing version".into());
    }
    let need = pkg.files.iter().map(|f| f.size).sum::<u64>();
    if available(dir)? < 3 * need + 16 * 1024 * 1024 {
        return Err("insufficient space for service upgrade".into());
    }
    let reusable = prior
        .as_ref()
        .filter(|old| old.matches(&target, &hash))
        .and_then(|old| old.verified(dir).ok());
    let path = if let Some(path) = reusable {
        path
    } else {
        respond(stream, &Reply::Send)?;
        let tmp = stage(dir, &pkg, stream)?;
        version_check(tmp.path(), &target.version)?;
        tmp.keep()
    };
    let mut receipt = Receipt {
        target,
        digest: hash,
        previous: before,
        stage: path.file_name().unwrap().to_string_lossy().into_owned(),
        complete: false,
    };
    receipt.save(dir)?;
    if let Some(old) = prior.filter(|old| old.stage != receipt.stage) {
        let _ = fs::remove_dir_all(dir.join(old.stage));
    }
    let after = platform::perform(Action::Apply, Some(&path), &receipt.target.id)?;
    if after.version != receipt.target.version {
        return Err("service update not confirmed".into());
    }
    confirm(dir, &mut receipt, &after)?;
    Ok(done(after, Some(&receipt)))
}

fn dispatch(req: Request, dir: &Path, stream: &mut (impl Read + Write)) -> Result<Reply, String> {
    let mut prior = Receipt::load(dir)?;
    if let Some(target) = req.target {
        return apply(dir, stream, target, prior);
    }
    let source = if req.action == Action::Recover {
        prior
            .as_ref()
            .filter(|r| !r.complete)
            .map(|r| r.verified(dir))
            .transpose()?
    } else {
        None
    };
    let id = prior.as_ref().map_or("", |r| r.target.id.as_str());
    let result = platform::perform(req.action, source.as_deref(), id)?;
    // A manual admin repair may have superseded this record. Expose the
    // actual status without claiming a receipt for another installation.
    let confirmed = prior
        .as_mut()
        .is_some_and(|op| confirm(dir, op, &result).is_ok());
    Ok(done(result, prior.as_ref().filter(|_| confirmed)))
}

pub(super) fn run(stream: &mut (impl Read + Write)) -> Result<Reply, String> {
    let header = recv(stream, 4096)?;
    if header == PROBE {
        platform::root()?;
        return Ok(Reply::Available { protocol: 1 });
    }
    let req: Request = serde_json::from_slice(&header).map_err(err)?;
    req.validate()?;
    let dir = platform::root()?;
    let _lease = lease(&dir)?;
    let action = req.action;
    let result = dispatch(req, &dir, stream);
    if action != Action::Status {
        // One bounded audit file. Do not record arguments, user paths or child output.
        let path = dir.join("maintenance.log");
        let rotate = path.metadata().is_ok_and(|m| m.len() > 128 * 1024);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(rotate)
            .append(!rotate)
            .open(path)
        {
            let _ = writeln!(
                f,
                "{:?} {:?} ok={}",
                std::time::SystemTime::now(),
                action,
                result.is_ok()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn package() -> Package {
        Package {
            raw: b"signed".to_vec(),
            signature: "signature".into(),
            files: vec![ServiceFile {
                name: "znetd".into(),
                size: 4,
                sha256: hex::encode(Sha256::digest(b"data")),
            }],
        }
    }
    #[test]
    fn interrupted_or_modified_stream_is_never_published() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = package();
        for bytes in [b"bad".as_slice(), b"edit"] {
            assert!(stage(dir.path(), &pkg, &mut &bytes[..]).is_err());
            assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        }
        let tmp = stage(dir.path(), &pkg, &mut &b"data"[..]).unwrap();
        fs::write(tmp.path().join("znetd"), b"changed").unwrap();
        assert!(check(tmp.path(), &pkg.files[0]).is_err());
    }
    #[test]
    fn interrupted_receipt_binds_parent_and_payload() {
        let dir = tempfile::tempdir().unwrap();
        let op = Receipt {
            target: Target {
                id: "a".repeat(32),
                version: "2.0.0".into(),
                platform: "macos-arm64".into(),
            },
            digest: digest(&package()),
            previous: Status {
                version: "1.0.0".into(),
                running: false,
                auto_start: true,
                pending_start: false,
            },
            stage: "payload-012345".into(),
            complete: false,
        };
        op.save(dir.path()).unwrap();
        let prior = Receipt::load(dir.path()).unwrap().unwrap();
        assert!(!prior.complete && !prior.previous.running && prior.previous.auto_start);
        assert!(prior.matches(&op.target, &op.digest));
        assert!(!prior.matches(&op.target, "different"));
        let mut replay = op.target.clone();
        replay.id = "b".repeat(32);
        assert!(!prior.matches(&replay, &op.digest));
        assert!(prior.verified(dir.path()).is_err());
    }
}
