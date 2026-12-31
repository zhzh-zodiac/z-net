//! launchd owns the listening socket, including the pathname's parent.
//! Neither application paths nor commands are accepted over this connection.
use crate::{Action, Status};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt},
    net::{UnixListener, UnixStream},
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BASE: &str = "/Library/Application Support/z-net-maintenance";
const PLIST: &str = "/Library/LaunchDaemons/com.znet.maintainer.plist";
const SOCKET: &str = "/Library/Application Support/z-net-maintenance/control.sock";
const HELPER: &str = "/usr/local/libexec/znet/znetd";
const INSTALLER: &str = include_str!("../../../scripts/install-macos-helper.sh");
const RECOVERY: &str = "service recovery required";

fn error(e: io::Error) -> String {
    format!("macOS 维护服务不可用，请检查系统登记和权限 ({e})")
}

fn protected(path: &Path, dir: bool) -> Result<fs::Metadata, String> {
    let meta = path.symlink_metadata().map_err(error)?;
    if meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || !(if dir {
            meta.is_dir()
        } else {
            meta.is_file() && meta.nlink() == 1
        })
    {
        return Err("维护目录或文件权限异常，已拒绝操作".into());
    }
    Ok(meta)
}

// A POSIX mode check alone does not account for additional macOS ACL grants.
// These are fixed paths, never request data. BSD ls -e emits an extra line
// per access control entry. Refuse both unexpected entries and query failure.
fn no_acl(paths: &[&Path]) -> Result<(), String> {
    let result = Command::new("/bin/ls")
        .env_clear()
        .arg("-lde")
        .args(paths)
        .output()
        .map_err(error)?;
    if !result.status.success()
        || result.stdout.iter().filter(|&&b| b == b'\n').count() != paths.len()
    {
        return Err("维护路径权限无法确认，请检查系统访问控制列表".into());
    }
    Ok(())
}

pub(crate) fn root() -> Result<PathBuf, String> {
    let root = Path::new(BASE).join("private");
    for dir in root.ancestors() {
        let meta = protected(dir, true)?;
        if dir == root && meta.mode() & 0o777 != 0o700 {
            return Err("维护暂存目录权限异常".into());
        }
    }
    no_acl(&root.ancestors().collect::<Vec<_>>())?;
    Ok(root)
}

fn same_operation(path: &Path, operation: &str) -> bool {
    operation.len() == 32
        && operation
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && fs::read(path).is_ok_and(|bytes| bytes == operation.as_bytes())
}

pub(crate) fn installed(operation: &str) -> Result<PathBuf, String> {
    let dir = Path::new(HELPER).parent().ok_or(RECOVERY)?;
    for ancestor in dir.ancestors() {
        protected(ancestor, true)?;
    }
    let marker = dir.join(".maintenance-operation");
    let metadata = protected(&marker, false)?;
    if metadata.mode() & 0o777 != 0o400
        || metadata.len() != 32
        || !same_operation(&marker, operation)
    {
        return Err("安装目录与后台更新操作不匹配".into());
    }
    Ok(dir.to_path_buf())
}

fn registration() -> Result<u32, String> {
    let plist = Path::new(PLIST);
    let exe = Path::new(BASE).join("znet-maintainer");
    let missing = |path: &Path| {
        path.symlink_metadata()
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    };
    if missing(plist) && missing(&exe) {
        return Err("not_registered".into());
    }
    for dir in [
        "/Library",
        "/Library/LaunchDaemons",
        "/Library/Application Support",
        BASE,
    ] {
        protected(Path::new(dir), true)?;
    }
    protected(plist, false)?;
    protected(&exe, false)?;
    no_acl(&[
        Path::new("/Library"),
        Path::new("/Library/LaunchDaemons"),
        Path::new("/Library/Application Support"),
        Path::new(BASE),
        plist,
        &exe,
    ])?;
    let result = Command::new("/usr/bin/plutil")
        .env_clear()
        .args(["-convert", "json", "-o", "-", PLIST])
        .output()
        .map_err(error)?;
    let uid = result
        .status
        .success()
        .then(|| registered_uid(&result.stdout))
        .flatten();
    if let Some(uid) = uid {
        let socket = fs::symlink_metadata(SOCKET).map_err(error)?;
        if socket.file_type().is_socket() && socket.uid() == uid && socket.mode() & 0o777 == 0o600 {
            return Ok(uid);
        }
    }
    Err("维护程序登记或本机套接字不匹配，请修复后台".into())
}

fn registered_uid(data: &[u8]) -> Option<u32> {
    let job: serde_json::Value = serde_json::from_slice(data).ok()?;
    let uid = job["EnvironmentVariables"]["ZNET_CONTROL_UID"]
        .as_str()?
        .parse::<u32>()
        .ok()?;
    let socket = &job["Sockets"]["Control"];
    let args = job["ProgramArguments"].as_array()?;
    (uid != 0
        && uid != u32::MAX
        && job["Label"] == "com.znet.maintainer"
        && job.get("Program").is_none()
        && job.get("UserName").is_none()
        && args.len() == 2
        && args[0] == format!("{BASE}/znet-maintainer")
        && args[1] == "--serve"
        && socket["SockPathName"] == SOCKET
        && socket["SockPathMode"] == 0o600u32
        && socket["SockPathOwner"] == uid
        && socket["SockType"] == "stream")
        .then_some(uid)
}

fn peer_uid(connection: &UnixStream) -> Result<u32, String> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both output pointers and the borrowed stream fd are live.
    if unsafe { libc::getpeereid(connection.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(error(io::Error::last_os_error()));
    }
    Ok(uid)
}

pub(crate) fn connect() -> Result<impl Read + Write, String> {
    let uid = registration()?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != uid {
        return Err("当前用户不是已登记的后台管理用户".into());
    }
    let connection = UnixStream::connect(SOCKET).map_err(error)?;
    if peer_uid(&connection)? != 0 || registration()? != uid {
        return Err("无法核实维护服务的身份".into());
    }
    connection
        .set_read_timeout(Some(Duration::from_secs(460)))
        .map_err(error)?;
    connection
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(error)?;
    Ok(connection)
}

fn listener() -> Result<UnixListener, String> {
    extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            count: *mut usize,
        ) -> libc::c_int;
    }
    let mut fds = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: launch.h specifies a NUL-terminated key and two writable outputs.
    let rc = unsafe { launch_activate_socket(c"Control".as_ptr(), &mut fds, &mut count) };
    if rc != 0 {
        return Err(error(io::Error::from_raw_os_error(rc)));
    }
    if fds.is_null() {
        return Err("缺少 launchd 监听端点".into());
    }
    // SAFETY: launchd transfers ownership of the descriptors and a malloc array.
    let listener = unsafe {
        if count != 1 {
            for i in 0..count {
                libc::close(*fds.add(i));
            }
            libc::free(fds.cast());
            return Err("launchd 监听端点数量异常".into());
        }
        let fd = *fds;
        libc::free(fds.cast());
        UnixListener::from_raw_fd(fd)
    };
    if listener.local_addr().map_err(error)?.as_pathname() != Some(Path::new(SOCKET)) {
        return Err("launchd 监听路径不匹配".into());
    }
    // SAFETY: the fd is exclusively owned by this listener.
    if unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(error(io::Error::last_os_error()));
    }
    listener.set_nonblocking(true).map_err(error)?;
    Ok(listener)
}

pub(crate) fn serve() -> Result<(), String> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0
        || std::env::current_exe().map_err(error)? != Path::new(BASE).join("znet-maintainer")
    {
        return Err("仅允许由系统启动已登记的维护程序".into());
    }
    root()?;
    let listener = listener()?;
    let uid = registration()?;
    if std::env::var("ZNET_CONTROL_UID").ok().as_deref() != Some(uid.to_string().as_str()) {
        return Err("维护服务登记用户已变更".into());
    }
    let mut idle = Instant::now();
    while idle.elapsed() < Duration::from_secs(15) {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(error(e)),
        };
        if peer_uid(&stream) != Ok(uid) || registration()? != uid {
            continue;
        }
        stream.set_nonblocking(false).map_err(error)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(error)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(error)?;
        crate::handle(&mut stream);
        idle = Instant::now();
    }
    Ok(())
}

fn run(
    script_action: &str,
    source: &Path,
    operation: &str,
    previous: &str,
    target: &str,
) -> Result<String, String> {
    // Redirect to anonymous private files, so a blocked child cannot deadlock
    // us on a full pipe. Never return daemon output or recovery paths to UI.
    let private = root()?;
    let mut stdout = tempfile::tempfile_in(&private).map_err(error)?;
    let mut stderr = tempfile::tempfile_in(&private).map_err(error)?;
    let mut child = Command::new("/bin/bash")
        .env_clear()
        .current_dir("/")
        .args(["-c", INSTALLER, "znet-maintenance"])
        .arg(source)
        .arg("")
        .arg(registration()?.to_string())
        .args([
            "preserve",
            script_action,
            "maintenance",
            operation,
            previous,
            target,
        ])
        .stdin(Stdio::null())
        .stdout(stdout.try_clone().map_err(error)?)
        .stderr(stderr.try_clone().map_err(error)?)
        .spawn()
        .map_err(error)?;
    let timeout = Duration::from_secs(if script_action == "status" { 25 } else { 360 });
    let started = Instant::now();
    let exit = loop {
        if let Some(exit) = child.try_wait().map_err(error)? {
            break exit;
        }
        if started.elapsed() >= timeout {
            // Only terminate this installer. The launchd service is never
            // signalled here. The journal and shlock survive an interruption.
            let _ = child.kill();
            let _ = child.wait();
            return Err("后台维护超时，请核实服务及升级恢复状态".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let read = |file: &mut fs::File| -> Result<String, String> {
        file.rewind().map_err(error)?;
        let mut data = Vec::new();
        file.take(8192).read_to_end(&mut data).map_err(error)?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    };
    if !exit.success() {
        if exit.code() == Some(75) {
            return Err(RECOVERY.into());
        }
        // Never echo a failing child's diagnostic to a less privileged client.
        let diagnostic = read(&mut stderr)?;
        let message = diagnostic
            .lines()
            .find_map(|s| s.strip_prefix("znet-maintenance: "));
        return Err(message
            .unwrap_or("后台维护未完成，请检查服务登记、交接和网络还原状态")
            .to_string());
    }
    read(&mut stdout)
}

// A refused connection to an owned socket may be stale after a crash.
// Any listener (even one that fails the znetd protocol) precludes claiming
// that the service is stopped. Do not send it a command or unlink its path.
fn stopped_endpoint(path: &Path, uid: u32) -> Result<(), String> {
    let metadata = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(error(e)),
    };
    if !metadata.file_type().is_socket() || (metadata.uid() != 0 && metadata.uid() != uid) {
        return Err("后台控制端点类型或归属异常".into());
    }
    match UnixStream::connect(path) {
        Ok(_) => Err("后台控制端点仍在使用，无法确认服务已停止".into()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(error(e)),
    }
}

fn status() -> Result<Status, String> {
    let reply = run("status", Path::new(HELPER), "", "", "")?;
    let mut fields = reply.split_ascii_whitespace();
    let version = fields.next().ok_or(RECOVERY)?.to_string();
    version.parse::<znet_updater::Version>()?;
    let flag = |value: Option<&str>| match value {
        Some("1") => Ok(true),
        Some("0") => Ok(false),
        _ => Err("无法核实后台状态".to_string()),
    };
    let snapshot = Status {
        version,
        running: flag(fields.next())?,
        auto_start: flag(fields.next())?,
        pending_start: flag(fields.next())?,
    };
    if fields.next().is_some() {
        return Err("后台状态响应无效".into());
    }
    if !snapshot.running {
        stopped_endpoint(Path::new("/var/run/znetd.sock"), registration()?)?;
    }
    Ok(snapshot)
}

fn check_advance(previous: &str, target: &str) -> Result<(), String> {
    if target.parse::<znet_updater::Version>()? <= previous.parse::<znet_updater::Version>()? {
        return Err("拒绝降级或同版本替换".into());
    }
    Ok(())
}

pub(crate) fn perform(
    action: Action,
    stage: Option<&Path>,
    operation: &str,
) -> Result<Status, String> {
    let mut source = PathBuf::from(HELPER);
    if let Some(path) = stage {
        let private = root()?;
        if !path.starts_with(&private) || path.canonicalize().map_err(error)? != path {
            return Err("更新源目录不属于维护程序".into());
        }
        protected(path, true)?;
        source = path.join("znetd");
        protected(&source, false)?;
    }
    let mut previous = String::new();
    let mut target = String::new();
    let mode = match action {
        Action::Status => return status(),
        Action::Start => "start",
        Action::Stop => "stop",
        Action::Restart => "restart",
        Action::Enable => "enable",
        Action::Disable => "disable",
        Action::Recover => "recover",
        Action::Apply => {
            if stage.is_none() {
                return Err("缺少已验证的更新文件".into());
            }
            let before = status()?;
            if before.pending_start {
                return Err("上一次更新尚未启动验证".into());
            }
            previous = before.version;
            let output = Command::new(&source)
                .env_clear()
                .arg("--version")
                .output()
                .map_err(error)?;
            let version = String::from_utf8_lossy(&output.stdout);
            if !output.status.success() {
                return Err("无法读取候选版本".into());
            }
            target = version
                .split_ascii_whitespace()
                .nth(1)
                .ok_or("缺少候选版本")?
                .to_string();
            // The embedded installer checks both versions again under shlock.
            check_advance(&previous, &target)?;
            "apply"
        }
    };
    run(mode, &source, operation, &previous, &target)?;
    let after = status()?;
    let ok = match action {
        Action::Apply => after.version == target,
        Action::Start | Action::Restart => after.running && !after.pending_start,
        Action::Stop => !after.running,
        Action::Enable => after.auto_start,
        Action::Disable => !after.auto_start,
        Action::Status | Action::Recover => true,
    };
    if !ok {
        return Err("维护后的服务状态不符，请检查修复记录".into());
    }
    Ok(after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_registration_rejects_changed_job_or_owner() {
        let mut job = serde_json::json!({
            "Label": "com.znet.maintainer",
            "ProgramArguments": [format!("{BASE}/znet-maintainer"), "--serve"],
            "EnvironmentVariables": {"ZNET_CONTROL_UID": "501"},
            "Sockets": {"Control": {"SockType":"stream", "SockPathName":SOCKET,
                "SockPathMode":384, "SockPathOwner":501}}
        });
        let uid = |job: &serde_json::Value| registered_uid(&serde_json::to_vec(job).unwrap());
        assert_eq!(uid(&job), Some(501));
        job["Sockets"]["Control"]["SockPathOwner"] = 502.into();
        assert_eq!(uid(&job), None);
        job["Sockets"]["Control"]["SockPathOwner"] = 501.into();
        job["Program"] = "/tmp/other".into();
        assert_eq!(uid(&job), None);
        assert_eq!(registered_uid(b"not a plist"), None);
    }

    #[test]
    fn macos_installation_binds_exact_operation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".maintenance-operation");
        let id = "a".repeat(32);
        assert!(!same_operation(&path, &id));
        fs::write(&path, &id).unwrap();
        assert!(same_operation(&path, &id));
        assert!(!same_operation(&path, &"b".repeat(32)));
        fs::write(&path, format!("{id}\n")).unwrap();
        assert!(!same_operation(&path, &id));
        fs::write(&path, id.to_uppercase()).unwrap();
        assert!(!same_operation(&path, &id.to_uppercase()));
    }

    #[test]
    fn macos_maintenance_only_advances() {
        assert!(check_advance("0.0.45", "0.0.46").is_ok());
        for target in [
            "0.0.44",
            "v0.0.45",
            "0.0.45+replaced",
            "0.0.45-rc.1",
            "../daemon",
        ] {
            assert!(check_advance("0.0.45", target).is_err());
        }
    }

    #[test]
    fn macos_stopped_endpoint_requires_no_listener() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let path = tmp.path().join("control.sock");
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        stopped_endpoint(&path, uid).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        assert!(stopped_endpoint(&path, uid).is_err());
        drop(listener);
        stopped_endpoint(&path, uid).unwrap();
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        fs::write(&path, "unrelated").unwrap();
        assert!(stopped_endpoint(&path, uid).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "unrelated");
    }

    #[test]
    fn macos_maintenance_uses_kernel_credentials() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let path = tmp.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let sender = UnixStream::connect(&path).unwrap();
        let receiver = listener.accept().unwrap().0;
        // SAFETY: geteuid has no preconditions.
        let expected = unsafe { libc::geteuid() };
        assert_eq!(peer_uid(&sender), Ok(expected));
        assert_eq!(peer_uid(&receiver), Ok(expected));
    }
}
