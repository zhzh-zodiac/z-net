//! The on-demand LocalSystem service only runs the installer built into this
//! executable. No script, path, command line or credential comes from a client.
#[path = "windows/pipe.rs"]
mod pipe;
#[path = "windows/protection.rs"]
mod protection;
#[path = "windows/scm.rs"]
mod scm;

use crate::{Action, Status};
use std::{
    ffi::OsStr,
    fs,
    io::{Read, Write},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub(crate) use pipe::connect;
pub(crate) use scm::serve;

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn install_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("Missing Program Files directory")?;
    Ok(base.join("z-net"))
}

pub(crate) fn root() -> Result<PathBuf, String> {
    let dir = install_dir()?;
    let private = dir.join("maintenance");
    protection::verify_dir(&dir, false)?;
    protection::verify_dir(&private, true)?;
    Ok(private)
}

fn registered_dir(base: &Path, image: &str) -> Result<PathBuf, String> {
    let prefix = format!(r#""{}\bin-"#, base.display());
    let suffix = format!(
        r#"\znetd.exe" --service --config "{}\config\znet.toml" --socket tcp://127.0.0.1:17777"#,
        base.display()
    );
    let id = image
        .strip_prefix(&prefix)
        .and_then(|tail| tail.strip_suffix(&suffix))
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or("Unexpected registered daemon path")?;
    Ok(base.join(format!("bin-{id}")))
}

pub(crate) fn installed(operation: &str) -> Result<PathBuf, String> {
    let dir = registered_dir(&install_dir()?, &scm::Service::daemon_path()?)?;
    protection::verify_dir(&dir, false)?;
    let mut id = String::new();
    crate::regular(&dir.join(".maintenance-operation"))?
        .take(33)
        .read_to_string(&mut id)
        .map_err(|e| e.to_string())?;
    if id.len() != 32 || id != operation {
        return Err("The installed service does not match this operation".into());
    }
    Ok(dir)
}

fn owner(dir: &Path) -> Result<String, String> {
    let sid = fs::read_to_string(dir.join("control.sid")).map_err(|e| e.to_string())?;
    if !sid.starts_with("S-1-")
        || sid.len() > 184
        || !sid[4..].bytes().all(|c| c.is_ascii_digit() || c == b'-')
    {
        return Err("Invalid registered maintenance SID".into());
    }
    Ok(sid)
}

fn verb(action: Action) -> &'static str {
    match action {
        Action::Status => "Status",
        Action::Start => "Start",
        Action::Stop => "Stop",
        Action::Restart => "Restart",
        Action::Enable => "Enable",
        Action::Disable => "Disable",
        Action::Apply => "Apply",
        Action::Recover => "Recover",
    }
}

pub(crate) fn perform(
    action: Action,
    stage: Option<&Path>,
    operation: &str,
) -> Result<Status, String> {
    let dir = root()?;
    if action == Action::Apply && stage.is_none() {
        return Err("Missing verified Windows service files".into());
    }
    if let Some(path) = stage {
        if !matches!(action, Action::Apply | Action::Recover)
            || !path.starts_with(&dir)
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err("Invalid protected service stage".into());
        }
    }
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing SystemRoot")?).join("System32");
    // Materialize only the embedded source. Keep the private, random file
    // alive for the child and remove it even if the operation fails.
    let mut script = tempfile::Builder::new()
        .suffix(".ps1")
        .tempfile_in(&dir)
        .map_err(|e| e.to_string())?;
    script
        .write_all(include_bytes!(
            "../../../scripts/install-windows-service.ps1"
        ))
        .map_err(|e| e.to_string())?;
    let script = script.into_temp_path();
    let mut child = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .current_dir(&system)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script)
        .args([
            "-Maintenance",
            verb(action),
            "-ControlUserSid",
            &owner(&dir)?,
        ])
        .arg("-DistDir")
        .arg(stage.unwrap_or(&dir))
        .args([
            "-ParentOperation",
            if operation.is_empty() {
                "none"
            } else {
                operation
            },
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    // Drain both streams while the script runs. Never relay PowerShell error
    // records (they may contain protected paths or profile data) to the caller.
    fn drain(mut stream: impl Read + Send + 'static) -> thread::JoinHandle<String> {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stream).take(64 * 1024).read_to_end(&mut buf);
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
            String::from_utf8_lossy(&buf).into_owned()
        })
    }
    let out = drain(child.stdout.take().unwrap());
    let err = drain(child.stderr.take().unwrap());
    let timeout =
        Instant::now() + Duration::from_secs(if action == Action::Status { 30 } else { 360 });
    let exit = loop {
        if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
            break exit;
        }
        if Instant::now() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Windows maintenance timed out. Check service recovery.".into());
        }
        thread::sleep(Duration::from_millis(80));
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    parse_result(exit.success(), &stdout, &stderr)
}

fn parse_result(success: bool, stdout: &str, stderr: &str) -> Result<Status, String> {
    if success {
        if let Some(json) = stdout
            .lines()
            .last()
            .and_then(|s| s.strip_prefix("ZNET_STATUS="))
        {
            return serde_json::from_str(json)
                .map_err(|_| "Invalid Windows service receipt".into());
        }
    }
    if stderr.contains("ZNET_RECOVERY_REQUIRED") {
        return Err("service recovery required".into());
    }
    if stderr.contains("ZNET_VERSION_REJECTED") {
        return Err("Windows service package must be newer than the registered version".into());
    }
    // Restrict diagnostics to known installer failures and a numeric source
    // location. Native command output may contain paths or profile content.
    let message = [
        ("Migration required", "旧后台需要先完成授权迁移"),
        ("Unexpected backup ACL", "服务目录权限或管理用户不匹配"),
        (
            "Unexpected managed service",
            "系统后台登记或启动策略不符合预期",
        ),
        (
            "Maintenance registration changed",
            "维护程序登记或管理用户已变化",
        ),
        ("Unverified managed", "后台进程或控制端口归属核验失败"),
        ("control handshake timed out", "后台启动后控制接口未就绪"),
        ("Control port 17777", "后台控制端口 17777 已被占用"),
        ("Pending service files", "待启动的后台文件与升级备份不匹配"),
        (
            "Interrupted upgrade rolled back",
            "中断的升级已回退，可以重试",
        ),
        ("network restoration", "系统网络还原尚未确认"),
    ]
    .into_iter()
    .find_map(|(pattern, message)| stderr.contains(pattern).then_some(message))
    .unwrap_or("Windows 后台维护失败，请检查服务登记、控制端口和网络还原状态");
    let line = stderr
        .lines()
        .find_map(|line| line.strip_prefix("ZNET_SCRIPT_LINE=")?.parse::<u32>().ok());
    Err(match line {
        Some(n) => format!("{message}（安装脚本第 {n} 行）"),
        None => message.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daemon_registration_must_match_fixed_system_profile() {
        let base = Path::new(r"C:\Program Files\z-net");
        let id = "a".repeat(32);
        let path = format!(
            r#""C:\Program Files\z-net\bin-{id}\znetd.exe" --service --config "C:\Program Files\z-net\config\znet.toml" --socket tcp://127.0.0.1:17777"#
        );
        assert_eq!(
            registered_dir(base, &path).unwrap(),
            base.join(format!("bin-{id}"))
        );
        for other in [
            path.replace(&id, r"..\other"),
            path.replace("znet.toml", "user.toml"),
            format!("{path} --other"),
        ] {
            assert!(registered_dir(base, &other).is_err());
        }
    }

    #[test]
    fn result_must_be_terminal_and_successful() {
        let line = "done\r\nZNET_STATUS={\"version\":\"1.2.3\",\"running\":false,\"auto_start\":true,\"pending_start\":true}\r\n";
        assert!(parse_result(true, line, "").unwrap().pending_start);
        assert!(parse_result(false, line, "").is_err());
        let refusal = parse_result(
            false,
            line,
            "ZNET_SCRIPT_LINE=18\r\nUnexpected backup ACL at PRIVATE",
        )
        .unwrap_err();
        assert!(refusal.contains("18") && refusal.contains("权限") && !refusal.contains("PRIVATE"));
        assert!(parse_result(true, &format!("{line}error"), "").is_err());
        assert!(
            matches!(parse_result(false, "", "ZNET_RECOVERY_REQUIRED"), Err(s) if s=="service recovery required")
        );
    }
}
