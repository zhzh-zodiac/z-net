use crate::{resolve_socket_path, Client, Parsed};
use serde_json::Value;
use znet_daemon::api::Request;
use znet_updater::{Manager, Result, UpdateConfig};
pub fn render(data: &Value) -> String {
    format!(
        "Current: {}\nUpdate: {}\nLatest: {} ({})\nSize: {} / {} bytes\n{}\n{}{}",
        data["current_version"]
            .as_str()
            .unwrap_or(znet_updater::VERSION),
        data["state"].as_str().unwrap_or("unknown"),
        data["manifest"]["version"].as_str().unwrap_or("-"),
        data["manifest"]["channel"].as_str().unwrap_or("-"),
        data["downloaded"].as_u64().unwrap_or(0),
        data["total"].as_u64().unwrap_or(0),
        data["manifest"]["notes"].as_str().unwrap_or(""),
        if data["signature_verified"] == true {
            "Signature verified\n"
        } else {
            "No verified manifest\n"
        },
        data["path"]
            .as_str()
            .or(data["error"].as_str())
            .unwrap_or("")
    )
}
fn call(client: &Client, request: &Request) -> Result<Value> {
    let response = client.call(request).map_err(|e| e.to_string())?;
    if !response.ok {
        return Err(response.error.unwrap_or("update command failed".into()));
    }
    Ok(response.data.unwrap_or(Value::Null))
}
fn wait(client: &Client, downloading: bool) -> Result<Value> {
    let start = std::time::Instant::now();
    let mut seen = false;
    loop {
        let data = call(client, &Request::UpdateStatus)?;
        let state = data["state"].as_str().unwrap_or("idle");
        seen |= ["checking", "downloading", "verifying"].contains(&state);
        if state == "failed" {
            return Err(data["error"].as_str().unwrap_or("update failed").into());
        }
        if (seen || start.elapsed().as_millis() > 500)
            && (if downloading {
                state == "ready"
            } else {
                ["available", "up-to-date"].contains(&state)
            })
        {
            return Ok(data);
        }
        if start.elapsed().as_secs() > 1800 {
            return Err("update wait timed out".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}
fn format_output(data: &Value, as_json: bool) -> Result<String> {
    if as_json {
        serde_json::to_string_pretty(data).map_err(|e| e.to_string())
    } else {
        Ok(render(data))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopUpdate {
    pub platform: String,
    pub current: String,
    pub digest: Option<String>,
}
impl DesktopUpdate {
    // No socket discovery, status probe, automatic daemon launch or installer.
    pub(crate) fn run(&self, action: &str, channel: Option<&str>, json: bool) -> Result<String> {
        let config = UpdateConfig {
            channel: channel.unwrap_or("stable").into(),
            ..Default::default()
        };
        let manager = Manager::new(znet_updater::manager::desktop_staging()?);
        let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
        let snapshot = runtime.block_on(manager.desktop_update(
            &config,
            &self.platform,
            &self.current,
            action == "download",
            self.digest.as_deref(),
        ))?;
        format_output(
            &serde_json::to_value(snapshot).map_err(|e| e.to_string())?,
            json,
        )
    }
}

pub fn run(
    parsed: &Parsed,
    action: &str,
    yes: bool,
    force: bool,
    channel: Option<&str>,
    feed_url: Option<&str>,
    as_json: bool,
) -> Result<String> {
    if action == "apply" && !cfg!(target_os = "linux") {
        let msg = "请在桌面端「设置 → 软件更新」下载并重启安装。";
        return if as_json {
            serde_json::to_string_pretty(&serde_json::json!({
                "supported": false,
                "message": msg,
            }))
            .map_err(|e| e.to_string())
        } else {
            Ok(msg.into())
        };
    }
    let client = Client::new(resolve_socket_path(parsed.socket.as_ref()));
    let daemon = client
        .call(&Request::UpdateStatus)
        .ok()
        .filter(|r| r.ok)
        .and_then(|r| r.data);
    let mut config = daemon
        .as_ref()
        .and_then(|d| serde_json::from_value::<UpdateConfig>(d["config"].clone()).ok())
        .unwrap_or_default();
    if let Some(c) = channel {
        config.channel = c.into();
    }
    if let Some(url) = feed_url {
        config.feed_url = url.into();
    }
    config.validate()?;
    if action == "status" {
        return daemon
            .as_ref()
            .ok_or_else(|| "daemon unavailable; run update check".into())
            .and_then(|d| format_output(d, as_json));
    }
    if action == "apply" && !yes {
        use std::io::Write;
        print!("更新将重启 znetd 并暂时中断网络，继续？[y/N] ");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            return Err("update cancelled".into());
        }
    }
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let data = if action != "apply" && daemon.is_some() && channel.is_none() && feed_url.is_none() {
        if action == "check" {
            call(&client, &Request::UpdateCheck)?;
            wait(&client, false)?
        } else {
            if daemon
                .as_ref()
                .is_none_or(|s| s["state"] != "available" && s["state"] != "ready")
            {
                call(&client, &Request::UpdateCheck)?;
                let d = wait(&client, false)?;
                if d["state"] == "up-to-date" {
                    return format_output(&d, as_json);
                }
            }
            call(&client, &Request::UpdateDownload { platform: None })?;
            wait(&client, true)?
        }
    } else {
        let manager = Manager::new(znet_updater::manager::default_staging());
        let snapshot = runtime.block_on(manager.check(&config))?;
        if action == "check" || snapshot.state == "up-to-date" {
            let value = serde_json::to_value(snapshot).map_err(|e| e.to_string())?;
            return format_output(&value, as_json);
        }
        if action == "apply"
            && !force
            && config.ignored_version.as_deref()
                == snapshot.manifest.as_ref().map(|m| m.version.as_str())
        {
            return Err("version is ignored; use --force to install it".into());
        }
        let reuse = daemon.as_ref().filter(|d| {
            !force
                && action == "apply"
                && d["state"] == "ready"
                && d["platform"] == "linux-x86_64"
                && snapshot.manifest.as_ref().is_some_and(|m| {
                    d["manifest"]["version"] == m.version
                        && m.platforms.get("linux-x86_64").is_some_and(|a| {
                            d["manifest"]["platforms"]["linux-x86_64"]["sha256"] == a.sha256
                        })
                })
        });
        if let Some(data) = reuse {
            data.clone()
        } else {
            serde_json::to_value(runtime.block_on(manager.download(None))?)
                .map_err(|e| e.to_string())?
        }
    };
    if action != "apply" {
        return format_output(&data, as_json);
    }
    // Reverify the staged file immediately before extraction, including reused files.
    let snapshot: znet_updater::Snapshot =
        serde_json::from_value(data.clone()).map_err(|e| e.to_string())?;
    let manifest = snapshot.manifest.ok_or("missing manifest")?;
    let asset = manifest
        .platforms
        .get("linux-x86_64")
        .ok_or("missing Linux asset")?;
    let path = snapshot.path.ok_or("missing staged archive")?;
    znet_updater::verify::file(&path, &asset.sha256, asset.size)?;
    let extracted = path.with_extension(format!("extract-{}", std::process::id()));
    znet_updater::linux_apply::unpack(&path, &extracted)?;

    let result = znet_updater::linux_apply::replace(
        &extracted,
        std::path::Path::new("/usr/local/bin"),
        || {
            let status = std::process::Command::new("systemctl")
                .args(["restart", "znetd"])
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err("systemctl restart failed".into())
            }
        },
        || {
            for _ in 0..30 {
                if let Ok(status) = call(&client, &Request::Status) {
                    if status["version"] == manifest.version
                        && ["running", "paused"].contains(&status["phase"].as_str().unwrap_or(""))
                    {
                        return Ok(());
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err("new daemon health/version check failed".into())
        },
    );
    let _ = std::fs::remove_dir_all(extracted);
    result?;
    if as_json {
        serde_json::to_string_pretty(&serde_json::json!({
            "installed": true,
            "version": manifest.version,
            "healthy": true,
        }))
        .map_err(|e| e.to_string())
    } else {
        Ok(format!(
            "Installed {}. Daemon health check passed.",
            manifest.version
        ))
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn arguments() {
        for action in ["check", "status", "download", "apply"] {
            assert!(crate::parse_args(["update", action]).is_ok());
        }
        assert!(crate::parse_args([
            "update",
            "apply",
            "--yes",
            "--force",
            "--channel",
            "beta",
            "--feed-url",
            znet_updater::BETA_FEED
        ])
        .is_ok());
        assert!(crate::parse_args(["update", "apply", "--channel", "bad"]).is_err());
        assert!(crate::parse_args([
            "update",
            "check",
            "--feed-url",
            "https://mirror.test/latest.json"
        ])
        .is_err());
        assert!(
            crate::parse_args(["update", "apply", "--feed-url", "http://mirror.test"]).is_err()
        );
    }
    #[test]
    fn desktop_options_are_local_only() {
        let digest = "a".repeat(64);
        let args = [
            "update",
            "download",
            "--local",
            "--platform",
            "windows-x64-installer",
            "--client-version",
            "1.2.3",
            "--sha256",
            &digest,
            "--json",
        ];
        let parsed = crate::parse_args(args).unwrap();
        let crate::Command::Json(command) = parsed.command else {
            panic!()
        };
        let crate::Command::Update {
            local: Some(local), ..
        } = *command
        else {
            panic!()
        };
        assert_eq!(local.platform, "windows-x64-installer");
        assert_eq!(local.current, "1.2.3");
        assert_eq!(local.digest.as_deref(), Some(digest.as_str()));
        for (index, replacement) in [
            (1, "apply"),
            (1, "status"),
            (1, "check"),
            (2, "--json"),
            (4, "linux-x86_64"),
            (6, "1.2"),
            (8, "../cache"),
        ] {
            let mut invalid = args;
            invalid[index] = replacement;
            assert!(crate::parse_args(invalid).is_err());
        }
        assert!(crate::parse_args(["update", "check", "--local"]).is_err());
        assert!(crate::parse_args([
            "update",
            "check",
            "--local",
            "--platform",
            "macos-arm64",
            "--client-version",
            "0.0.46"
        ])
        .is_ok());
    }
    #[test]
    fn output() {
        let s = super::render(
            &serde_json::json!({"state":"ready","current_version":"1.0.0","manifest":{"version":"2.0.0","notes":"Fixes"},"downloaded":10,"total":10}),
        );
        assert!(s.contains("2.0.0"));
        assert!(s.contains("10 / 10"));
    }
}
