//! # znet-cli
//!
//! 命令行控制与压测工具（Wave 1 / 任务 A3），M1~M2 阶段的主操作界面。
//!
//! 子命令：
//!
//! | 命令 | 说明 |
//! | --- | --- |
//! | `status` | 守护进程状态（阶段 / TUN / 组网对端 / 路由数 / 场景开关） |
//! | `net join` | 加入组网（校验并接受配置，生效需重启实例） |
//! | `net routes` | 覆盖网路由清单 |
//! | `scene list` | 场景规则组与开关状态 |
//! | `scene toggle` | 一键开关场景（切换时 daemon 主动断开受影响的存量连接） |
//! | `conns` | 活跃连接与命中场景 / 线路 |
//! | `exit set` | 设置默认出口 |
//! | `bench` | 控制面往返压测（明确只测控制连接 RTT，不冒充吞吐测试） |
//!
//! 三个模块刻意分离：`args` 只做语法、`client` 只做传输、`render` 只做展示。
//! 这样加一个子命令不需要碰协议，改输出格式也不会影响参数解析。

pub mod args;
pub mod client;
pub mod render;
pub mod update;

use znet_core::{NetError, NetResult};
use znet_daemon::api::{Request, Response};

pub use args::{parse_args, parse_env, Command, Parsed, UsageError, USAGE};
pub use client::{BenchReport, Client};
pub use render::{
    render, render_bench, render_conns, render_exit, render_join, render_reload, render_routes,
    render_scene_list, render_scene_toggle, render_status, render_urltest,
};

/// 一次 CLI 执行的产物。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// 要打印到 stdout 的文本。
    pub text: String,
    /// daemon 是否接受了请求（决定进程退出码）。
    pub success: bool,
}

impl Outcome {
    fn ok(text: String) -> Self {
        Self {
            text,
            success: true,
        }
    }
}

/// `sub add` / `sub refresh` 要等远端拉取 + 解析，5 秒默认超时太短。
pub const SUBSCRIPTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// `urltest` 会串行探测整组节点，留更宽的预算。
pub const URLTEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// 解析控制 socket 的地址。
///
/// 所有子命令（含 `--json` 包装的那条路径）都必须走同一套规则：显式 `--socket`
/// 优先，其次是 `/var/run/znetd.sock`（仅在未设置环境变量时），最后由平台默认值兜底。
/// 否则 `znet-cli --json status` 会在 `znetd` 以系统级 socket 运行时连不上。
pub fn resolve_socket_path(explicit: Option<&std::path::PathBuf>) -> std::path::PathBuf {
    if let Some(path) = explicit {
        return path.clone();
    }
    #[cfg(unix)]
    if std::env::var_os(znet_daemon::SOCKET_ENV).is_none()
        && std::path::Path::new("/var/run/znetd.sock").exists()
    {
        return "/var/run/znetd.sock".into();
    }
    znet_daemon::default_socket_path()
}

/// 需要长超时的命令：返回 `Some` 表示用这个预算而不是默认的 5 秒。
fn timeout_for(command: &Command) -> Option<std::time::Duration> {
    match command {
        // `--json <cmd>` 只是换输出格式，超时策略必须跟着内层命令走。
        Command::Json(inner) => timeout_for(inner),
        Command::Sub { .. } | Command::SubImportFile { .. } => Some(SUBSCRIPTION_TIMEOUT),
        Command::ShareDiscover { .. } => Some(std::time::Duration::from_secs(10)),
        Command::UrlTest { .. } => Some(URLTEST_TIMEOUT),
        Command::ResetNetwork { .. } => Some(std::time::Duration::from_secs(15)),
        _ => None,
    }
}

/// 把子命令映射成控制请求；`Help` 不产生请求。
pub fn request_for(command: &Command) -> Option<Request> {
    match command {
        Command::Update { .. } => None,
        Command::Sub { request } => serde_json::from_str(request).ok(),
        Command::SubImportFile { .. } => None,
        Command::Json(command) => request_for(command),
        Command::RemoteControlInit {
            peers,
            port,
            rotate,
            ..
        } => Some(Request::RemoteControlInit {
            allowed_peers: peers.allowed_peers.clone(),
            max_sharing_peers: (!peers.max_sharing_peers.is_empty())
                .then(|| peers.max_sharing_peers.clone()),
            port: *port,
            rotate: *rotate,
        }),
        Command::DisableTakeover => Some(Request::SetTakeover { enabled: false }),
        Command::PauseTakeover => Some(Request::PauseTakeover),
        Command::UpgradeStatus => Some(Request::UpgradeStatus),
        Command::UpgradePrepare { id, mode, version } => Some(Request::UpgradePrepare {
            id: id.clone(),
            mode: mode.clone(),
            version: version.clone(),
        }),
        Command::UpgradeFinish { id, cancel } => Some(Request::UpgradeFinish {
            id: id.clone(),
            cancel: *cancel,
        }),
        Command::Status | Command::RemoteControlStatus | Command::ShareList => {
            Some(Request::Status)
        }
        Command::Diagnostics { limit, alert_id } => Some(Request::Diagnostics {
            limit: *limit,
            alert_id: alert_id.clone(),
        }),
        Command::ShareAdd { exit } => Some(Request::SharedExitUpsert { exit: exit.clone() }),
        Command::ShareRemove { id } => Some(Request::SharedExitDelete { id: id.clone() }),
        Command::ShareAcl { acl } => Some(Request::SharingAclSet {
            acl: acl.clone(),
            keep_password: false,
        }),
        Command::ShareDiscover { peer } => Some(Request::PeerExitsDiscover { peer: *peer }),
        Command::NetSpeedtest {
            target,
            duration_secs,
            streams,
            mode,
        } => Some(Request::NetSpeedtest {
            target: target.clone(),
            duration_secs: *duration_secs,
            streams: *streams,
            mode: *mode,
        }),
        Command::NetRoutes => Some(Request::NetRoutes),
        Command::SetSymHolePunching { enabled } => {
            Some(Request::SetSymHolePunching { enabled: *enabled })
        }
        Command::SceneList => Some(Request::SceneList),
        Command::SceneGroupList { include_rules } => Some(Request::SceneGroupList {
            include_rules: *include_rules,
        }),
        Command::SceneGroupToggle { id, enabled } => Some(Request::SceneGroupToggle {
            id: id.clone(),
            enabled: *enabled,
        }),
        Command::SceneGroupSubToggle {
            group_id,
            scene_id,
            enabled,
        } => Some(Request::SceneGroupSubToggle {
            group_id: group_id.clone(),
            scene_id: scene_id.clone(),
            enabled: *enabled,
        }),
        Command::OutboundList => Some(Request::OutboundList),
        Command::DeleteOutbound { name } => Some(Request::DeleteOutbound { name: name.clone() }),
        Command::DeleteScene { id } => Some(Request::DeleteScene { id: id.clone() }),
        Command::UpsertOutbound { .. } | Command::UpsertScene { .. } => None,
        Command::SceneToggle { name, enabled } => Some(Request::SceneToggle {
            id: name.clone(),
            enabled: *enabled,
        }),
        Command::Conns => Some(Request::Conns),
        Command::ExitSet { outbound } => Some(Request::ExitSet {
            outbound: outbound.clone(),
        }),
        Command::NetJoin {
            instance_name,
            network_name,
            virtual_ipv4,
            peers,
            enable_exit_node,
        } => Some(Request::NetJoin {
            instance_name: instance_name.clone(),
            network_name: network_name.clone(),
            virtual_ipv4: virtual_ipv4.clone(),
            peers: peers.clone(),
            network_secret: None,
            subnets: None,
            enable_exit_node: *enable_exit_node,
        }),
        Command::Bench { rounds } => Some(Request::Bench { rounds: *rounds }),
        Command::UrlTest { group } => Some(Request::UrlTest {
            nodes: None,
            group: group.clone(),
        }),
        Command::Reload { .. } => Some(Request::Reload { config: None }),
        Command::SnapshotExport { .. } => Some(Request::ExportSnapshot),
        Command::SnapshotImport { .. } => None,
        Command::LogSet { enabled } => Some(Request::SetLogging { enabled: *enabled }),
        Command::LogTail { limit, clear } => Some(Request::Logs {
            limit: *limit,
            clear: *clear,
        }),
        Command::ResetNetwork { local: false } => Some(Request::ResetNetwork),
        Command::ResetNetwork { local: true } => None,
        Command::MetricsOverview { series_secs } => Some(Request::MetricsOverview {
            series_secs: *series_secs,
        }),
        Command::MetricsBreakdown {
            dim,
            range,
            origin,
            outbound,
            limit,
            sort,
        } => Some(Request::MetricsBreakdown {
            dim: *dim,
            range: *range,
            origin: origin.clone(),
            outbound: outbound.clone(),
            limit: *limit,
            sort: *sort,
        }),
        Command::MetricsHistory {
            scope_type,
            scope_key,
            range,
        } => Some(Request::MetricsHistory {
            scope_type: scope_type.clone(),
            scope_key: scope_key.clone(),
            range: *range,
        }),
        Command::MetricsReset { target, key } => Some(Request::MetricsReset {
            target: *target,
            key: key.clone(),
        }),
        Command::MetricsTop { .. } => None,
        Command::Validate { .. } => None,
        Command::Help => None,
    }
}

fn generate_remote_secret() -> NetResult<String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut bytes = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference = 'Stop'; $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [BitConverter]::ToString($b).Replace('-', '').ToLowerInvariant()"])
            .output()?;
        let key = String::from_utf8_lossy(&output.stdout);
        let key = key.trim();
        if output.status.success() && key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(key.to_owned());
        }
        Err(NetError::Config("key generation failed".into()))
    }
    #[cfg(not(any(unix, windows)))]
    Err(NetError::Config("no secure random source".into()))
}

fn init_offline(path: Option<&std::path::Path>, request: Request) -> NetResult<Response> {
    use znet_daemon::config::{ConfigFileLock, ZnetConfig};
    let Request::RemoteControlInit {
        allowed_peers,
        port,
        max_sharing_peers,
        rotate,
    } = request
    else {
        return Err(NetError::Config(
            "offline mode requires remote-control init".into(),
        ));
    };
    let path = path
        .or_else(|| {
            let default = std::path::Path::new("/etc/znet/znet.toml");
            (cfg!(target_os = "linux") && default.is_file()).then_some(default)
        })
        .ok_or_else(|| {
            NetError::Config("daemon unavailable; offline init requires --config <path>".into())
        })?;
    let lock = ConfigFileLock::acquire(path)?;
    let mut config = ZnetConfig::load(path)?;
    let r = &mut config.daemon.remote_control;
    r.enabled = true;
    r.allowed_peers = allowed_peers;
    if let Some(port) = port {
        r.port = port;
    }
    if let Some(max) = max_sharing_peers {
        r.max_sharing_peers = max;
    }
    if config
        .daemon
        .shared_exits
        .iter()
        .any(|exit| exit.enabled && exit.port == r.port)
    {
        return Err(NetError::Config("occupied remote control port".into()));
    }
    let mut data = serde_json::json!({"saved":true,"offline":true,"remote_control":{
        "port":r.port,"enabled":true,"running":false,"has_secret":true,
        "allowed_peers":r.allowed_peers,"max_sharing_peers":r.max_sharing_peers
    }});
    if rotate || r.secret.is_empty() {
        r.secret = generate_remote_secret()?;
        data["secret"] = serde_json::json!(r.secret);
    }
    config.validate()?;
    lock.save_atomic(&config)?;
    Ok(Response::ok(data))
}

/// 执行一条已解析的命令。
///
/// 连接 / 协议失败返回 `Err`（进程退出码 1）；daemon 语义失败（`ok=false`）
/// 返回 `Ok(Outcome { success: false })`，文本里带 daemon 的原始错误。
pub fn run(parsed: &Parsed) -> NetResult<Outcome> {
    let command = match &parsed.command {
        Command::Json(inner) => inner.as_ref(),
        other => other,
    };
    if matches!(
        command,
        Command::RemoteControlInit { .. } | Command::RemoteControlStatus
    ) {
        let client = Client::new(resolve_socket_path(parsed.socket.as_ref()));
        let response = match command {
            Command::RemoteControlInit { config, .. } => {
                let request = request_for(command).expect("remote-control init RPC");
                match client.call_if_running(&request)? {
                    Some(response) => response,
                    None => init_offline(config.as_deref(), request)?,
                }
            }
            _ => client.call(&Request::Status)?,
        };
        let success = response.is_ok()
            && (!matches!(command, Command::RemoteControlStatus)
                || response
                    .data
                    .as_ref()
                    .is_some_and(|d| d["remote_control"].is_object()));
        return Ok(Outcome {
            text: render(&parsed.command, &response),
            success,
        });
    }
    if let Command::Update {
        action,
        yes,
        force,
        channel,
        feed_url,
    } = &parsed.command
    {
        return update::run(
            parsed,
            action,
            *yes,
            *force,
            channel.as_deref(),
            feed_url.as_deref(),
            false,
        )
        .map(Outcome::ok)
        .map_err(znet_core::NetError::Config);
    }
    if let Command::Json(inner) = &parsed.command {
        if let Command::Update {
            action,
            yes,
            force,
            channel,
            feed_url,
        } = inner.as_ref()
        {
            return update::run(
                parsed,
                action,
                *yes,
                *force,
                channel.as_deref(),
                feed_url.as_deref(),
                true,
            )
            .map(Outcome::ok)
            .map_err(znet_core::NetError::Config);
        }
    }
    if let Command::Json(command) = &parsed.command {
        if matches!(
            command.as_ref(),
            Command::Sub { .. } | Command::SubImportFile { .. }
        ) {
            return run_subscription(parsed, command, true);
        }
        let request = request_for(command).ok_or_else(|| {
            znet_core::NetError::Config("JSON unavailable for local command".into())
        })?;
        // 与普通命令共用同一套 socket 发现规则。
        let client = Client::new(resolve_socket_path(parsed.socket.as_ref()));
        let client = match timeout_for(command) {
            Some(timeout) => client.with_timeout(timeout),
            None => client,
        };
        let response = client.call(&request)?;
        return Ok(Outcome {
            text: serde_json::to_string_pretty(&response).unwrap_or_default(),
            success: response.is_ok(),
        });
    }
    if matches!(
        parsed.command,
        Command::Sub { .. } | Command::SubImportFile { .. }
    ) {
        return run_subscription(parsed, &parsed.command, false);
    }
    if parsed.command == Command::Help {
        return Ok(Outcome::ok(USAGE.to_owned()));
    }

    // `validate` 完全是本地行为：不需要 daemon，也不碰系统状态。
    if let Command::Validate { config } = &parsed.command {
        let loaded = znet_daemon::config::ZnetConfig::load_validated(config)?;
        let mut text = format!("config {} OK\n", config.display());
        text.push_str(&serde_json::to_string_pretty(&loaded.summary()).unwrap_or_default());
        return Ok(Outcome::ok(text));
    }

    if let Command::ResetNetwork { local } = &parsed.command {
        if *local {
            let mut runner = znet_platform::SystemRunner;
            let report = znet_platform::emergency_reset_network(&mut runner);
            return Ok(Outcome::ok(render_local_reset(&report, None)));
        }
        let socket = resolve_socket_path(parsed.socket.as_ref());
        let client = Client::new(socket).with_timeout(std::time::Duration::from_secs(15));
        match client.call(&Request::ResetNetwork) {
            Ok(response) => {
                let success = response.is_ok();
                return Ok(Outcome {
                    text: render(&parsed.command, &response),
                    success,
                });
            }
            Err(err) => {
                let mut runner = znet_platform::SystemRunner;
                let report = znet_platform::emergency_reset_network(&mut runner);
                return Ok(Outcome::ok(render_local_reset(
                    &report,
                    Some(&err.to_string()),
                )));
            }
        }
    }

    let socket = resolve_socket_path(parsed.socket.as_ref());
    let client = match timeout_for(&parsed.command) {
        Some(timeout) => Client::new(socket).with_timeout(timeout),
        None => Client::new(socket),
    };

    if let Command::Bench { rounds } = parsed.command {
        let report = client.bench(rounds)?;
        return Ok(Outcome::ok(render_bench(&report)));
    }

    if let Command::MetricsTop {
        interval_secs,
        dim,
        limit,
    } = parsed.command
    {
        use std::io::Write;
        let mut stdout = std::io::stdout();
        loop {
            let status_resp = client.call(&Request::Status)?;
            let overview_resp = client.call(&Request::MetricsOverview {
                series_secs: Some(60),
            })?;
            let breakdown_resp = client.call(&Request::MetricsBreakdown {
                dim,
                range: znet_daemon::metrics::TimeRange::Session,
                origin: None,
                outbound: None,
                limit: Some(limit),
                sort: znet_daemon::metrics::BreakdownSort::Total,
            })?;
            let frame = render::render_metrics_top_frame(
                status_resp.data.as_ref(),
                overview_resp.data.as_ref(),
                breakdown_resp.data.as_ref(),
                dim,
                interval_secs,
            );
            let _ = write!(stdout, "\x1b[2J\x1b[H{frame}");
            let _ = stdout.flush();
            std::thread::sleep(std::time::Duration::from_secs(interval_secs));
        }
    }

    // `reload` 把配置文本一起发给 daemon，由 daemon 做最终校验与热替换。
    if let Command::Reload { config } = &parsed.command {
        let (text, _) = znet_daemon::config::read_config_text(config)?;
        let response = client.call(&Request::Reload { config: Some(text) })?;
        let success = response.is_ok();
        return Ok(Outcome {
            text: render_reload(&response),
            success,
        });
    }

    if let Command::SnapshotImport { file, replace } = &parsed.command {
        let text = std::fs::read_to_string(file).map_err(|e| {
            znet_core::NetError::Config(format!("cannot read snapshot {}: {e}", file.display()))
        })?;
        let snapshot = serde_json::from_str(&text)
            .map_err(|e| znet_core::NetError::Config(format!("invalid snapshot: {e}")))?;
        let response = client.call(&Request::ImportSnapshot {
            snapshot,
            replace: *replace,
        })?;
        return Ok(Outcome {
            text: render_reload(&response),
            success: response.is_ok(),
        });
    }
    if let Command::UpsertOutbound { file } = &parsed.command {
        let text = std::fs::read_to_string(file).map_err(|e| {
            znet_core::NetError::Config(format!("cannot read outbound {}: {e}", file.display()))
        })?;
        let outbound = serde_json::from_str(&text)
            .map_err(|e| znet_core::NetError::Config(format!("invalid outbound JSON: {e}")))?;
        let response = client.call(&Request::UpsertOutbound { outbound })?;
        return Ok(Outcome {
            text: render_reload(&response),
            success: response.is_ok(),
        });
    }
    if let Command::UpsertScene { file } = &parsed.command {
        let text = std::fs::read_to_string(file).map_err(|e| {
            znet_core::NetError::Config(format!("cannot read scene {}: {e}", file.display()))
        })?;
        let scene = serde_json::from_str(&text)
            .map_err(|e| znet_core::NetError::Config(format!("invalid scene JSON: {e}")))?;
        let response = client.call(&Request::UpsertScene { scene })?;
        return Ok(Outcome {
            text: render_reload(&response),
            success: response.is_ok(),
        });
    }
    if let Command::SnapshotExport { out } = &parsed.command {
        let response = client.call(&Request::ExportSnapshot)?;
        if !response.is_ok() {
            return Ok(Outcome {
                text: response.error.unwrap_or_default(),
                success: false,
            });
        }
        let text = serde_json::to_string_pretty(&response.data)
            .map_err(|e| znet_core::NetError::Config(e.to_string()))?;
        if let Some(path) = out {
            std::fs::write(path, format!("{text}\n")).map_err(|e| {
                znet_core::NetError::Config(format!(
                    "cannot write snapshot {}: {e}",
                    path.display()
                ))
            })?;
            return Ok(Outcome::ok(format!(
                "snapshot written to {}",
                path.display()
            )));
        }
        return Ok(Outcome::ok(text));
    }

    let request = request_for(&parsed.command).expect("non-help commands always map to a request");
    let response = client.call(&request)?;
    let success = response.is_ok();
    Ok(Outcome {
        text: render(&parsed.command, &response),
        success,
    })
}

fn render_local_reset(
    report: &znet_platform::NetworkResetReport,
    daemon_err: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    if let Some(err) = daemon_err {
        lines.push(format!("后台服务无响应（{err}），已切换本地强制还原："));
    } else {
        lines.push("已执行本地强制网络还原：".to_owned());
    }
    lines.push(format!(
        "共执行 {} 项清理命令（成功 {} 项，忽略/告警 {} 项）",
        report.executed.len(),
        report.succeeded,
        report.warnings.len()
    ));
    lines.extend(report.warnings.iter().map(|warning| format!("  {warning}")));
    lines.join("\n")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use znet_daemon::{api, DaemonState, Phase, Response};

    fn parsed(command: Command) -> Parsed {
        Parsed {
            command,
            socket: None,
        }
    }

    fn socket_path(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "znet-cli-lib-{}-{}-{}.sock",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        path
    }

    fn state() -> Arc<DaemonState> {
        let state = DaemonState::new()
            .with_outbounds([znet_core::Outbound::Direct(znet_core::DirectOutbound::new(
                "direct",
            ))])
            .with_scenes([znet_core::SceneRuleGroup::enabled(
                "ai-direct",
                "AI 专线",
                "direct",
            )]);
        state.set_phase(Phase::Running);
        state.set_tun("utun7");
        Arc::new(state)
    }

    /// 先在测试线程 bind，避免客户端抢在后台线程之前连接（竞态）。
    fn bind_daemon(path: &Path) -> std::os::unix::net::UnixListener {
        let _ = std::fs::remove_file(path);
        std::os::unix::net::UnixListener::bind(path).unwrap()
    }

    fn spawn_fake_daemon(
        listener: std::os::unix::net::UnixListener,
        state: Arc<DaemonState>,
        requests: usize,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut handled = 0;
            while handled < requests {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                for line in reader.lines() {
                    let Ok(line) = line else { return };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let response = match api::decode_request(&line) {
                        Ok(request) => api::handle(&state, &request),
                        Err(err) => Response::err(err.to_string()),
                    };
                    writer
                        .write_all(api::encode_response(&response).unwrap().as_bytes())
                        .unwrap();
                    writer.flush().unwrap();
                    handled += 1;
                }
            }
        })
    }

    #[test]
    fn discovery_timeout_includes_json() {
        let command = Command::ShareDiscover {
            peer: "::1".parse().unwrap(),
        };
        let budget = Some(std::time::Duration::from_secs(10));
        assert_eq!(timeout_for(&command), budget);
        assert_eq!(timeout_for(&Command::Json(Box::new(command))), budget);
    }

    const EXAMPLE: &str = include_str!("../../../examples/znet.linux-exit.example.toml");

    fn remote_init(socket: &Path, config: &Path, extra: &[&str]) -> Parsed {
        parse_args(
            [
                "--socket",
                socket.to_str().unwrap(),
                "remote-control",
                "init",
                "--allow",
                "10.144.0.2",
                "--config",
                config.to_str().unwrap(),
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
        .unwrap()
    }

    #[test]
    fn offline_init_locks_preserves_and_rotates() {
        use std::os::unix::fs::PermissionsExt;
        use znet_daemon::config::{ConfigFileLock, ZnetConfig};
        let socket = socket_path("off");
        let path = socket.with_extension("toml");
        std::fs::write(&path, EXAMPLE).unwrap();
        let init = remote_init(
            &socket,
            &path,
            &["--port", "12345", "--max-sharing", "10.144.0.0/24"],
        );
        let lock = ConfigFileLock::acquire(&path).unwrap();
        assert!(run(&init).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXAMPLE);
        drop(lock);
        let first = run(&init).unwrap();
        let read = || {
            ZnetConfig::load_validated(&path)
                .unwrap()
                .daemon
                .remote_control
        };
        let r = read();
        assert!(
            r.enabled && r.secret.len() == 64 && r.secret.bytes().all(|b| b.is_ascii_hexdigit())
        );
        assert!(first.text.contains(&r.secret) && first.text.contains("offline=true"));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(bind_daemon(&socket)); // 残留 socket 返回 ConnectionRefused。
        let second = run(&remote_init(&socket, &path, &["--json"])).unwrap();
        assert!(!second.text.contains(&r.secret));
        assert_eq!(read(), r);
        let rotated = run(&remote_init(&socket, &path, &["--rotate"])).unwrap();
        assert_ne!(read().secret, r.secret);
        assert!(rotated.text.contains(&read().secret));
        for file in [socket, path.with_extension("toml.lock"), path] {
            std::fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn online_init_never_overwrites_local_file() {
        let socket = socket_path("rpc");
        let path = socket.with_extension("toml");
        std::fs::write(&path, EXAMPLE).unwrap();
        let init = remote_init(&socket, &path, &["--json"]);
        let listener = bind_daemon(&socket);
        let task = std::thread::spawn(move || {
            for response in [
                Response::ok(
                    serde_json::json!({"saved":true,"remote_control":{"running":false},"secret":"fresh"}),
                ),
                Response::err("authentication failed"),
                Response::err("unknown variant remote-control-init"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert!(matches!(
                    api::decode_request(&line).unwrap(),
                    Request::RemoteControlInit {
                        port: None,
                        max_sharing_peers: None,
                        rotate: false,
                        ..
                    }
                ));
                stream
                    .write_all(api::encode_response(&response).unwrap().as_bytes())
                    .unwrap();
            }
        });
        let result = run(&init).unwrap();
        assert!(result.success && result.text.contains("fresh"));
        for _ in 0..2 {
            assert!(!run(&init).unwrap().success);
        }
        task.join().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXAMPLE);
        assert!(!path.with_extension("toml.lock").exists());
        for file in [socket, path] {
            std::fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn remote_status_uses_local_status_and_rejects_missing_summary() {
        let socket = socket_path("rc");
        let listener = bind_daemon(&socket);
        let task = std::thread::spawn(move || {
            for data in [
                serde_json::json!({"remote_control":{"port":10798,"secret":"hidden"}}),
                serde_json::json!({}),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                assert!(matches!(
                    api::decode_request(&line).unwrap(),
                    Request::Status
                ));
                stream
                    .write_all(
                        api::encode_response(&Response::ok(data))
                            .unwrap()
                            .as_bytes(),
                    )
                    .unwrap();
            }
        });
        let cmd = parse_args([
            "--socket",
            socket.to_str().unwrap(),
            "--json",
            "remote-control",
            "status",
        ])
        .unwrap();
        let result = run(&cmd).unwrap();
        assert!(result.success && result.text.contains("10798") && !result.text.contains("hidden"));
        assert!(!run(&cmd).unwrap().success);
        task.join().unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[test]
    fn connected_timeout_is_not_offline() {
        let socket = socket_path("slow");
        let _listener = bind_daemon(&socket);
        let client = Client::new(&socket).with_timeout(std::time::Duration::from_millis(40));
        let request = request_for(&remote_init(&socket, Path::new("unused"), &[]).command).unwrap();
        assert!(matches!(
            client.call_if_running(&request),
            Err(NetError::Timeout(_))
        ));
        std::fs::remove_file(socket).unwrap();
    }

    #[test]
    fn net_speedtest_end_to_end_text_json_and_old_daemon() {
        let path = socket_path("speedtest");
        let listener = bind_daemon(&path);
        let data = serde_json::json!({
            "hostname": "remote", "target_vip": "10.0.0.2", "mode": "ping",
            "duration_secs": 3, "streams": 4,
            "topology_snapshot": {"route_cost": "p2p", "tunnel_proto": "udp"},
            "rtt": {"min_ms": 1.0, "avg_ms": 2.0, "max_ms": 3.0, "jitter_ms": 0.5}
        });
        let worker = std::thread::spawn({
            let data = data.clone();
            move || {
                for response in [
                    Response::ok(data.clone()),
                    Response::ok(data),
                    Response::err("protocol error: decode request: unknown variant `net-speedtest`, expected `ping`"),
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(&mut stream).read_line(&mut line).unwrap();
                    assert_eq!(api::decode_request(&line).unwrap(), Request::NetSpeedtest {
                        target: "remote".into(), duration_secs: 3, streams: 4,
                        mode: znet_daemon::speedtest::SpeedtestMode::Ping,
                    });
                    stream.write_all(api::encode_response(&response).unwrap().as_bytes()).unwrap();
                }
            }
        });
        let args = ["net", "speedtest", "remote", "--mode", "ping"];
        let mut parsed = args::parse_args(args).unwrap();
        parsed.socket = Some(path.clone());
        let text = run(&parsed).unwrap();
        assert!(text.success);
        assert!(text.text.contains("remote (10.0.0.2) [p2p · udp]"));

        let mut json = args::parse_args(args.into_iter().chain(["--json"])).unwrap();
        json.socket = Some(path.clone());
        let output = run(&json).unwrap();
        assert!(output.success);
        let response: serde_json::Value = serde_json::from_str(&output.text).unwrap();
        assert_eq!(response["data"], data);

        let legacy = run(&parsed).unwrap();
        assert!(!legacy.success);
        assert!(legacy
            .text
            .contains("当前 znetd 版本不支持内置测速，请升级服务"));
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn diagnostics_cli_requests_filtered_details_and_renders_alerts() {
        let parsed = parse_args(["diagnostics", "--limit", "2", "--alert-id", "health-1"]).unwrap();
        assert_eq!(
            request_for(&parsed.command),
            Some(Request::Diagnostics {
                limit: Some(2),
                alert_id: Some("health-1".into()),
            })
        );
        assert!(parse_args(["diagnostics", "--limit", "invalid"]).is_err());
        let response = znet_daemon::api::Response::ok(serde_json::json!({
            "summary": {"health": "degraded", "active_count": 1},
            "alerts": [{
                "id": "health-1", "code": "stun_path_split", "state": "active",
                "severity": "warn", "confidence": "confirmed", "summary": "UDP paths overlap",
                "scope": "example", "occurrences": 3, "related_alert_id": "health-2",
                "suggested_action": {"kind": "add_fake_ip_filter", "pattern": "stun.example"}
            }]
        }));
        let detail = crate::render::render(&parsed.command, &response);
        assert!(detail.contains("health-1 stun_path_split [active / warn / confirmed]"));
        assert!(detail.contains("related alert health-2"));
        assert!(detail.contains("suggested fake-ip filter stun.example"));
        assert!(crate::render::render_status(&serde_json::json!({
            "diagnostics": {"health":"degraded", "active_count":1}
        }))
        .contains("degraded (1 active)"));
        assert!(!crate::render::render_status(&serde_json::json!({})).contains("diagnostics"));
    }

    #[test]
    fn symmetric_hole_punching_cli_maps_both_switch_positions() {
        for (mode, enabled) in [("on", true), ("off", false)] {
            let parsed = crate::args::parse_args(["net", "sym-hole-punching", mode]).unwrap();
            assert_eq!(
                request_for(&parsed.command),
                Some(Request::SetSymHolePunching { enabled })
            );
        }
    }

    #[test]
    fn every_command_maps_to_a_request() {
        let persistent = parse_args(["disable-takeover"]).unwrap();
        assert_eq!(
            request_for(&persistent.command),
            Some(Request::SetTakeover { enabled: false })
        );
        assert_eq!(
            request_for(&Command::PauseTakeover),
            Some(Request::PauseTakeover)
        );
        assert_eq!(request_for(&Command::Status), Some(Request::Status));
        assert_eq!(request_for(&Command::NetRoutes), Some(Request::NetRoutes));
        assert_eq!(request_for(&Command::SceneList), Some(Request::SceneList));
        assert_eq!(request_for(&Command::Conns), Some(Request::Conns));
        assert_eq!(
            request_for(&Command::SceneToggle {
                name: "公司内网".into(),
                enabled: Some(false),
            }),
            Some(Request::SceneToggle {
                id: "公司内网".into(),
                enabled: Some(false),
            })
        );
        assert_eq!(
            request_for(&Command::ExitSet {
                outbound: "direct".into()
            }),
            Some(Request::ExitSet {
                outbound: "direct".into()
            })
        );
        assert_eq!(
            request_for(&Command::NetJoin {
                instance_name: Some("mac-a".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["tcp://a:1".into()],
                enable_exit_node: Some(true),
            }),
            Some(Request::NetJoin {
                instance_name: Some("mac-a".into()),
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["tcp://a:1".into()],
                network_secret: None,
                subnets: None,
                enable_exit_node: Some(true),
            })
        );
        assert_eq!(
            request_for(&Command::Bench { rounds: 3 }),
            Some(Request::Bench { rounds: 3 })
        );
        assert_eq!(request_for(&Command::Help), None);
    }

    #[test]
    fn sharing_commands_construct_requests() {
        use znet_daemon::config::{ExitAclConfig, SharedExitConfig};

        let request =
            |args: &[&str]| request_for(&parse_args(args.iter().copied()).unwrap().command);
        assert_eq!(request(&["share", "list"]), Some(Request::Status));
        assert_eq!(
            request(&[
                "share",
                "add",
                "--id",
                "office",
                "--name",
                "Office",
                "--outbound",
                "direct",
                "--port",
                "10802",
                "--peer",
                "10.144.0.2",
                "--peer",
                "10.144.0.3",
                "--disabled"
            ]),
            Some(Request::SharedExitUpsert {
                exit: SharedExitConfig {
                    id: "office".into(),
                    name: "Office".into(),
                    outbound: "direct".into(),
                    port: 10802,
                    enabled: false,
                    allowed_peers: vec![
                        "10.144.0.2".parse().unwrap(),
                        "10.144.0.3".parse().unwrap()
                    ],
                }
            })
        );
        assert_eq!(
            request(&["share", "remove", "--id", "office"]),
            Some(Request::SharedExitDelete {
                id: "office".into()
            })
        );
        assert_eq!(
            request(&["share", "discover", "--peer", "10.144.0.2"]),
            Some(Request::PeerExitsDiscover {
                peer: "10.144.0.2".parse().unwrap()
            })
        );
        assert_eq!(
            request(&["share", "acl"]),
            Some(Request::SharingAclSet {
                acl: ExitAclConfig::default(),
                keep_password: false,
            })
        );
        assert_eq!(
            request(&[
                "share",
                "acl",
                "--allow-any",
                "--no-allow-loopback",
                "--peer",
                "10.144.0.0/24",
                "--peer",
                "10.145.0.2",
                "--username",
                "user",
                "--password",
                "secret"
            ]),
            Some(Request::SharingAclSet {
                acl: ExitAclConfig {
                    allow_any: true,
                    allow_loopback: false,
                    peers: vec!["10.144.0.0/24".into(), "10.145.0.2".into()],
                    username: Some("user".into()),
                    password: Some("secret".into()),
                },
                keep_password: false,
            })
        );
        assert!(matches!(
            request(&[
                "net",
                "join",
                "--network",
                "mesh",
                "--ip",
                "10.144.0.3/24",
                "--no-enable-exit-node"
            ]),
            Some(Request::NetJoin {
                enable_exit_node: Some(false),
                ..
            })
        ));
    }

    #[test]
    fn help_needs_no_daemon() {
        let outcome = run(&parsed(Command::Help)).unwrap();
        assert!(outcome.success);
        assert!(outcome.text.contains("znet-cli status"));
    }

    /// `--socket` 必须优先于发现逻辑；否则显式指定会被系统路径覆盖。
    #[test]
    fn explicit_socket_wins_over_discovery() {
        let explicit = PathBuf::from("/tmp/explicit-znetd.sock");
        assert_eq!(
            resolve_socket_path(Some(&explicit)),
            explicit,
            "--socket must be authoritative"
        );
    }

    /// 没有显式 `--socket` 时回落到平台默认路径（系统路径存在时优先）。
    #[test]
    fn socket_discovery_falls_back_to_platform_default() {
        let resolved = resolve_socket_path(None);
        #[cfg(unix)]
        {
            let system = PathBuf::from("/var/run/znetd.sock");
            if std::env::var_os(znet_daemon::SOCKET_ENV).is_none() && system.exists() {
                assert_eq!(resolved, system);
                return;
            }
        }
        assert_eq!(resolved, znet_daemon::default_socket_path());
    }

    /// 慢命令必须拿到比默认 5 秒更宽的预算，其余命令沿用默认值。
    #[test]
    fn slow_commands_get_longer_timeouts() {
        assert_eq!(timeout_for(&Command::Status), None);
        assert_eq!(
            timeout_for(&Command::UrlTest { group: None }),
            Some(std::time::Duration::from_secs(60))
        );
        assert_eq!(
            timeout_for(&Command::Sub {
                request: "{\"cmd\":\"subscription-refresh\"}".into()
            }),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            timeout_for(&Command::SubImportFile {
                id: "demo".into(),
                name: None,
                file: PathBuf::from("/tmp/sub.txt"),
            }),
            Some(std::time::Duration::from_secs(30))
        );
        // `--json` 包装的子命令继承同一条规则。
        assert_eq!(
            timeout_for(&Command::Json(Box::new(Command::UrlTest { group: None }))),
            Some(std::time::Duration::from_secs(60))
        );
    }

    /// `--json` 和普通命令必须解析到同一个 socket。
    #[test]
    fn json_path_uses_the_same_socket_discovery() {
        let path = socket_path("js");
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state(), 1);

        let outcome = run(&Parsed {
            command: Command::Json(Box::new(Command::Status)),
            socket: Some(path),
        })
        .unwrap();
        assert!(outcome.success, "{outcome:?}");
        let parsed: serde_json::Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(parsed["ok"], true);
        handle.join().unwrap();
    }

    #[test]
    fn status_end_to_end_against_daemon_protocol() {
        let path = socket_path("status");
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state(), 1);

        let outcome = run(&Parsed {
            command: Command::Status,
            socket: Some(path.clone()),
        })
        .unwrap();
        assert!(outcome.success);
        assert!(outcome.text.contains("phase        running"));
        assert!(outcome.text.contains("tun          utun7"));
        assert!(outcome.text.contains("[on ] AI 专线 -> direct"));

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn semantic_failure_is_not_a_transport_error() {
        let path = socket_path("bad-exit");
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state(), 1);

        let outcome = run(&Parsed {
            command: Command::ExitSet {
                outbound: "ghost".into(),
            },
            socket: Some(path),
        })
        .unwrap();
        assert!(!outcome.success);
        // daemon 的错误带 NetError::Config 前缀，CLI 只负责原样前置 "error: "
        assert!(outcome.text.starts_with("error: "), "{}", outcome.text);
        assert!(
            outcome.text.contains("unknown outbound"),
            "{}",
            outcome.text
        );

        handle.join().unwrap();
    }

    #[test]
    fn net_join_end_to_end() {
        let path = socket_path("join");
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state(), 1);

        let outcome = run(&Parsed {
            command: Command::NetJoin {
                instance_name: None,
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["router.lan:11010".into()],
                enable_exit_node: None,
            },
            socket: Some(path.clone()),
        })
        .unwrap();
        assert!(outcome.success);
        assert!(outcome
            .text
            .contains("accepted network rea-home with 1 peer(s)"));
        // daemon 侧已热生效（overlay 世代推进 -> 后台 supervisor 重启 EasyTier），
        // 不再提示用户重启实例。
        assert!(!outcome.text.contains("restart required"));

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bench_end_to_end() {
        let path = socket_path("bench");
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state(), 3);

        let outcome = run(&Parsed {
            command: Command::Bench { rounds: 3 },
            socket: Some(path.clone()),
        })
        .unwrap();
        assert!(outcome.success);
        assert!(outcome.text.contains("control-plane RTT over 3 round(s)"));

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_daemon_is_a_transport_error() {
        let err = run(&Parsed {
            command: Command::Status,
            socket: Some(socket_path("absent")),
        })
        .unwrap_err();
        assert!(err.to_string().contains("cannot reach z-net daemon"));
    }
}

fn run_subscription(parsed: &Parsed, command: &Command, json: bool) -> NetResult<Outcome> {
    let request = match command {
        Command::SubImportFile { id, name, file } => Request::SubscriptionImportText {
            import_rules: None,
            id: id.clone(),
            name: name.clone(),
            content: std::fs::read_to_string(file)?,
        },
        _ => request_for(command).expect("subscription request"),
    };
    // 订阅操作要等远端拉取，统一用 30 秒预算；socket 发现规则与其它命令一致。
    let client =
        Client::new(resolve_socket_path(parsed.socket.as_ref())).with_timeout(SUBSCRIPTION_TIMEOUT);
    let mut response = client.call(&request)?;
    // Mutation outcomes describe runtime rebuilds. Read the resulting inventory for useful counts.
    if response.is_ok()
        && !matches!(
            request,
            Request::SubscriptionList | Request::SubscriptionDelete { .. }
        )
    {
        response = client.call(&Request::SubscriptionList)?;
        let id = match &request {
            Request::SubscriptionUpsert { subscription, .. } => Some(&subscription.id),
            Request::SubscriptionRefresh { id } => id.as_ref(),
            Request::SubscriptionSelect { id, .. } | Request::SubscriptionImportText { id, .. } => {
                Some(id)
            }
            _ => None,
        };
        if let Some(id) = id {
            if let Some(rows) = response
                .data
                .as_mut()
                .and_then(|d| d.get_mut("subscriptions"))
                .and_then(|d| d.as_array_mut())
            {
                rows.retain(|s| s["id"].as_str() == Some(id));
            }
        }
    }
    Ok(Outcome {
        text: if json {
            serde_json::to_string_pretty(&response).unwrap_or_default()
        } else {
            render::render_subscriptions(&response)
        },
        success: response.is_ok(),
    })
}
