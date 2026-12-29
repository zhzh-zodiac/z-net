use super::{ControlScope, Request, Response};
use crate::state::DaemonState;
use serde_json::json;
use std::time::Duration;
use znet_core::{Endpoint, NetError};

pub(crate) fn authorize(scope: ControlScope, request: &Request, _state: &DaemonState) -> bool {
    use Request::*;
    scope == ControlScope::Local
        || match request {
            Ping
            | Status
            | NetRoutes
            | Conns
            | ClosedConns { .. }
            | Diagnostics { .. }
            | MetricsOverview { .. }
            | MetricsBreakdown { .. }
            | MetricsHistory { .. }
            | Logs { clear: false, .. }
            | SubscriptionList
            | SubscriptionDelete { .. }
            | SubscriptionRefresh { .. }
            | SubscriptionSelect { .. }
            | SubscriptionImportText {
                import_rules: None | Some(false),
                ..
            }
            | OutboundList
            | UrlTest { .. }
            | SharedExitUpsert { .. }
            | SharedExitDelete { .. }
            | SharingAclSet {
                acl:
                    crate::config::ExitAclConfig {
                        allow_any: false, ..
                    },
                ..
            }
            | UpdateStatus
            | UpdateCheck
            | UpdateDownload { .. }
            | UpdateCancel => true,
            SubscriptionUpsert { subscription, .. } => !subscription.import_rules,
            UpdateApply => cfg!(target_os = "linux"),
            _ => false,
        }
}

pub(super) fn configure(state: &DaemonState, request: &Request) -> Response {
    let mut generated = None;
    let result = state.update_remote_config(|config| {
        let r = &mut config.daemon.remote_control;
        let (enabled, port, allowed, max) = match request {
            Request::RemoteControlInit {
                allowed_peers,
                port,
                max_sharing_peers,
                rotate,
            } => {
                if *rotate || r.secret.is_empty() {
                    let mut bytes = [0; 32];
                    getrandom::fill(&mut bytes)
                        .map_err(|_| NetError::Config("key generation failed".into()))?;
                    r.secret = hex::encode(bytes);
                    generated = Some(r.secret.clone());
                }
                (Some(true), *port, Some(allowed_peers), max_sharing_peers)
            }
            Request::RemoteControlSet {
                enabled,
                port,
                allowed_peers,
                max_sharing_peers,
            } => (*enabled, *port, allowed_peers.as_ref(), max_sharing_peers),
            _ => unreachable!(),
        };
        if let Some(v) = enabled {
            r.enabled = v
        }
        if let Some(v) = port {
            r.port = v
        }
        if let Some(v) = allowed {
            r.allowed_peers = v.clone()
        }
        if let Some(v) = max {
            r.max_sharing_peers = v.clone()
        }
        if matches!(r.port, 0 | 10799..=10801)
            || (r.enabled
                && config
                    .daemon
                    .shared_exits
                    .iter()
                    .any(|e| e.enabled && e.port == r.port))
        {
            return Err(NetError::Config(
                "reserved or occupied remote control port".into(),
            ));
        }
        Ok(())
    });
    if let Err(e) = result {
        return Response::err(e.to_string());
    }
    let mut data = json!({"saved":true,"remote_control":state.status().remote_control});
    if let Some(secret) = generated {
        data["secret"] = json!(secret)
    }
    Response::ok(data)
}

fn failure(code: &str) -> Response {
    Response {
        ok: false,
        data: Some(json!({"error_code":code})),
        error: Some(code.into()),
    }
}

pub(crate) async fn frame(
    conn: &mut znet_transport::BoxStreamConn,
    max: usize,
) -> Result<String, &'static str> {
    let mut out = Vec::new();
    let mut buf = [0; 16384];
    loop {
        let n = conn.read(&mut buf).await.map_err(|_| "peer_offline")?;
        if n == 0 {
            return Err("peer_offline");
        }
        if n > max - out.len() {
            return Err("frame_too_large");
        }
        out.extend_from_slice(&buf[..n]);
        if buf[..n].contains(&b'\n') {
            if !out.ends_with(b"\n") {
                return Err("auth_failed");
            }
            return String::from_utf8(out).map_err(|_| "auth_failed");
        }
    }
}

pub(crate) async fn transact(
    mut conn: znet_transport::BoxStreamConn,
    token: &str,
    payload: &str,
) -> Result<Response, &'static str> {
    let challenge = frame(&mut conn, 256).await?;
    let nonce = super::decode_control_challenge(token, &challenge).map_err(|_| "auth_failed")?;
    let signed = super::authenticate_control_request(token, nonce, payload);
    if signed.len() > crate::server::REMOTE_REQUEST {
        return Err("frame_too_large");
    }
    conn.write_all(signed.as_bytes())
        .await
        .map_err(|_| "peer_offline")?;
    let mut line = frame(&mut conn, crate::server::REMOTE_RESPONSE).await?;
    let pull = payload.len() < 256
        && matches!(
            super::decode_request(payload),
            Ok(Request::SyncPull { version: 2 })
        );
    let mut response_nonce = nonce.to_owned();
    if pull {
        if let Ok(second) = super::decode_control_challenge(token, &line) {
            if second == nonce {
                return Err("auth_failed");
            }
            response_nonce = second.to_owned();
            let proof = super::authenticate_control_request(token, second, crate::sync::CONFIRM);
            conn.write_all(proof.as_bytes())
                .await
                .map_err(|_| "peer_offline")?;
            line = frame(&mut conn, crate::server::REMOTE_RESPONSE).await?;
        }
    }
    let raw = super::authenticate_control_response(token, &response_nonce, &line)
        .map_err(|_| "auth_failed")?;
    let response = super::decode_response(raw).map_err(|_| "remote_denied")?;
    if pull && response.ok && response_nonce == nonce {
        return Err("sync_direct_connection_required");
    }
    if !response.ok && response.error.as_deref() == Some("remote_denied") {
        return Err("remote_denied");
    }
    Ok(response)
}

pub(super) async fn exchange(state: &DaemonState, r: &Request) -> Response {
    let Request::RemoteControlExchange {
        peer,
        port,
        token,
        request,
        connect_timeout_ms,
        request_timeout_ms,
    } = r
    else {
        unreachable!()
    };
    if matches!(port, 0 | 10799..=10801) {
        return failure("remote_denied");
    }
    if token.0.len() != 64 || !token.0.bytes().all(|b| b.is_ascii_hexdigit()) {
        return failure("auth_failed");
    }
    if !state.remote_peer_online(*peer) {
        return failure("peer_offline");
    }
    let Some(transport) = state
        .overlay_transport()
        .filter(|t| t.name() == "overlay-os")
    else {
        return failure("interface_unbound");
    };
    let payload = match request.as_str() {
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(v) if v.is_object() => v.to_string(),
            _ => return failure("remote_denied"),
        },
        None => request.to_string(),
    };
    let pull = if payload.len() < 256
        && matches!(
            super::decode_request(&payload),
            Ok(Request::SyncPull { .. })
        ) {
        let Some(id) = state.sync_direct_peer(*peer) else {
            return failure("sync_direct_connection_required");
        };
        Some((state.sync_session(), id))
    } else {
        None
    };
    if payload.len() + 66 > crate::server::REMOTE_REQUEST {
        return failure("frame_too_large");
    }
    let conn = match tokio::time::timeout(
        Duration::from_millis(connect_timeout_ms.unwrap_or(8000).min(30000)),
        transport.dial(Endpoint::overlay(*peer, *port)),
    )
    .await
    {
        Err(_) => return failure("timeout"),
        Ok(Err(NetError::Io(e)))
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::HostUnreachable
            ) =>
        {
            return failure("peer_offline")
        }
        Ok(Err(NetError::Io(e))) if e.kind() == std::io::ErrorKind::TimedOut => {
            return failure("timeout")
        }
        Ok(Err(_)) => return failure("interface_unbound"),
        Ok(Ok(c)) => c,
    };
    match tokio::time::timeout(
        Duration::from_millis(request_timeout_ms.unwrap_or(15000).min(180000)),
        transact(conn, &token.0, &payload),
    )
    .await
    {
        Err(_) => failure("timeout"),
        Ok(Err(code)) => failure(code),
        Ok(Ok(_))
            if pull.is_some_and(|(session, id)| {
                session != state.sync_session() || state.sync_direct_peer(*peer) != Some(id)
            }) =>
        {
            failure("sync_expired_or_changed")
        }
        Ok(Ok(response)) => response,
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn apply(_: &DaemonState) -> Response {
    Response::err("update apply requires Linux")
}

#[cfg(any(test, target_os = "linux"))]
fn verified_version(snapshot: &znet_updater::Snapshot, arch: &str) -> Result<String, String> {
    if snapshot.state != "ready" || !snapshot.signature_verified {
        return Err("signed update is not ready".into());
    }
    let manifest = snapshot.manifest.as_ref().ok_or("missing manifest")?;
    let key = znet_updater::manifest::platform("linux", arch, false)?;
    if snapshot.platform.as_deref() != Some(key) {
        return Err("wrong update platform".into());
    }
    let asset = manifest.platforms.get(key).ok_or("missing asset")?;
    znet_updater::verify::file(
        snapshot.path.as_deref().ok_or("missing staged file")?,
        &asset.sha256,
        asset.size,
    )
    .map_err(|_| "staged file verification failed")?;
    Ok(manifest.version.clone())
}

#[cfg(any(target_os = "linux", test))]
struct Applying;
#[cfg(any(target_os = "linux", test))]
static APPLYING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(any(target_os = "linux", test))]
impl Applying {
    fn start() -> Option<Self> {
        if APPLYING.swap(true, std::sync::atomic::Ordering::AcqRel) {
            None
        } else {
            Some(Self)
        }
    }
}
#[cfg(any(target_os = "linux", test))]
impl Drop for Applying {
    fn drop(&mut self) {
        APPLYING.store(false, std::sync::atomic::Ordering::Release)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn apply(state: &DaemonState) -> Response {
    use std::process::{Command, Stdio};
    let Some(guard) = Applying::start() else {
        return Response::err("update already applying");
    };
    if state.updater.is_busy() {
        return Response::err("updater busy");
    }
    let version = match verified_version(&state.updater.snapshot(), std::env::consts::ARCH) {
        Ok(v) => v,
        Err(e) => return Response::err(e),
    };
    let Ok(exe) = std::env::current_exe() else {
        return Response::err("cannot locate daemon");
    };
    let cli = exe.with_file_name("znet-cli");
    if !cli.is_file() {
        return Response::err("znet-cli missing beside daemon");
    }
    let mobile_env = state.runtime().and_then(|r| {
        r.config()
            .daemon
            .mobile_gateway
            .env_var_name()
            .map(str::to_owned)
    });
    let launch = |command: &mut Command| {
        if let Some(name) = &mobile_env {
            command.env_remove(name);
        }
        command
            .arg(&cli)
            .arg("--socket")
            .arg(&state.control_socket)
            .args(["update", "apply", "--yes"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    };
    let unit = format!("znet-remote-update-{}", std::process::id());
    if launch(Command::new("systemd-run").args(["--unit", &unit, "--collect"]))
        .and_then(|mut c| c.wait())
        .is_ok_and(|s| s.success())
    {
        // The transient service outlives systemd-run. Keep the guard until it exits.
        std::thread::spawn(move || {
            let _guard = guard;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let mut status = Command::new("systemctl");
                if let Some(name) = &mobile_env {
                    status.env_remove(name);
                }
                if !status
                    .args(["is-active", "--quiet", &unit])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    break;
                }
            }
        });
    } else {
        let Ok(mut child) = launch(&mut Command::new("setsid")) else {
            return Response::err("failed to start detached updater");
        };
        std::thread::spawn(move || {
            let _guard = guard;
            let _ = child.wait();
        });
    }
    Response::ok(
        json!({"applying":true,"version":version,"message":"Update started, reconnect after restart"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn forwarding_rejects_bad_credentials_offline_and_unbound() {
        let state = DaemonState::new();
        let peer = "10.144.0.2".parse().unwrap();
        let request = |token: String| Request::RemoteControlExchange {
            peer,
            port: 10798,
            token: token.into(),
            request: json!({"cmd":"ping"}),
            connect_timeout_ms: None,
            request_timeout_ms: None,
        };
        let token = "ab".repeat(32);
        let valid = request(token.clone());
        assert!(!format!("{valid:?}").contains(&token));
        assert_eq!(
            exchange(&state, &request("x".repeat(64)))
                .await
                .data
                .unwrap()["error_code"],
            "auth_failed"
        );
        assert_eq!(
            exchange(&state, &valid).await.data.unwrap()["error_code"],
            "peer_offline"
        );
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(2, "peer").with_vip(peer)],
            None,
        );
        state.set_overlay_status(true, None);
        state.set_overlay_transport(Some(std::sync::Arc::new(
            znet_overlay::OverlayOsTransport::new(),
        )));
        assert_eq!(
            exchange(&state, &valid).await.data.unwrap()["error_code"],
            "interface_unbound"
        );
    }
    #[tokio::test]
    async fn forwarding_authenticates_both_directions() {
        use crate::api::*;
        for case in ["ok", "bad_challenge", "bad_response", "denied"] {
            let mesh = znet_transport::MockTransport::new();
            let addr = "10.144.0.2:10798".parse().unwrap();
            let mut listener = mesh.listen_addr(addr).await.unwrap();
            let client = mesh.dial_addr(addr).await.unwrap();
            let key = "42".repeat(32);
            let payload = r#"{"cmd":"ping"}"#;
            let server = async {
                let (mut conn, _) = listener.accept().await.unwrap();
                let nonce = "cd".repeat(32);
                let challenge = sign_control_line(
                    if case == "bad_challenge" { "bad" } else { &key },
                    "challenge:",
                    &nonce,
                    &nonce,
                );
                conn.write_all(challenge.as_bytes()).await.unwrap();
                if case == "bad_challenge" {
                    return;
                }
                let line = frame(&mut conn, 512).await.unwrap();
                assert_eq!(
                    verify_control_line(&key, "request:", &nonce, line.trim_end()),
                    Some(payload)
                );
                let response = if case == "denied" {
                    Response::err("remote_denied")
                } else {
                    Response::ok(json!({"pong":true}))
                };
                let line = sign_control_line(
                    if case == "bad_response" { "bad" } else { &key },
                    "response:",
                    &nonce,
                    &encode_response(&response).unwrap(),
                );
                conn.write_all(line.as_bytes()).await.unwrap();
            };
            let (_, result) = tokio::join!(server, transact(client, &key, payload));
            match case {
                "ok" => assert!(result.unwrap().ok),
                "denied" => assert_eq!(result.unwrap_err(), "remote_denied"),
                _ => assert_eq!(result.unwrap_err(), "auth_failed"),
            }
        }
    }
    #[test]
    fn staged_file_requires_signed_ready_and_matching_bytes() {
        let guard = Applying::start().unwrap();
        assert!(Applying::start().is_none());
        drop(guard);
        use sha2::{Digest, Sha256};
        let path = std::env::temp_dir().join(format!("znet-verified-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let mut snapshot = znet_updater::Snapshot::default();
        assert!(verified_version(&snapshot, "x86_64").is_err());
        snapshot.state = "ready".into();
        snapshot.path = Some(path.clone());
        snapshot.platform = Some("linux-x86_64".into());
        snapshot.manifest=Some(serde_json::from_value(json!({"version":"2.0.0","channel":"stable","schema_version":1,"notes":"","tag":"v2","pub_date":"","platforms":{"linux-x86_64":{"url":"https://example.org","sha256":hex::encode(Sha256::digest(b"abc")),"size":3}}})).unwrap());
        assert!(verified_version(&snapshot, "x86_64").is_err());
        snapshot.signature_verified = true;
        assert_eq!(verified_version(&snapshot, "x86_64").unwrap(), "2.0.0");
        for bytes in ["xyz", "abcd"] {
            std::fs::write(&path, bytes).unwrap();
            assert!(verified_version(&snapshot, "x86_64").is_err());
        }
        std::fs::remove_file(path).unwrap();
        assert!(!apply(&DaemonState::new()).ok);
    }
}
