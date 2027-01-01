use super::*;
use std::time::Duration;
use znet_core::NetResult;
use znet_overlay::{
    EasyTierConfig, EasyTierProvider, MeshNeighbor, MeshReport, MeshRoute, OverlayStatus, PeerInfo,
};

struct Fixture(Box<dyn Fn() -> NetResult<Vec<MeshReport>> + Send + Sync>);

impl EasyTierProvider for Fixture {
    fn start(&self, _: &EasyTierConfig) -> NetResult<()> {
        unreachable!()
    }
    fn stop(&self) -> NetResult<()> {
        unreachable!()
    }
    fn status(&self) -> NetResult<OverlayStatus> {
        unreachable!()
    }
    fn peers(&self) -> NetResult<Vec<PeerInfo>> {
        unreachable!()
    }
    fn peer_center(&self) -> NetResult<Vec<MeshReport>> {
        (self.0)()
    }
}

fn bind(state: &DaemonState, provider: &Arc<dyn EasyTierProvider>) {
    state.set_overlay_status(true, None);
    let mut direct = PeerInfo::new(103, "same");
    direct.mesh_route = MeshRoute::Direct;
    let mut indirect = PeerInfo::new(u64::MAX, "same");
    indirect.mesh_route = MeshRoute::Relay(Some(103));
    state.update_supervised_snapshot(
        state.overlay_generation(),
        state.overlay_session(),
        provider,
        Some(16640299489933177212),
        vec![direct, indirect],
        vec![],
    );
}

#[tokio::test]
async fn mesh_is_opt_in_and_local_only() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let provider: Arc<dyn EasyTierProvider> = Arc::new(Fixture(Box::new(move || {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(vec![MeshReport {
            node_id: "103".into(),
            hostname: "same".into(),
            ipv4: String::new(),
            direct_peers: vec![MeshNeighbor {
                node_id: u64::MAX.to_string(),
                hostname: "same".into(),
                ipv4: String::new(),
                latency_ms: Some(0),
            }],
        }])
    })));
    let state = Arc::new(DaemonState::new());
    let empty = handle(&state, &Request::Status).data.unwrap();
    assert!(empty.get("peers").is_none());
    assert!(empty.get("mesh_session").is_none());
    let request = decode_request(r#"{"cmd":"mesh-peer-center"}"#).unwrap();
    assert_eq!(request, Request::MeshPeerCenter);
    assert!(!handle_async(&state, &request).await.ok);
    bind(&state, &provider);
    let data = handle(&state, &Request::Status).data.unwrap();
    assert!(data["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "mesh-peer-center"));
    assert_eq!(data["local_peer_id"], "16640299489933177212");
    assert_eq!(data["peers"][0]["route_kind"], "direct");
    assert_eq!(data["peers"][0]["route_next_hop_id"], "103");
    assert_eq!(data["peers"][1]["peer_id_text"], "18446744073709551615");
    assert_eq!(data["peers"][1]["route_next_hop_id"], "103");
    assert_eq!(data["peers"][1]["route_kind"], "relay");
    assert!(data.get("rows").is_none());
    assert!(!authorize(ControlScope::Remote, &request, &state));
    assert_eq!(
        scoped(state.clone(), request.clone(), ControlScope::Remote)
            .await
            .error
            .as_deref(),
        Some("remote_denied")
    );
    let remote = scoped(state.clone(), Request::Status, ControlScope::Remote)
        .await
        .data
        .unwrap();
    let web = status_response(&state, false).data.unwrap();
    for projection in [remote, web] {
        assert!(projection.get("mesh_session").is_none());
        assert!(projection.get("local_peer_id").is_none());
        assert!(!projection.to_string().contains("route_next_hop_id"));
        assert!(!projection.to_string().contains("mesh-peer-center"));
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    let response = handle_with_audit(state.clone(), request, |_| {
        panic!("read-only query should not audit raw data")
    })
    .await;
    let report = response.data.unwrap();
    assert_eq!(report["session"], data["mesh_session"]);
    assert!(report["fetched_at"].as_i64().unwrap() > 0);
    assert_eq!(report["rows"][0]["direct_peers"][0]["latency_ms"], 0);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn in_flight_read_is_exclusive_and_cannot_cross_network_restart() {
    let state = Arc::new(DaemonState::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(rx);
    let provider: Arc<dyn EasyTierProvider> = Arc::new(Fixture(Box::new(move || {
        signal.notify_one();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        Ok(vec![])
    })));
    bind(&state, &provider);
    let old = state.status().mesh_session;
    let pending = tokio::spawn(handle_async_shared(state.clone(), Request::MeshPeerCenter));
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    assert!(
        matches!(state.mesh_peer_center().await,Err(NetError::Other(code)) if code=="mesh_query_busy")
    );
    let previous_session = state.overlay_session();
    state.invalidate_overlay_session();
    bind(&state, &provider);
    state.update_supervised_snapshot(
        state.overlay_generation(),
        previous_session,
        &provider,
        Some(99),
        vec![],
        vec![],
    );
    assert_ne!(old, state.status().mesh_session);
    assert_eq!(state.status().local_peer_id, Some(16640299489933177212));
    tx.send(()).unwrap();
    let result = pending.await.unwrap();
    assert!(!result.ok);
    assert!(result.data.is_none());
}

#[tokio::test]
async fn subprocess_failure_has_no_sensitive_details() {
    let state = DaemonState::new();
    for (timeout, code) in [(true, "mesh_timeout"), (false, "mesh_query_failed")] {
        let provider: Arc<dyn EasyTierProvider> = Arc::new(Fixture(Box::new(move || {
            Err(if timeout {
                NetError::Timeout("not-for-client".into())
            } else {
                NetError::Other("not-for-client".into())
            })
        })));
        bind(&state, &provider);
        let response = handle_async(&state, &Request::MeshPeerCenter).await;
        assert_eq!(response.error.as_deref(), Some(code));
        assert!(response.data.is_none());
    }
}

#[tokio::test]
async fn duplicate_vip_cannot_target_a_peer_even_by_unique_name() {
    let path = std::env::temp_dir().join(format!("znet-mesh-conflict-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let vip = "10.144.0.2".parse().unwrap();
    state.set_overlay_status(true, None);
    state.update_overlay_snapshot(
        vec![
            PeerInfo::new(1, "first").with_vip(vip),
            PeerInfo::new(2, "second").with_vip(vip),
        ],
        vec![],
    );
    assert!(!state.remote_peer_online(vip));
    for name in ["first", "second", "10.144.0.2"] {
        assert!(speedtest_target(&state.status(), name).is_err());
    }
    let discovery = handle_async(&state, &Request::PeerExitsDiscover { peer: vip }).await;
    assert!(!discovery.ok);
    let request=decode_request(r#"{"cmd":"create-outbound","outbound":{"name":"bad","type":"peer-exit","peer":"10.144.0.2","port":10801}}"#).unwrap();
    let before = std::fs::read(&path).unwrap();
    let response = handle(&state, &request);
    assert!(response.error.unwrap().contains("相同虚拟 IP"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_file(path).unwrap();
}
