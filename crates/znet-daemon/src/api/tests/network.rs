use super::*;
use znet_platform::NetworkResetReport as ResetReport;

#[test]
fn net_routes_lists_prioritized_routes() {
    let state = state();
    state.update_overlay(
        vec![znet_overlay::PeerInfo::new(1, "router").with_subnets([stdlib_net("192.168.1.0/24")])],
        Some(stdlib_net("10.144.0.0/24")),
    );
    let response = handle(&state, &Request::NetRoutes);
    let routes = response.data.unwrap();
    let routes = routes.as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["cidr"], "192.168.1.0/24");
    assert_eq!(routes[0]["kind"], "home-subnet");
}

#[test]
fn net_join_validates_and_normalizes_peers() {
    let state = state();
    let response = handle(
        &state,
        &Request::NetJoin {
            instance_name: Some("mac-pro".into()),
            network_name: "rea-home".into(),
            virtual_ipv4: "10.144.0.3/24".into(),
            peers: vec!["router.lan:11010".into()],
            network_secret: None,
            subnets: None,
            enable_exit_node: None,
        },
    );
    let data = response.data.unwrap();
    assert_eq!(data["instance_name"], "mac-pro");
    assert_eq!(data["network_name"], "rea-home");
    assert_eq!(data["virtual_ipv4"], "10.144.0.3/24");
    assert_eq!(data["no_tun"], false);
    assert_eq!(data["peers"][0], "tcp://router.lan:11010");
    // 组网配置已在运行期生效，不需要重启 daemon。
    assert_eq!(data["applied"], true);
    assert_eq!(data["restart_required"], false);
    assert_eq!(state.network_name().as_deref(), Some("rea-home"));
    assert_eq!(state.overlay_generation(), 1);
}

#[test]
fn net_join_applies_secret_and_subnets_and_persists() {
    let path = std::env::temp_dir().join(format!("znet-api-join-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let generation = state.overlay_generation();

    let response = handle(
        &state,
        &Request::NetJoin {
            instance_name: Some("office-mac".into()),
            network_name: "rea-home".into(),
            virtual_ipv4: "10.144.0.9/24".into(),
            peers: vec!["tcp://router.lan:11020".into()],
            network_secret: Some("shared-secret".into()),
            subnets: Some(vec!["192.168.1.0/24".into(), "10.9.0.0/16".into()]),
            enable_exit_node: Some(true),
        },
    );
    assert!(response.is_ok(), "{:?}", response.error);
    let data = response.data.unwrap();
    assert_eq!(data["applied"], true);
    assert_eq!(data["instance_name"], "office-mac");
    assert_eq!(data["network_name"], "rea-home");
    assert_eq!(data["virtual_ipv4"], "10.144.0.9/24");
    assert_eq!(data["peers"][0], "tcp://router.lan:11020");
    assert_eq!(data["subnets"][0], "192.168.1.0/24");
    assert_eq!(data["enable_exit_node"], true);
    assert!(state.status().enable_exit_node);
    assert!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .network
            .enable_exit_node
    );
    assert_eq!(data["subnets"][1], "10.9.0.0/16");

    // 内存状态：status 立刻反映新组网，并推进了 overlay 世代。
    let status = state.status();
    assert_eq!(status.instance_name.as_deref(), Some("office-mac"));
    assert_eq!(status.network_name.as_deref(), Some("rea-home"));
    assert_eq!(
        status.peers_config,
        vec!["tcp://router.lan:11020".to_owned()]
    );
    assert_eq!(
        status.subnets_config,
        vec!["192.168.1.0/24".to_owned(), "10.9.0.0/16".to_owned()]
    );
    assert!(state.overlay_generation() > generation);

    // 落盘：`znet.toml` 里已经是新组网配置（原子写）。
    let saved = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(saved.network.instance_name, "office-mac");
    assert_eq!(saved.network.network_name, "rea-home");
    assert_eq!(saved.network.network_secret, "shared-secret");
    assert_eq!(saved.network.virtual_ipv4.to_string(), "10.144.0.9/24");
    assert_eq!(
        saved.network.peers,
        vec!["tcp://router.lan:11020".to_owned()]
    );
    assert_eq!(saved.network.subnets.len(), 2);
    // 运行期配置与磁盘一致，supervisor 重建时看到的就是这份。
    assert_eq!(saved, *state.runtime().unwrap().config());
    let _ = std::fs::remove_file(path);
}

#[test]
fn net_join_keeps_saved_secret_and_subnets_when_omitted() {
    let path = std::env::temp_dir().join(format!("znet-api-join2-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    assert!(handle(
        &state,
        &Request::NetJoin {
            instance_name: Some("keep-node".into()),
            network_name: "rea-home".into(),
            virtual_ipv4: "10.144.0.9/24".into(),
            peers: vec!["tcp://router.lan:11020".into()],
            network_secret: Some("keep-me".into()),
            subnets: Some(vec!["192.168.7.0/24".into()]),
            enable_exit_node: Some(true),
        },
    )
    .is_ok());

    // 空名称/空密钥 = 不改变；不给 subnets = 不改变。
    let response = handle(
        &state,
        &Request::NetJoin {
            instance_name: Some("  ".into()),
            network_name: "rea-home-2".into(),
            virtual_ipv4: "10.144.0.10/24".into(),
            peers: vec!["tcp://router.lan:11020".into()],
            network_secret: Some("  ".into()),
            subnets: None,
            enable_exit_node: None,
        },
    );
    assert!(response.is_ok(), "{:?}", response.error);
    let saved = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(saved.network.instance_name, "keep-node");
    assert_eq!(saved.network.network_name, "rea-home-2");
    assert_eq!(saved.network.network_secret, "keep-me");
    assert!(saved.network.enable_exit_node);
    assert_eq!(saved.network.subnets.len(), 1);
    assert_eq!(
        state.status().subnets_config,
        vec!["192.168.7.0/24".to_owned()]
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn status_reports_network_and_overlay_fields() {
    let state = state();
    state.set_network_config(
        "rea-home",
        Some(stdlib_net("10.144.0.9/24")),
        vec!["tcp://router.lan:11020".into()],
        vec!["192.168.1.0/24".into()],
    );
    state.set_overlay_status(false, Some("easytier-core not found".into()));
    let report = state.status();
    assert_eq!(report.network_name.as_deref(), Some("rea-home"));
    assert_eq!(
        report.peers_config,
        vec!["tcp://router.lan:11020".to_owned()]
    );
    assert_eq!(report.subnets_config, vec!["192.168.1.0/24".to_owned()]);
    assert!(!report.overlay_running);
    assert_eq!(
        report.overlay_error.as_deref(),
        Some("easytier-core not found")
    );

    // 实时快照：对端 + 路由一次刷新，虚拟网 CIDR 仍保留。
    state.set_overlay_status(true, None);
    state.update_overlay_snapshot(
        vec![znet_overlay::PeerInfo::new(7, "router").with_subnets([stdlib_net("172.16.0.0/16")])],
        vec![znet_overlay::SubnetRoute::new(
            stdlib_net("10.20.0.0/16"),
            9,
            None,
        )],
    );
    let report = state.status();
    assert!(report.overlay_running);
    assert_eq!(report.overlay_error, None);
    assert_eq!(report.peers.len(), 1);
    assert_eq!(report.peers[0].hostname, "router");
    let cidrs: Vec<String> = report.routes.iter().map(|r| r.cidr.clone()).collect();
    assert!(cidrs.contains(&"172.16.0.0/16".to_owned()), "{cidrs:?}");
    assert!(cidrs.contains(&"10.20.0.0/16".to_owned()), "{cidrs:?}");

    // 只剩对端也不留下幽灵路由。
    state.update_overlay_snapshot(Vec::new(), Vec::new());
    let report = state.status();
    assert_eq!(report.peers.len(), 0);
    assert_eq!(report.routes.len(), 0);
}

#[test]
fn status_report_deserializes_without_the_new_fields() {
    // 向后兼容：旧版 daemon 的 `status` 响应仍能解析。
    let legacy = serde_json::json!({
        "phase": "running",
        "overlay_wired": false,
        "platform": "macos-utun",
        "tun_available": true,
        "connections": 0,
        "epoch": 0,
    });
    let report: crate::state::StatusReport = serde_json::from_value(legacy).unwrap();
    assert_eq!(report.network_name, None);
    assert!(report.peers_config.is_empty());
    assert!(report.subnets_config.is_empty());
    assert!(!report.overlay_running);
    assert_eq!(report.overlay_error, None);
}

#[test]
fn net_join_rejects_bad_input() {
    let state = state();
    for (name, ipv4, peer, subnet) in [
        ("", "10.144.0.3/24", "tcp://a:1", None),
        ("net", "", "tcp://a:1", None),
        ("net", "not-a-cidr", "tcp://a:1", None),
        ("net", "10.144.0.3/24", "bad uri", None),
        ("net", "10.144.0.3/24", "tcp://a:1", Some("not-a-cidr")),
    ] {
        let response = handle(
            &state,
            &Request::NetJoin {
                instance_name: None,
                network_name: name.into(),
                virtual_ipv4: ipv4.into(),
                peers: vec![peer.into()],
                network_secret: None,
                subnets: subnet.map(|subnet| vec![subnet.to_owned()]),
                enable_exit_node: None,
            },
        );
        assert!(
            !response.is_ok(),
            "should reject {name:?} {ipv4:?} {peer:?} {subnet:?}"
        );
        assert!(response.error.is_some());
    }
}

#[test]
fn set_takeover_toggles_desired_and_reports_phase() {
    let state = state();
    let paused = handle(&state, &Request::SetTakeover { enabled: false });
    assert!(paused.is_ok());
    let data = paused.data.unwrap();
    assert_eq!(data["enabled"], false);
    assert_eq!(data["phase"], state.phase().as_str());
    assert!(!state.takeover_desired());
    // 暂停 -> 恢复
    let resumed = handle(&state, &Request::SetTakeover { enabled: true });
    assert!(resumed.is_ok());
    assert_eq!(resumed.data.unwrap()["enabled"], true);
    assert!(state.takeover_desired());
    assert_eq!(
        encode_request(&Request::SetTakeover { enabled: false }).unwrap(),
        "{\"cmd\":\"set-takeover\",\"enabled\":false}\n"
    );
}

#[tokio::test]
async fn set_latency_first_and_kcp_proxy_persist_and_bump_overlay_generation() {
    let path =
        std::env::temp_dir().join(format!("znet-overlay-tuning-{}.toml", std::process::id()));
    let state = std::sync::Arc::new(configured_state(path.clone()));
    assert!(!state.status().latency_first);
    assert!(!state.status().enable_kcp_proxy);
    let gen0 = state.overlay_generation();

    let r1 = handle(&state, &Request::SetLatencyFirst { enabled: true });
    assert!(r1.ok, "{r1:?}");
    assert!(state.status().latency_first);
    assert_eq!(state.overlay_generation(), gen0 + 1);

    let r2 = handle(&state, &Request::SetKcpProxy { enabled: true });
    assert!(r2.ok, "{r2:?}");
    assert!(state.status().enable_kcp_proxy);
    assert_eq!(state.overlay_generation(), gen0 + 2);

    let persisted = ZnetConfig::load_validated(&path).unwrap();
    assert!(persisted.network.latency_first);
    assert!(persisted.network.enable_kcp_proxy);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn set_overlay_persists_switch_and_preserves_network() {
    let path = std::env::temp_dir().join(format!("znet-api-overlay-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let original = state.runtime().unwrap().config().network.clone();
    let generation = state.overlay_generation();
    let encoded = encode_request(&Request::SetOverlay { enabled: false }).unwrap();
    assert_eq!(encoded, "{\"cmd\":\"set-overlay\",\"enabled\":false}\n");

    let off = handle(&state, &Request::SetOverlay { enabled: false });
    assert!(off.is_ok(), "{:?}", off.error);
    assert_eq!(off.data.unwrap()["enabled"], false);
    assert!(!state.status().overlay_enabled);
    assert!(!ZnetConfig::load_validated(&path).unwrap().network.enabled);
    assert!(state.overlay_generation() > generation);

    let on = handle(&state, &Request::SetOverlay { enabled: true });
    assert!(on.is_ok(), "{:?}", on.error);
    assert_eq!(on.data.unwrap()["enabled"], true);
    assert!(state.status().overlay_enabled);
    let saved = ZnetConfig::load_validated(&path).unwrap().network;
    assert_eq!(saved, original);
    let _ = std::fs::remove_file(path);
}

#[test]
fn takeover_master_switch_is_persisted_alongside_exit_and_scene_toggles() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-takeover-{}-{}.toml",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("test")
            .replace(':', "_")
    ));
    let state = configured_state(path.clone());
    let persisted_takeover = || {
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .auto_takeover
    };

    // 首次启动：配置缺省 -> 不接管。
    assert!(!persisted_takeover());

    let response = handle(&state, &Request::SetTakeover { enabled: true });
    assert!(response.is_ok(), "{:?}", response.error);
    assert!(state.takeover_desired());
    assert!(persisted_takeover());

    assert!(handle(&state, &Request::PauseTakeover).is_ok());
    assert!(!state.takeover_desired());
    assert!(persisted_takeover());

    // 与出口 / 场景的持久化互不覆盖。
    assert!(handle(
        &state,
        &Request::ExitSet {
            outbound: "direct".into()
        }
    )
    .is_ok());
    assert!(handle(
        &state,
        &Request::SceneToggle {
            id: "work".into(),
            enabled: Some(false),
        }
    )
    .is_ok());
    let reloaded = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(reloaded.daemon.default_exit.as_deref(), Some("direct"));
    assert!(!reloaded.scenes[0].enabled);
    assert!(reloaded.daemon.auto_takeover);

    let response = handle(&state, &Request::SetTakeover { enabled: false });
    assert!(response.is_ok(), "{:?}", response.error);
    assert!(!state.takeover_desired());
    assert!(!persisted_takeover());
    let _ = std::fs::remove_file(path);
}

#[test]
fn takeover_persistence_failure_preserves_intent_and_override() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-takeover-save-failure-{}.toml",
        std::process::id()
    ));
    let state = configured_state(path.clone());
    assert!(handle(&state, &Request::SetTakeover { enabled: false }).is_ok());
    state.set_takeover_error(Some("existing takeover failure".into()));
    let phase = state.phase();

    let backup = path.with_extension("backup");
    std::fs::rename(&path, &backup).unwrap();
    std::fs::create_dir(&path).unwrap();
    let failed = handle(&state, &Request::SetTakeover { enabled: true });
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&backup, &path).unwrap();

    assert!(!failed.is_ok());
    assert!(!state.takeover_desired());
    assert_eq!(state.phase(), phase);
    assert_eq!(
        state.status().takeover_error.as_deref(),
        Some("existing takeover failure")
    );
    state.update_config(None, |_| Ok(())).unwrap();
    assert!(
        !ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .auto_takeover
    );
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn opposite_takeover_requests_leave_disk_and_intent_in_agreement() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-takeover-concurrent-{}.toml",
        std::process::id()
    ));
    let state = configured_state(path.clone());
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for enabled in [true, false] {
            let (state, start) = (&state, &start);
            scope.spawn(move || {
                start.wait();
                assert!(handle(state, &Request::SetTakeover { enabled }).is_ok());
            });
        }
    });
    assert_eq!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .auto_takeover,
        state.takeover_desired()
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn reset_network_disables_takeover_and_overlay_preserves_config_and_runs_hook() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-reset-network-{}.toml",
        std::process::id()
    ));
    let state = configured_state(path.clone());
    let original_network = state.runtime().unwrap().config().network.clone();
    assert_eq!(
        encode_request(&Request::ResetNetwork).unwrap(),
        "{\"cmd\":\"reset-network\"}\n"
    );
    assert!(handle(&state, &Request::SetTakeover { enabled: true }).is_ok());
    assert!(handle(&state, &Request::SetOverlay { enabled: true }).is_ok());
    assert!(state.takeover_desired());
    assert!(state.status().overlay_enabled);

    state.set_network_reset_hook(std::sync::Arc::new(|| znet_platform::NetworkResetReport {
        executed: vec!["cleanup-nrpt".into(), "ipconfig /flushdns".into()],
        succeeded: 2,
        warnings: Vec::new(),
    }));

    let resp = handle(&state, &Request::ResetNetwork);
    assert!(resp.is_ok(), "{:?}", resp.error);
    let data = resp.data.unwrap();
    assert_eq!(data["takeover_disabled"], true);
    assert_eq!(data["overlay_disabled"], true);
    assert_eq!(data["system_reset_executed"], true);
    assert_eq!(data["succeeded"], 2);
    assert!(!state.takeover_desired());
    assert!(!state.status().overlay_enabled);

    let saved = ZnetConfig::load_validated(&path).unwrap();
    assert!(!saved.daemon.auto_takeover);
    assert!(!saved.network.enabled);
    assert_eq!(saved.network.network_name, original_network.network_name);
    assert_eq!(saved.network.virtual_ipv4, original_network.virtual_ipv4);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn emergency_reset_waits_for_starting_and_restoring() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let state = Arc::new(DaemonState::new());
    let called = Arc::new(AtomicBool::new(false));
    state.set_network_reset_hook(Arc::new({
        let called = Arc::clone(&called);
        move || {
            called.store(true, Ordering::Release);
            ResetReport {
                executed: vec!["restored DNS".into(), "remove route".into()],
                succeeded: 1,
                warnings: vec!["remove route failed".into()],
            }
        }
    }));
    let lifecycle = state.takeover_lifecycle.lock().await;
    state.set_phase(crate::state::Phase::Starting);
    let reset = tokio::spawn(handle_async_shared(
        Arc::clone(&state),
        Request::ResetNetwork,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while state.takeover_desired() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!called.load(Ordering::Acquire));
    state.set_phase(crate::state::Phase::Restoring);
    tokio::task::yield_now().await;
    assert!(!reset.is_finished());
    assert!(!called.load(Ordering::Acquire));
    state.set_phase(crate::state::Phase::Paused);
    drop(lifecycle);
    let response = reset.await.unwrap();
    assert!(called.load(Ordering::Acquire));
    assert!(!response.ok);
    let report = response.data.unwrap();
    assert_eq!(report["outcome"], "partial");
    assert_eq!(report["warnings"][0], "remove route failed");
}

#[test]
fn unavailable_reset_returns_failed_report() {
    let response = handle(&DaemonState::new(), &Request::ResetNetwork);
    assert!(!response.ok);
    let report = response.data.unwrap();
    assert_eq!(report["outcome"], "failed");
    assert_eq!(report["system_reset_executed"], false);
}

#[test]
fn net_join_rejects_virtual_ip_conflicting_with_online_peer() {
    let path =
        std::env::temp_dir().join(format!("znet-api-vip-conflict-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let net_name = state
        .runtime()
        .unwrap()
        .config()
        .network
        .network_name
        .clone();
    state.set_network_config(
        net_name.clone(),
        Some(stdlib_net("10.144.0.3/24")),
        Vec::new(),
        Vec::new(),
    );
    let mut peer = znet_overlay::PeerInfo::new(42, "znet-zz-pc");
    peer.vip = Some("10.144.0.9".parse().unwrap());
    state.update_overlay(vec![peer], Some(stdlib_net("10.144.0.3/24")));

    let resp = handle(
        &state,
        &Request::NetJoin {
            instance_name: None,
            network_name: net_name,
            virtual_ipv4: "10.144.0.9/24".into(),
            peers: vec!["tcp://router.lan:11010".into()],
            network_secret: None,
            subnets: None,
            enable_exit_node: None,
        },
    );
    assert!(!resp.is_ok(), "conflicting VIP must be rejected");
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("conflicts with online peer") && err.contains("znet-zz-pc"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_file(path);
}

fn stdlib_net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}
