use super::*;
use znet_core::DEFAULT_SPEEDTEST_PORT;

#[test]
fn scene_list_reports_switches_and_targets() {
    let state = state();
    let response = handle(&state, &Request::SceneList);
    assert!(response.is_ok());
    let scenes = response.data.unwrap();
    let scenes = scenes.as_array().unwrap();
    assert_eq!(scenes.len(), 2);
    assert_eq!(scenes[0]["id"], "company-vpn");
    assert_eq!(scenes[0]["name"], "公司内网");
    assert_eq!(scenes[0]["enabled"], true);
    assert_eq!(scenes[0]["outbound"], "atrust");
    assert_eq!(scenes[1]["enabled"], false);
}

#[test]
fn scene_toggle_accepts_name_and_reports_cancelled_connections() {
    let state = state();
    state.registry().register(
        crate::conns::ConnectionRecord::new("internal.corp:443").with_scene("company-vpn"),
    );
    let response = handle(
        &state,
        &Request::SceneToggle {
            id: "公司内网".into(),
            enabled: Some(false),
        },
    );
    assert!(response.is_ok(), "{response:?}");
    let data = response.data.unwrap();
    assert_eq!(data["enabled"], false);
    assert_eq!(data["changed"], true);
    assert_eq!(data["connections_cancelled"], 1);
    assert_eq!(state.connections(), 0);
}

#[test]
fn sharing_acl_set_persists_and_rejects_invalid_updates() {
    let path = std::env::temp_dir().join(format!("znet-sharing-acl-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let request: Request = serde_json::from_value(json!({
        "cmd": "sharing-acl-set",
        "acl": { "peers": ["10.144.0.0/24"], "username": "mesh", "password": "sharing-test-password" }
    }))
    .unwrap();
    let Request::SharingAclSet {
        acl,
        keep_password: false,
    } = &request
    else {
        panic!("unexpected request")
    };
    assert!(handle(&state, &request).is_ok());
    for invalid in [
        json!({"username": "mesh"}),
        json!({"peers": ["10.144.0.0/99"]}),
    ] {
        let invalid =
            serde_json::from_value(json!({"cmd": "sharing-acl-set", "acl": invalid})).unwrap();
        assert!(!handle(&state, &invalid).is_ok());
    }
    assert_eq!(&ZnetConfig::load_validated(&path).unwrap().sharing.acl, acl);
    let status = state.status();
    assert!(status.sharing_acl.auth_required);
    assert_eq!(status.sharing_acl.username.as_deref(), Some("mesh"));
    let json = serde_json::to_value(&status).unwrap();
    assert!(json["sharing_acl"].get("password").is_none());
    assert!(!json.to_string().contains("sharing-test-password"));

    let update = serde_json::from_value(json!({
        "cmd": "sharing-acl-set",
        "keep_password": true,
        "acl": { "allow_any": true, "peers": ["10.145.0.0/24"], "username": "mesh" }
    }))
    .unwrap();
    assert!(handle(&state, &update).is_ok());
    let saved = ZnetConfig::load_validated(&path).unwrap().sharing.acl;
    assert!(saved.allow_any);
    assert_eq!(saved.peers, ["10.145.0.0/24"]);
    assert_eq!(saved.password.as_deref(), Some("sharing-test-password"));

    let clear = serde_json::from_value(json!({
        "cmd": "sharing-acl-set", "keep_password": true, "acl": {}
    }))
    .unwrap();
    assert!(handle(&state, &clear).is_ok());
    assert_eq!(state.status().sharing_acl, Default::default());
    assert!(ZnetConfig::load_validated(&path)
        .unwrap()
        .sharing
        .acl
        .password
        .is_none());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn shared_exit_speedtest_port_preserves_legacy_entries() {
    let path = std::env::temp_dir().join(format!(
        "znet-shared-exit-speedtest-{}.toml",
        std::process::id()
    ));
    let state = configured_state(path.clone());
    let mut exit = SharedExitConfig {
        id: "office".into(),
        name: "Office".into(),
        outbound: "proxy".into(),
        port: DEFAULT_SPEEDTEST_PORT,
        enabled: true,
        allowed_peers: Vec::new(),
    };
    let upsert = |exit: &SharedExitConfig| {
        handle(&state, &Request::SharedExitUpsert { exit: exit.clone() }).is_ok()
    };
    assert!(!upsert(&exit));
    exit.port = 10802;
    assert!(upsert(&exit));
    exit.port = DEFAULT_SPEEDTEST_PORT;
    assert!(!upsert(&exit));
    assert_eq!(state.status().shared_exits[0].port, 10802);

    state
        .update_config(None, |config| {
            config.daemon.shared_exits[0].port = DEFAULT_SPEEDTEST_PORT;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .shared_exits[0]
            .port,
        DEFAULT_SPEEDTEST_PORT
    );
    exit.name = "Legacy office".into();
    exit.enabled = false;
    assert!(upsert(&exit));
    exit.enabled = true;
    assert!(upsert(&exit));
    assert_eq!(state.status().shared_exits, vec![exit.clone()]);
    exit.port = 10802;
    assert!(upsert(&exit));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn shared_exit_commands_persist_and_update_status() {
    let path = std::env::temp_dir().join(format!("znet-shared-exit-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let exit = SharedExitConfig {
        id: "office".into(),
        name: "Office".into(),
        outbound: "proxy".into(),
        port: 10802,
        enabled: true,
        allowed_peers: Vec::new(),
    };
    assert!(handle(&state, &Request::SharedExitUpsert { exit: exit.clone() }).is_ok());
    assert_eq!(state.status().shared_exits, vec![exit.clone()]);
    assert_eq!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .shared_exits,
        vec![exit]
    );
    assert!(handle(
        &state,
        &Request::SharedExitDelete {
            id: "office".into()
        }
    )
    .is_ok());
    assert!(state.status().shared_exits.is_empty());
    assert!(ZnetConfig::load_validated(&path)
        .unwrap()
        .daemon
        .shared_exits
        .is_empty());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn peer_discovery_without_overlay_returns_empty_catalog() {
    let peer: IpAddr = "10.144.0.2".parse().unwrap();
    let response = handle_async(&DaemonState::new(), &Request::PeerExitsDiscover { peer }).await;
    assert!(response.is_ok());
    assert_eq!(
        response.data.unwrap(),
        json!({"peer": "10.144.0.2", "exits": []})
    );
}

#[test]
fn create_outbound_rejects_collisions_without_reloading_or_writing() {
    let path =
        std::env::temp_dir().join(format!("znet-create-outbound-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let create = |name: &str, port: u16| {
        let request = decode_request(
            &json!({
                "cmd": "create-outbound",
                "outbound": {"type":"socks5","name":name,"server":format!("127.0.0.1:{port}")}
            })
            .to_string(),
        )
        .unwrap();
        handle(&state, &request)
    };
    assert!(create("office", 1080).is_ok());
    let original = std::fs::read(&path).unwrap();
    let epoch = state.epoch();
    let runtime = state.runtime().unwrap();
    for name in ["office", " office ", "proxy", "direct", "auto"] {
        let response = create(name, 1081);
        assert!(response.error.unwrap().contains("线路名称已存在"));
        assert_eq!(state.epoch(), epoch);
        assert!(Arc::ptr_eq(&runtime, &state.runtime().unwrap()));
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn outbound_and_scene_commands_persist_and_protect_references() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-{}-{}.toml",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("test")
            .replace(':', "_")
    ));
    let state = configured_state(path.clone());
    let list = handle(&state, &Request::OutboundList).data.unwrap();
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[1]["has_auth"], true);
    assert!(!list.to_string().contains("secret-value"));
    assert!(!list.to_string().contains("password"));

    let extra = OutboundConfig::Socks5 {
        name: "extra".into(),
        server: "127.0.0.1:2080".into(),
        transport: Default::default(),
        username: None,
        password: Some("extra-secret".into()),
        udp_associate: true,
    };
    assert!(handle(
        &state,
        &Request::UpsertOutbound {
            outbound: extra.clone()
        }
    )
    .is_ok());
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
        3
    );
    let changed = OutboundConfig::Socks5 {
        name: "extra".into(),
        server: "127.0.0.1:3080".into(),
        transport: Default::default(),
        username: None,
        password: Some("extra-secret".into()),
        udp_associate: true,
    };
    assert!(handle(&state, &Request::UpsertOutbound { outbound: changed }).is_ok());
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
        3
    );

    let scene =
        SceneConfig::enabled("extra-scene", "Extra", "extra").with_rules(["DOMAIN,extra.example"]);
    assert!(handle(
        &state,
        &Request::UpsertScene {
            scene: scene.clone()
        }
    )
    .is_ok());
    assert_eq!(ZnetConfig::load_validated(&path).unwrap().scenes.len(), 2);
    let mut changed_scene = scene;
    changed_scene.name = "Updated".into();
    assert!(handle(
        &state,
        &Request::UpsertScene {
            scene: changed_scene
        }
    )
    .is_ok());
    assert_eq!(ZnetConfig::load_validated(&path).unwrap().scenes.len(), 2);

    for (name, reason) in [("direct", "direct"), ("proxy", "scene"), ("extra", "scene")] {
        let error = handle(&state, &Request::DeleteOutbound { name: name.into() })
            .error
            .unwrap();
        assert!(error.contains(reason), "{error}");
    }
    assert!(handle(
        &state,
        &Request::DeleteScene {
            id: "extra-scene".into()
        }
    )
    .is_ok());
    assert!(handle(
        &state,
        &Request::DeleteOutbound {
            name: "extra".into()
        }
    )
    .is_ok());
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap(),
        *state.runtime().unwrap().config()
    );
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().outbounds.len(),
        2
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn delete_outbound_reports_scene_group_reference() {
    use znet_core::{SceneGroup, SceneGroupSource};

    let path =
        std::env::temp_dir().join(format!("znet-api-group-refs-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    assert!(handle(&state, &Request::DeleteScene { id: "work".into() }).is_ok());
    let response = handle(
        &state,
        &Request::UpsertSceneGroup {
            group: SceneGroup {
                id: "manual".into(),
                name: "Manual".into(),
                enabled: false,
                source: SceneGroupSource::Manual,
                scenes: vec![SceneConfig::enabled("child", "Child", "proxy")
                    .with_rules(["DOMAIN,example.test"])],
                skipped_rule_count: 0,
            },
        },
    );
    assert!(response.is_ok(), "{response:?}");
    let before = ZnetConfig::load_validated(&path).unwrap();

    let response = handle(
        &state,
        &Request::DeleteOutbound {
            name: "proxy".into(),
        },
    );
    let error = response.error.unwrap();
    assert!(
        error.contains(r#"outbound "proxy" is referenced by scene group manual/child"#),
        "{error}"
    );
    assert_eq!(ZnetConfig::load_validated(&path).unwrap(), before);
    assert_eq!(*state.runtime().unwrap().config(), before);
    let _ = std::fs::remove_file(path);
}

#[test]
fn subscription_node_targets_survive_refresh_or_fall_back() {
    let dir = std::env::temp_dir().join(format!(
        "znet-api-subscription-targets-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let state = configured_state(path.clone());
    let import = |name| {
        let response = handle(
            &state,
            &Request::SubscriptionImportText {
                id: "feed".into(),
                name: None,
                content: format!(
                    "proxies:\n  - {{name: {name}, type: socks5, server: 192.0.2.1, port: 1080}}\n\
                         rules:\n  - DOMAIN-SUFFIX,proxy.example,PROXY\n"
                ),
                import_rules: Some(true),
            },
        );
        assert!(response.is_ok(), "{:?}", response.error);
    };
    import("HK");
    let runtime = state.runtime().unwrap();
    let node = runtime.subscriptions()["feed"].nodes[0]
        .outbound_name
        .clone();
    let group = "sub:feed";
    let missing = "sub:feed/missing";

    let response = handle(
        &state,
        &Request::ExitSet {
            outbound: missing.into(),
        },
    );
    assert!(!response.is_ok());
    let mut invalid = runtime.config().clone();
    invalid.scenes[0].outbound = missing.into();
    assert!(invalid.validate().is_err());
    invalid.scenes[0].outbound = node.clone();
    invalid.scene_groups[0].scenes[0].outbound = missing.into();
    assert!(invalid.validate().is_err());

    state
        .update_config(None, |config| {
            config.scenes[0].outbound.clone_from(&node);
            config.scene_groups[0].scenes[0].outbound.clone_from(&node);
            config.scene_groups[0].enabled = true;
            Ok(())
        })
        .unwrap();
    let response = handle(
        &state,
        &Request::ExitSet {
            outbound: node.clone(),
        },
    );
    assert!(response.is_ok(), "{:?}", response.error);
    let rebuilt = Runtime::build(
        ZnetConfig::load_validated(&path).unwrap(),
        Arc::new(MockTransport::new()),
    )
    .unwrap();
    assert_eq!(
        rebuilt.config().default_exit().as_deref(),
        Some(node.as_str())
    );
    assert_eq!(rebuilt.router().kind_of(&node), Some("socks5"));
    assert_eq!(rebuilt.router().resolve_node(&node), Some(node.clone()));

    // Both remote refresh and text import apply the cache through update_subscriptions.
    let refresh = |cache: znet_sub::SubscriptionCache| {
        state
            .update_subscriptions(&["feed".into()], |_| Ok(vec![cache]))
            .unwrap();
    };
    refresh(runtime.subscriptions()["feed"].clone());
    let retained = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(retained.scene_groups[0].scenes[0].outbound, node);

    import("Japan");
    let fallback = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(fallback.daemon.default_exit.as_deref(), Some(group));
    assert_eq!(fallback.scenes[0].outbound, group);
    assert_eq!(fallback.scene_groups[0].scenes[0].outbound, group);
    assert_eq!(state.exit().as_deref(), Some(group));
    assert!(!state.runtime().unwrap().router().names().contains(&node));

    state
        .update_config(None, |config| {
            config.subscriptions[0].region_groups = true;
            config.scene_groups[0].scenes[0].outbound = "sub:feed:hk".into();
            Ok(())
        })
        .unwrap();
    import("HK");
    let retained = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(retained.scene_groups[0].scenes[0].outbound, "sub:feed:hk");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reference_errors_and_failed_changes_keep_disk_and_runtime_consistent() {
    let path = std::env::temp_dir().join(format!("znet-api-refs-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let before = ZnetConfig::load_validated(&path).unwrap();
    let invalid = SceneConfig::enabled("broken", "Broken", "missing");
    assert!(!handle(&state, &Request::UpsertScene { scene: invalid }).is_ok());
    assert_eq!(ZnetConfig::load_validated(&path).unwrap(), before);
    assert!(!handle(
        &state,
        &Request::DeleteScene {
            id: "missing".into()
        }
    )
    .is_ok());

    assert!(handle(&state, &Request::DeleteScene { id: "work".into() }).is_ok());
    let error = handle(
        &state,
        &Request::DeleteOutbound {
            name: "proxy".into(),
        },
    )
    .error
    .unwrap();
    assert!(error.contains("urltest"), "{error}");
    assert!(handle(
        &state,
        &Request::ExitSet {
            outbound: "proxy".into()
        }
    )
    .is_ok());
    assert_eq!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .default_exit
            .as_deref(),
        Some("proxy")
    );
    let error = handle(
        &state,
        &Request::DeleteOutbound {
            name: "proxy".into(),
        },
    )
    .error
    .unwrap();
    assert!(error.contains("default_exit"), "{error}");
    let _ = std::fs::remove_file(path);
}

#[test]
fn scene_mutations_converge_matching_connections_and_toggle_is_saved() {
    use crate::conns::ConnectionRecord;
    let path = std::env::temp_dir().join(format!("znet-api-scene-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    state.register_connection(ConnectionRecord::new("a:443").with_scene("work"));
    state.register_connection(ConnectionRecord::new("b:443").with_scene("other"));
    let mut scene = state.scenes().remove(0);
    scene.name = "Updated work".into();
    let response = handle(&state, &Request::UpsertScene { scene });
    assert!(response.is_ok());
    assert_eq!(response.data.unwrap()["connections_cancelled"], 1);
    assert_eq!(state.connections(), 1);
    let response = handle(
        &state,
        &Request::SceneToggle {
            id: "work".into(),
            enabled: Some(false),
        },
    );
    assert!(response.is_ok());
    assert!(!ZnetConfig::load_validated(&path).unwrap().scenes[0].enabled);
    state.register_connection(ConnectionRecord::new("c:443").with_scene("work"));
    let response = handle(&state, &Request::DeleteScene { id: "work".into() });
    assert_eq!(response.data.unwrap()["connections_cancelled"], 1);
    assert_eq!(state.connections(), 1);
    let _ = std::fs::remove_file(path);
}

#[test]
fn exit_set_validates_and_updates() {
    let state = state();
    let response = handle(
        &state,
        &Request::ExitSet {
            outbound: "atrust".into(),
        },
    );
    assert!(response.is_ok());
    assert_eq!(response.data.unwrap()["exit"], "atrust");
    assert_eq!(state.exit().as_deref(), Some("atrust"));

    let bad = handle(
        &state,
        &Request::ExitSet {
            outbound: "ghost".into(),
        },
    );
    assert!(!bad.is_ok());
    assert!(bad.error.unwrap().contains("unknown outbound"));
}

#[test]
fn scene_toggle_reports_change_and_epoch() {
    let state = state();
    let response = handle(
        &state,
        &Request::SceneToggle {
            id: "ai-direct".into(),
            enabled: Some(true),
        },
    );
    let data = response.data.unwrap();
    assert_eq!(data["enabled"], true);
    assert_eq!(data["changed"], true);
    assert_eq!(data["epoch"], 1);

    let err = handle(
        &state,
        &Request::SceneToggle {
            id: "ghost".into(),
            enabled: None,
        },
    );
    assert!(!err.is_ok());
}

#[test]
fn upsert_outbound_rejects_peer_exit_pointing_to_self() {
    let path = std::env::temp_dir().join(format!(
        "znet-api-self-peer-exit-{}.toml",
        std::process::id()
    ));
    let state = configured_state(path.clone());
    let local_vip = state
        .runtime()
        .unwrap()
        .config()
        .network
        .virtual_ipv4
        .addr();
    let resp = handle(
        &state,
        &Request::UpsertOutbound {
            outbound: OutboundConfig::PeerExit {
                name: "self-loop".into(),
                peer: local_vip,
                port: 10802,
                username: None,
                password: None,
            },
        },
    );
    assert!(!resp.is_ok(), "pointing peer-exit to self must fail");
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("matches this device's own virtual IP"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_file(path);
}
