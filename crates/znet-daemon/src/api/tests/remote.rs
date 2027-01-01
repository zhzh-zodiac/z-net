use super::*;
use crate::config::{ExitAclConfig, SharedExitConfig};
use ControlScope::{Local, Remote};

fn fixture(name: &str) -> (Arc<DaemonState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("znet-remote-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    (Arc::new(configured_state(dir.join("config.toml"))), dir)
}

#[test]
fn authorization_matrix() {
    let state = state();
    let permitted="ping status net-routes conns closed-conns diagnostics metrics-overview metrics-breakdown metrics-history logs subscription-list subscription-upsert subscription-delete subscription-refresh subscription-select subscription-import-text outbound-list url-test shared-exit-upsert shared-exit-delete sharing-acl-set update-status update-check update-download update-cancel";
    let denied="mesh-peer-center remote-control-init remote-control-set remote-control-exchange update-ignore update-config-set subscription-set-import-rules add_fake_ip_filter net-speedtest scene-list peer-exits-discover create-outbound upsert-outbound delete-outbound upsert-scene delete-scene net-join exit-set scene-toggle scene-group-list scene-group-toggle scene-group-sub-toggle scene-group-sub-update upsert-scene-group delete-scene-group bench reload export-snapshot import-snapshot shutdown pause-takeover set-takeover set-overlay set-sym-hole-punching set-latency-first set-kcp-proxy set-logging reset-network metrics-reset metrics-config-set discover-active";
    let mut variants = std::collections::HashSet::new();
    for (commands, ok) in [
        (permitted, true),
        (denied, false),
        ("update-apply", cfg!(target_os = "linux")),
    ] {
        for cmd in commands.split_whitespace() {
            let mut data = json!({"cmd":cmd,"id":"test","name":"test","enabled":true,"group_id":"g","scene_id":"s","pattern":"p","peer":"10.0.0.1","port":1234,"token":"x","request":{},"allowed_peers":[],"subscription":{"import_rules":false},"content":"x","mode":"auto-urltest","target":"all","network_name":"test","outbound":"direct","scope_type":"all","dim":"outbound","acl":{},"exit":{"id":"one","name":"Office","outbound":"direct","port":1234},"scene":{"id":"s","name":"Test","outbound":"direct","rules":[]},"group":{"id":"g","name":"Group"}});
            match cmd {
                "update-config-set" => {
                    data["config"] = json!(znet_updater::UpdateConfig::default())
                }
                "net-speedtest" => data["mode"] = json!("ping"),
                "url-test" => data["group"] = json!(null),
                "scene-toggle" | "scene-group-toggle" => {
                    data.as_object_mut().unwrap().remove("name");
                }
                "create-outbound" | "upsert-outbound" => {
                    data["outbound"] = json!({"type":"direct","name":"direct"})
                }
                "import-snapshot" => {
                    data["snapshot"] = json!(crate::snapshot::ConfigSnapshot::export(
                        &ZnetConfig::parse(include_str!(
                            "../../../../../examples/znet.example.toml"
                        ))
                        .unwrap()
                    ))
                }
                _ => {}
            }
            let req = decode_request(&data.to_string()).unwrap_or_else(|e| panic!("{cmd}: {e}"));
            assert!(variants.insert(std::mem::discriminant(&req)));
            assert!(authorize(Local, &req, &state));
            assert_eq!(authorize(Remote, &req, &state), ok, "{cmd}");
        }
    }
    assert_eq!(variants.len(), 67);
    for r in [
        Request::Logs {
            clear: true,
            limit: None,
        },
        Request::SubscriptionUpsert {
            subscription: Default::default(),
            refresh: false,
        },
        Request::SubscriptionImportText {
            id: "a".into(),
            name: None,
            content: String::new(),
            import_rules: Some(true),
        },
    ] {
        assert!(!authorize(Remote, &r, &state));
    }
}

#[tokio::test]
async fn config_is_private_idempotent_and_notifies_without_network_restart() {
    let (s, dir) = fixture("init");
    let init = |rotate| Request::RemoteControlInit {
        allowed_peers: vec!["10.144.0.2/32".parse().unwrap()],
        port: Some(12345),
        max_sharing_peers: None,
        rotate,
    };
    let generation = s.overlay_generation();
    let notify = s.remote_control_notify();
    let first = handle(&s, &init(false)).data.unwrap();
    let key = first["secret"].as_str().unwrap();
    assert_eq!(hex::decode(key).unwrap().len(), 32);
    tokio::time::timeout(std::time::Duration::from_secs(1), notify.notified())
        .await
        .unwrap();
    assert!(handle(&s, &init(false))
        .data
        .unwrap()
        .get("secret")
        .is_none());
    let path = dir.join("config.toml");
    assert_eq!(
        ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .remote_control
            .secret,
        key
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_ne!(handle(&s, &init(true)).data.unwrap()["secret"], key);
    let set = |port| Request::RemoteControlSet {
        enabled: Some(false),
        port: Some(port),
        allowed_peers: None,
        max_sharing_peers: None,
    };
    for port in [0, 10799, 10800, 10801] {
        assert!(!handle(&s, &set(port)).ok)
    }
    assert!(handle(&s, &set(12346)).ok);
    assert!(
        !ZnetConfig::load_validated(&path)
            .unwrap()
            .daemon
            .remote_control
            .enabled
    );
    assert_eq!(s.overlay_generation(), generation);
    let no_path = DaemonState::new().with_runtime(s.runtime().unwrap());
    assert!(!handle(&no_path, &init(true)).ok);
    for request in [Request::Status, Request::UpdateStatus] {
        let update = matches!(request, Request::UpdateStatus);
        let data = scoped(s.clone(), request, Remote).await.data.unwrap();
        if update {
            assert_eq!(data["channel"], "stable");
        }
        for field in ["remote_control", "path", "config", "allowed_peers"] {
            assert!(data.get(field).is_none())
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn limits_cover_inherited_acl_password_and_reserved_ports() {
    let (s, dir) = fixture("acl");
    let mut acl = ExitAclConfig {
        peers: vec!["10.144.0.0/24".into()],
        username: Some("user".into()),
        password: Some("password".into()),
        ..Default::default()
    };
    let set = |acl, keep_password| Request::SharingAclSet { acl, keep_password };
    assert!(handle(&s, &set(acl.clone(), false)).ok);
    acl.password = None;
    assert!(!scoped(s.clone(), set(acl.clone(), false), Remote).await.ok);
    acl.allow_any = true;
    assert!(!scoped(s.clone(), set(acl.clone(), true), Remote).await.ok);
    acl.allow_any = false;
    acl.peers = vec!["10.144.0.0/16".into()];
    assert!(!scoped(s.clone(), set(acl.clone(), true), Remote).await.ok);
    acl.peers = vec!["10.144.0.2".into()];
    assert!(scoped(s.clone(), set(acl.clone(), true), Remote).await.ok);
    assert!(s.runtime().unwrap().config().sharing.acl.password.is_some());
    let upsert = |port, ips: Vec<IpAddr>| Request::SharedExitUpsert {
        exit: SharedExitConfig {
            id: "office".into(),
            name: "Office".into(),
            outbound: "direct".into(),
            port,
            enabled: true,
            allowed_peers: ips,
        },
    };
    let peer = "10.144.0.3".parse().unwrap();
    assert!(
        !scoped(s.clone(), upsert(12001, vec![peer]), Remote)
            .await
            .ok
    );
    assert!(
        handle(
            &s,
            &Request::RemoteControlSet {
                enabled: None,
                port: Some(12000),
                allowed_peers: None,
                max_sharing_peers: Some(vec!["10.144.0.3/32".parse().unwrap()])
            }
        )
        .ok
    );
    for port in [10798, 12000] {
        assert!(!handle(&s, &upsert(port, vec![peer])).ok)
    }
    assert!(
        scoped(s.clone(), upsert(12001, vec![peer]), Remote)
            .await
            .ok
    );
    assert!(!scoped(s.clone(), upsert(12001, vec![]), Remote).await.ok);
    assert!(!scoped(s.clone(), set(acl, true), Remote).await.ok);
    let mut config = s.runtime().unwrap().config().clone();
    config.daemon.shared_exits[0].enabled = false;
    config.daemon.shared_exits[0].port = 10798;
    let legacy = Arc::new(DaemonState::new().with_runtime(Arc::new(
        Runtime::build(config, Arc::new(MockTransport::new())).unwrap(),
    )));
    assert!(
        !scoped(legacy.clone(), upsert(10798, vec![peer]), Remote)
            .await
            .ok
    );
    assert!(handle(&legacy, &upsert(10798, vec![peer])).ok);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn subscription_edits_do_not_rewrite_host_routes() {
    let (s, dir) = fixture("subs");
    let import = |name| Request::SubscriptionImportText {
        id: "feed".into(),
        name: None,
        content: format!(
            "proxies:\n  - {{name: {name}, type: socks5, server: 192.0.2.1, port: 1080}}\n"
        ),
        import_rules: None,
    };
    assert!(scoped(s.clone(), import("A"), Remote).await.ok);
    let runtime = s.runtime().unwrap();
    assert!(!runtime.config().subscriptions[0].import_rules);
    let node = runtime.subscriptions()["feed"].nodes[0]
        .outbound_name
        .clone();
    s.update_config(None, |c| {
        c.daemon.default_exit = Some(node.clone());
        Ok(())
    })
    .unwrap();
    s.set_takeover_active(true);
    for r in [
        import("B"),
        Request::SubscriptionDelete { id: "feed".into() },
    ] {
        assert!(!scoped(s.clone(), r, Remote).await.ok)
    }
    assert_eq!(
        s.runtime().unwrap().config().default_exit(),
        Some(node.clone())
    );
    s.set_takeover_active(false);
    s.update_config(None, |c| {
        c.scenes[0].outbound = node.clone();
        Ok(())
    })
    .unwrap();
    assert!(!scoped(s.clone(), import("B"), Remote).await.ok);
    for url in [
        "http://localhost",
        "http://127.1",
        "http://[::ffff:10.0.0.1]",
        "https://169.254.1.1",
        "http://192.168.1.2",
    ] {
        let sub = znet_sub::SubscriptionConfig {
            id: "bad".into(),
            name: "bad".into(),
            url: url.into(),
            import_rules: false,
            ..Default::default()
        };
        assert!(
            !scoped(
                s.clone(),
                Request::SubscriptionUpsert {
                    subscription: sub,
                    refresh: false
                },
                Remote
            )
            .await
            .ok
        )
    }
    std::fs::remove_dir_all(dir).unwrap();
}
