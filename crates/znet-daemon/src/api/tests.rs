use std::sync::Arc;

use serde_json::json;
use znet_core::{DirectOutbound, Endpoint, NetError, Outbound, SceneRuleGroup, Socks5Outbound};
use znet_transport::MockTransport;

use super::dispatch::handle_with_audit;
use super::handlers::speedtest_target;
use super::*;
use crate::config::ZnetConfig;
use crate::runtime::Runtime;
use crate::state::DaemonState;

mod mesh;
mod network;
mod routing;

fn state() -> DaemonState {
    DaemonState::new()
        .with_outbounds([
            Outbound::Direct(DirectOutbound::new("direct")),
            Outbound::Socks5(Socks5Outbound::new("atrust", Endpoint::loopback(1080))),
        ])
        .with_scenes([
            SceneRuleGroup::enabled("company-vpn", "公司内网", "atrust"),
            SceneRuleGroup::new("ai-direct", "AI 专线", "direct"),
        ])
}

fn configured_state(path: std::path::PathBuf) -> DaemonState {
    let config = ZnetConfig::parse(
        r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
default_exit = "direct"
[[outbounds]]
name = "direct"
type = "direct"
[[outbounds]]
name = "proxy"
type = "socks5"
server = "127.0.0.1:1080"
password = "secret-value"
[[urltest]]
name = "auto"
nodes = ["direct", "proxy"]
[[scenes]]
id = "work"
name = "Work"
enabled = true
outbound = "proxy"
rules = ["DOMAIN-SUFFIX,corp.example"]
"#,
    )
    .unwrap();
    config.save_atomic(&path).unwrap();
    let runtime = Arc::new(Runtime::build(config.clone(), Arc::new(MockTransport::new())).unwrap());
    DaemonState::new()
        .with_runtime(runtime)
        .with_config_path(path)
        .with_outbounds(config.outbounds().unwrap())
        .with_scenes(config.scenes())
}

#[test]
fn breakdown_request_accepts_old_and_new_outbound_forms() {
    let old: Request =
        serde_json::from_value(serde_json::json!({"cmd":"metrics-breakdown","dim":"domain"}))
            .unwrap();
    assert!(matches!(
        old,
        Request::MetricsBreakdown { outbound: None, .. }
    ));
    let new: Request = serde_json::from_value(
        serde_json::json!({"cmd":"metrics-breakdown","dim":"domain","outbound":"A"}),
    )
    .unwrap();
    assert!(matches!(new, Request::MetricsBreakdown { outbound: Some(ref ob), .. } if ob == "A"));
}

#[test]
fn speedtest_resolves_vips_and_hostnames() {
    let mut status = DaemonState::new().status();
    status.virtual_ipv4 = Some("10.0.0.1/24".into());
    let mut peer = znet_overlay::PeerInfo::new(2, "Remote");
    peer.vip = Some("10.0.0.2".parse().unwrap());
    let mut local = znet_overlay::PeerInfo::new(1, "Local");
    local.vip = Some("10.0.0.1".parse().unwrap());
    status.peers = vec![peer.clone(), local];

    for target in ["10.0.0.1", "local"] {
        assert_eq!(speedtest_target(&status, target), Err("不能对本机执行测速"));
    }
    assert_eq!(speedtest_target(&status, "missing"), Err("未找到在线节点"));
    for target in ["10.0.0.2", "REMOTE"] {
        assert_eq!(
            speedtest_target(&status, target),
            Ok((peer.vip.unwrap(), Some(&peer)))
        );
    }
    assert_eq!(
        speedtest_target(&status, "10.0.0.9"),
        Ok(("10.0.0.9".parse().unwrap(), None))
    );

    peer.peer_id = 3;
    peer.vip = Some("10.0.0.3".parse().unwrap());
    status.peers.push(peer);
    assert_eq!(
        speedtest_target(&status, "remote"),
        Err("找到多个同名节点，请传入具体虚拟 IP")
    );
}

#[tokio::test]
async fn speedtest_validates_parameters_and_overlay() {
    let state = Arc::new(DaemonState::new());
    assert_eq!(
        decode_request(r#"{"cmd":"net-speedtest","target":"10.0.0.2"}"#).unwrap(),
        Request::NetSpeedtest {
            target: "10.0.0.2".into(),
            duration_secs: 3,
            streams: 4,
            mode: SpeedtestMode::Both,
        },
    );
    for (field, value, error) in [
        ("duration_secs", -1, SPEEDTEST_DURATION_ERROR),
        ("duration_secs", 256, SPEEDTEST_DURATION_ERROR),
        ("streams", -1, SPEEDTEST_STREAMS_ERROR),
        ("streams", 256, SPEEDTEST_STREAMS_ERROR),
    ] {
        let line = format!(r#"{{"cmd":"net-speedtest","target":"10.0.0.2","{field}":{value}}}"#,);
        assert!(decode_request(&line)
            .unwrap_err()
            .to_string()
            .contains(error));
    }
    for (target, duration_secs, streams, error) in [
        (" ", 3, 4, "不能为空"),
        ("10.0.0.2", 0, 4, "1–15"),
        ("10.0.0.2", 16, 4, "1–15"),
        ("10.0.0.2", 3, 0, "1–8"),
        ("10.0.0.2", 3, 9, "1–8"),
        ("10.0.0.2", 1, 1, "尚未启动"),
        ("10.0.0.2", 15, 8, "尚未启动"),
    ] {
        let response = dispatch_speedtest(
            Arc::clone(&state),
            Request::NetSpeedtest {
                target: target.into(),
                duration_secs,
                streams,
                mode: SpeedtestMode::Ping,
            },
        )
        .await;
        assert!(response.error.unwrap().contains(error));
    }
    state.set_overlay_status(true, None);
    let request = decode_request(r#"{"cmd":"net-speedtest","target":"10.0.0.2"}"#).unwrap();
    let response = handle_async_shared(state, request).await;
    assert!(response.error.unwrap().contains("传输尚未就绪"));
}

#[test]
fn saved_update_source_migrates_before_daemon_validation() {
    let path = std::env::temp_dir().join(format!("znet-old-feed-{}.toml", std::process::id()));
    let old = r#"
[network]
instance_name = "test"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "direct"
type = "direct"
[update]
channel = "beta"
auto_check = false
check_interval_hours = 48
ignored_version = "2.0.0"
feed_url = "https://github.com/Alioth-AI/z-net/releases/download/beta/beta.json"
fallback_urls = ["https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json"]
"#;
    std::fs::write(&path, old).unwrap();
    let config = ZnetConfig::load_validated(&path).unwrap();
    assert_eq!(config.update.feed(), znet_updater::BETA_FEED);
    assert_eq!(config.update.fallback_urls, [znet_updater::DEFAULT_FEED]);
    assert!(!config.update.auto_check);
    assert_eq!(config.update.check_interval_hours, 48);
    assert_eq!(config.update.ignored_version.as_deref(), Some("2.0.0"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
    config.save_atomic(&path).unwrap();
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("zhzh-zodiac"));
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().update,
        config.update
    );
    assert!(!json!(config.update).to_string().contains("Alioth-AI"));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn client_update_checks_use_only_stable_even_with_saved_beta_settings() {
    let path = std::env::temp_dir().join(format!("znet-stable-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let mut saved = znet_updater::UpdateConfig {
        channel: "beta".into(),
        auto_check: false,
        check_interval_hours: 48,
        ignored_version: Some("1.2.3".into()),
        fallback_urls: vec![znet_updater::BETA_FEED.into()],
        ..Default::default()
    };
    for (channel, feed, enabled) in [
        ("beta", znet_updater::DEFAULT_FEED, true),
        ("beta", znet_updater::BETA_FEED, true),
        ("stable", znet_updater::BETA_FEED, true),
        ("stable", znet_updater::DEFAULT_FEED, false),
    ] {
        saved.channel = channel.into();
        saved.feed_url = feed.into();
        saved.enabled = enabled;
        let request = Request::UpdateConfigSet {
            config: saved.clone(),
        };
        assert!(handle(&state, &request).ok);
        let effective = handlers::update_config(&state);
        assert_eq!(effective.channel, "stable");
        assert_eq!(effective.feed(), znet_updater::DEFAULT_FEED);
        assert!(effective.fallback_urls.is_empty());
        assert_eq!(effective.enabled, saved.enabled);
        assert!(!effective.auto_check);
        assert_eq!(effective.check_interval_hours, 48);
        assert_eq!(effective.ignored_version, saved.ignored_version);
        let response = handle(&state, &Request::UpdateStatus).data.unwrap();
        assert_eq!(response["config"], json!(effective));
        assert_eq!(ZnetConfig::load_validated(&path).unwrap().update, saved);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn update_controls_persist_and_old_config_defaults() {
    let path = std::env::temp_dir().join(format!("znet-update-api-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    assert_eq!(
        state.runtime().unwrap().config().update,
        znet_updater::UpdateConfig::default()
    );
    let current = state.runtime().unwrap();
    current.config().save_atomic(&path).unwrap();
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("feed_url"));
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().update,
        current.config().update
    );
    let status = handle(&state, &Request::UpdateStatus).data.unwrap();
    assert_eq!(status["config"]["feed_url"], znet_updater::DEFAULT_FEED);
    let mut config = znet_updater::UpdateConfig {
        channel: "beta".into(),
        auto_check: false,
        feed_url: znet_updater::BETA_FEED.into(),
        ..Default::default()
    };
    let request = Request::UpdateConfigSet {
        config: config.clone(),
    };
    assert!(handle(&state, &request).ok);
    assert_eq!(ZnetConfig::load_validated(&path).unwrap().update, config);
    assert!(
        handle(
            &state,
            &Request::UpdateIgnore {
                version: Some("2.0.0".into())
            }
        )
        .ok
    );
    assert_eq!(
        handle(&state, &Request::UpdateStatus).data.unwrap()["config"]["ignored_version"],
        "2.0.0"
    );
    assert!(handle(&state, &Request::UpdateCancel).ok);
    let mut untrusted = config.clone();
    untrusted.feed_url = "https://mirror.test/beta.json".into();
    assert!(!handle(&state, &Request::UpdateConfigSet { config: untrusted }).ok);
    assert_eq!(
        ZnetConfig::load_validated(&path).unwrap().update.feed_url,
        znet_updater::BETA_FEED
    );
    config.channel = "bad".into();
    assert!(!handle(&state, &Request::UpdateConfigSet { config }).ok);
    assert!(
        !handle(
            &state,
            &Request::UpdateIgnore {
                version: Some("bad".into())
            }
        )
        .ok
    );
    let status = handle(&state, &Request::Status).data.unwrap();
    assert_eq!(status["version"], znet_updater::VERSION);
    assert_eq!(status["git_sha"], znet_updater::GIT_SHA);
    assert_eq!(status["build_target"], znet_updater::BUILD_TARGET);
    for raw in [
        r#"{"cmd":"update-check"}"#,
        r#"{"cmd":"update-status"}"#,
        r#"{"cmd":"update-download"}"#,
        r#"{"cmd":"update-cancel"}"#,
        r#"{"cmd":"update-ignore","version":null}"#,
    ] {
        assert!(decode_request(raw).is_ok());
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn conns_lists_active_connections_with_scene_and_line() {
    let state = state();
    assert_eq!(handle(&state, &Request::Conns).data.unwrap(), json!([]));

    state.registry().register(
        crate::conns::ConnectionRecord::new("internal.corp:443")
            .with_scene("company-vpn")
            .with_outbound("atrust"),
    );
    let response = handle(&state, &Request::Conns);
    assert!(response.is_ok());
    let conns = response.data.unwrap();
    let conns = conns.as_array().unwrap();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0]["id"], 1);
    assert_eq!(conns[0]["target"], "internal.corp:443");
    assert_eq!(conns[0]["scene"], "company-vpn");
    assert_eq!(conns[0]["outbound"], "atrust");
}

#[test]
fn diagnostics_request_and_fake_ip_fix_round_trip() {
    let path = std::env::temp_dir().join(format!("znet-fake-ip-fix-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let request =
        decode_request(r#"{"cmd":"diagnostics","limit":1,"alert_id":"unknown"}"#).unwrap();
    let details = handle(&state, &request).data.unwrap();
    assert_eq!(details["summary"]["health"], "healthy");
    assert_eq!(details["alerts"], json!([]));
    assert!(state.status().diagnostics.is_some());

    for pattern in [" ", "contains spaces", "bad..example", "example.com/path"] {
        assert!(!handle(
            &state,
            &Request::AddFakeIpFilter {
                pattern: pattern.into()
            }
        )
        .is_ok());
    }
    let request =
        decode_request(r#"{"cmd":"add_fake_ip_filter","pattern":" TURN.Health.Example "}"#)
            .unwrap();
    let runtime = state.runtime().unwrap();
    let query = znet_stack::dns::build_a_query(123, "turn.health.example");
    assert!(matches!(
        runtime.dns().handle_query(&query, 1000).unwrap(),
        znet_stack::dns::DnsDecision::FakeIp { .. }
    ));
    let epoch = state.epoch();
    let added = handle(&state, &request).data.unwrap();
    assert_eq!(
        added,
        json!({"pattern": "turn.health.example", "added": true})
    );
    let duplicate = handle(&state, &request).data.unwrap();
    assert_eq!(
        duplicate,
        json!({"pattern": "turn.health.example", "added": false})
    );
    assert_eq!(state.epoch(), epoch);
    let runtime = state.runtime().unwrap();
    assert!(matches!(
        runtime.dns().handle_query(&query, 1001).unwrap(),
        znet_stack::dns::DnsDecision::Bypass
    ));
    let persisted = ZnetConfig::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        persisted
            .dns
            .fake_ip_filter
            .iter()
            .filter(|item| *item == "turn.health.example")
            .count(),
        1
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn snapshot_import_writes_the_active_config() {
    let path = std::env::temp_dir().join(format!("znet-api-import-{}.toml", std::process::id()));
    let state = configured_state(path.clone());
    let mut snapshot = crate::snapshot::ConfigSnapshot::export(state.runtime().unwrap().config());
    snapshot.fake_ip_filter.push("imported.example".into());
    let response = handle(
        &state,
        &Request::ImportSnapshot {
            snapshot,
            replace: false,
        },
    );
    assert!(response.is_ok(), "{:?}", response.error);
    let loaded = ZnetConfig::load_validated(&path).unwrap();
    assert!(loaded
        .dns
        .fake_ip_filter
        .contains(&"imported.example".to_owned()));
    assert_eq!(loaded, *state.runtime().unwrap().config());
    let _ = std::fs::remove_file(path);
}

#[test]
fn request_roundtrips_as_json_line() {
    let cases = vec![
        Request::Status,
        Request::NetRoutes,
        Request::SceneList,
        Request::OutboundList,
        Request::UpsertOutbound {
            outbound: OutboundConfig::Direct {
                name: "another".into(),
                bind_interface: None,
                no_resolve: false,
            },
        },
        Request::DeleteOutbound {
            name: "another".into(),
        },
        Request::UpsertScene {
            scene: SceneConfig::new("new", "New", "direct"),
        },
        Request::DeleteScene { id: "new".into() },
        Request::Conns,
        Request::ExitSet {
            outbound: "atrust".into(),
        },
        Request::SceneToggle {
            id: "company-vpn".into(),
            enabled: Some(false),
        },
        Request::SceneToggle {
            id: "ai-direct".into(),
            enabled: None,
        },
        Request::NetJoin {
            instance_name: Some("macbook-pro".into()),
            network_name: "rea-home".into(),
            virtual_ipv4: "10.144.0.3/24".into(),
            peers: vec!["tcp://router.lan:11010".into()],
            network_secret: Some("shared-secret".into()),
            subnets: Some(vec!["192.168.1.0/24".into()]),
            enable_exit_node: None,
        },
        Request::Bench { rounds: 5 },
        Request::Ping,
        Request::Shutdown,
    ];
    for request in cases {
        let line = encode_request(&request).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(decode_request(&line).unwrap(), request);
    }
}

#[test]
fn request_wire_format_is_stable() {
    assert_eq!(
        encode_request(&Request::Status).unwrap(),
        "{\"cmd\":\"status\"}\n"
    );
    assert_eq!(
        encode_request(&Request::ExitSet {
            outbound: "atrust".into()
        })
        .unwrap(),
        "{\"cmd\":\"exit-set\",\"outbound\":\"atrust\"}\n"
    );
    // enabled 缺省 -> 翻转
    assert_eq!(
        encode_request(&Request::SceneToggle {
            id: "x".into(),
            enabled: None
        })
        .unwrap(),
        "{\"cmd\":\"scene-toggle\",\"id\":\"x\"}\n"
    );
    // rounds 缺省由服务端默认值补齐
    assert_eq!(
        decode_request("{\"cmd\":\"bench\"}").unwrap(),
        Request::Bench {
            rounds: DEFAULT_BENCH_ROUNDS
        }
    );
}

#[test]
fn unknown_command_is_rejected() {
    let err = decode_request("{\"cmd\":\"rm-rf\"}").unwrap_err();
    assert!(matches!(err, NetError::Protocol(_)), "{err}");
    assert!(decode_request("not json").is_err());
}

#[test]
fn only_local_verified_takeover_reports_the_current_direct_interface() {
    use crate::state::{DirectInterfaceInfo, Phase};

    let state = state();
    let local = || handle(&state, &Request::Status).data.unwrap();
    state.set_phase(Phase::Running);
    state.set_takeover_active(true);
    state.set_direct_interface(Some(DirectInterfaceInfo {
        name: "en8".into(),
        service: Some("USB LAN".into()),
        address: Some("192.0.2.8".parse().unwrap()),
    }));
    assert!(local().get("direct_interface").is_none());
    state.set_network_verified(true);
    assert_eq!(
        local()["direct_interface"],
        json!({
            "name": "en8", "service": "USB LAN", "address": "192.0.2.8"
        })
    );
    assert!(state.remote_status().get("direct_interface").is_none());

    state.physical_event(false);
    assert!(local().get("direct_interface").is_none());
    state.set_direct_interface(Some(DirectInterfaceInfo {
        name: "en0".into(),
        service: Some("Wi-Fi".into()),
        address: None,
    }));
    state.set_network_verified(true);
    assert_eq!(
        local()["direct_interface"],
        json!({"name": "en0", "service": "Wi-Fi"})
    );
    state.set_phase(Phase::Restoring);
    assert!(local().get("direct_interface").is_none());
    state.set_takeover_active(false);
    state.set_phase(Phase::Paused);
    assert!(local().get("direct_interface").is_none());
}

#[test]
fn status_reports_daemon_shape() {
    let state = state();
    state.set_tun("utun7");
    state.set_phase(crate::state::Phase::Running);
    let response = handle(&state, &Request::Status);
    assert!(response.is_ok());

    let data = response.data.unwrap();
    assert_eq!(data["phase"], "running");
    assert_eq!(data["tun"], "utun7");
    assert_eq!(data["overlay_wired"], crate::OVERLAY_NATIVE_WIRED);
    assert_eq!(
        data["platform"],
        if cfg!(windows) {
            "windows-wintun"
        } else if cfg!(target_os = "macos") {
            "macos-utun"
        } else if cfg!(target_os = "linux") {
            "linux-headless"
        } else {
            "generic"
        }
    );
    assert_eq!(data["scenes"].as_array().unwrap().len(), 2);
}

#[test]
fn bench_ping_and_shutdown() {
    let state = state();
    assert_eq!(
        handle(&state, &Request::Bench { rounds: 3 }).data.unwrap()["rounds"],
        3
    );
    assert_eq!(handle(&state, &Request::Ping).data.unwrap()["pong"], true);
    assert!(handle(&state, &Request::Shutdown).is_ok());
    assert_eq!(state.phase(), crate::state::Phase::Stopping);
}

#[tokio::test]
async fn audits_mutations_once_with_safe_fields_and_skips_reads() {
    let path = std::env::temp_dir().join(format!("znet-audit-api-{}.toml", std::process::id()));
    let state = std::sync::Arc::new(configured_state(path.clone()));
    let generation = state.overlay_generation();
    let requests: [(&str, &str, bool); 4] = [
        (
            r#"{"cmd":"set-sym-hole-punching","enabled":true}"#,
            "set-sym-hole-punching",
            true,
        ),
        (
            r#"{"cmd":"net-join","network_name":"","network_secret":"audit-test-secret"}"#,
            "net-join",
            false,
        ),
        (
            r#"{"cmd":"subscription-refresh","id":"https://example.invalid/audit-test-token"}"#,
            "subscription-refresh",
            false,
        ),
        (r#"{"cmd":"status"}"#, "status", true),
    ];
    for (wire, cmd, ok) in requests {
        let mut records = Vec::new();
        let response =
            handle_with_audit(state.clone(), serde_json::from_str(wire).unwrap(), |line| {
                records.push(line)
            })
            .await;
        assert_eq!(response.ok, ok, "{response:?}");
        if cmd == "status" {
            assert!(records.is_empty());
            continue;
        }
        assert_eq!(records.len(), 1, "{cmd}");
        let line = &records[0];
        assert!(!line.contains("audit-test-secret"));
        assert!(!line.contains("audit-test-token"));
        let record: Value = serde_json::from_str(line).unwrap();
        assert_eq!(record["cmd"], cmd);
        assert_eq!(record["result"], if ok { "ok" } else { "err" });
        assert!(record["elapsed_ms"].is_u64());
    }
    assert!(!state.status().disable_sym_hole_punching);
    assert_eq!(state.overlay_generation(), generation + 1);
    assert!(
        !ZnetConfig::load_validated(&path)
            .unwrap()
            .network
            .disable_sym_hole_punching
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn set_logging_audits_runtime_change_when_config_persistence_fails() {
    let _guard = crate::logging::TEST_LOG_STATE.lock().unwrap();
    let original = crate::logging::is_enabled();
    let path = std::env::temp_dir().join(format!("znet-audit-logging-{}.toml", std::process::id()));
    let state = std::sync::Arc::new(configured_state(path.clone()));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    let mut record = None;
    let response = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(handle_with_audit(
            state,
            Request::SetLogging { enabled: !original },
            |line| {
                record = serde_json::from_str::<Value>(&line).ok();
            },
        ));
    let active = crate::logging::is_enabled();
    crate::logging::set_enabled(original);
    std::fs::remove_dir(path).unwrap();

    assert_ne!(active, original);
    assert!(!response.ok);
    assert_eq!(response.data.unwrap()["persisted"], false);
    assert_eq!(
        record.unwrap()["error_code"],
        "runtime_changed_persist_failed"
    );
}

#[test]
fn response_encode_decode_roundtrip() {
    let ok = Response::ok(json!({"a": 1}));
    assert_eq!(decode_response(&encode_response(&ok).unwrap()).unwrap(), ok);

    let err = Response::err("boom");
    let decoded = decode_response(&encode_response(&err).unwrap()).unwrap();
    assert!(!decoded.ok);
    assert_eq!(decoded.error.as_deref(), Some("boom"));
}
mod remote;
