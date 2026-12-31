// Compiled in the pinned release checkout. Only the transport is simulated.
// The release's request handlers, persisted profile and handoff format run unchanged.
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Arc};
use znet_daemon::{
    config::ZnetConfig, handle, private_state, runtime::Runtime, DaemonState, Phase,
};

const OP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn launch(path: &Path) -> DaemonState {
    let c = ZnetConfig::load_validated(path).unwrap();
    let rt = Runtime::build(c.clone(), Arc::new(znet_transport::MockTransport::new())).unwrap();
    let mut state = DaemonState::new()
        .with_runtime(Arc::new(rt))
        .with_config_path(path.to_owned());
    state.launch_mode = "service";
    state.set_takeover_desired(state.startup_intent(&c).unwrap());
    state.set_phase(Phase::Paused);
    state
}

fn rpc(state: &DaemonState, wire: Value) -> Value {
    let result = handle(state, &serde_json::from_value(wire).unwrap());
    assert!(result.ok, "{result:?}");
    result.data.unwrap()
}

fn main() {
    let root = std::env::args_os().nth(1).unwrap();
    let version = znet_updater::VERSION;
    let cases: &[&str] = if version == "0.0.43" {
        &["historical"]
    } else {
        assert_eq!(version, "0.0.45");
        &["normal", "off-before", "off-after", "expired", "rollback"]
    };
    for &case in cases {
        let dir = Path::new(&root).join(case);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.toml");
        ZnetConfig::parse(
            r#"
[network]
enabled=false
network_name="compat"
instance_name="test"
virtual_ipv4="10.144.0.4/24"
[daemon]
auto_takeover=true
[[outbounds]]
type="direct"
name="direct"
"#,
        )
        .unwrap()
        .save_atomic(&path)
        .unwrap();
        let old = launch(&path);
        old.set_phase(Phase::Running);
        old.set_tun("test");
        old.set_takeover_active(true);
        old.set_network_verified(true);
        let status = json!({"cmd":"upgrade-status"});
        let before = rpc(&old, status.clone());
        assert_eq!(before["state"], "running");
        assert_eq!(before["version"], version);
        assert!(before.get("service_protocol").is_none());
        private_state::save(&dir.join("before"), &before).unwrap();
        let historical = case == "historical";
        let off = json!({"cmd":"set-takeover","enabled":false});
        if !historical {
            rpc(&old, off.clone());
            old.set_takeover_active(false);
            old.set_phase(Phase::Paused);
            if case == "off-before" {
                rpc(&old, off.clone());
            }
        }
        let target = if historical { "0.0.45" } else { "0.0.46" };
        let accepted = rpc(
            &old,
            json!({"cmd":"upgrade-prepare","id":OP,"mode":"service","version":target}),
        );
        assert_eq!(accepted["requested"], historical);
        private_state::save(&dir.join("accepted"), &accepted).unwrap();
        if case == "off-after" {
            rpc(&old, off);
        }
        old.set_takeover_active(false);
        old.set_phase(Phase::Paused);
        let paused = rpc(&old, status.clone());
        assert_eq!(paused["handoff"], OP);
        private_state::save(&dir.join("paused"), &paused).unwrap();
        drop(old);
        if historical {
            // The old daemon is writable as soon as it restarts. Produce a
            // real changed profile and its matching v1 status for both OSes.
            let edited = dir.join("edited.toml");
            let mut config = ZnetConfig::load_validated(&path).unwrap();
            config.daemon.auto_takeover = false;
            config.network.instance_name = "edited".into();
            config.save_atomic(&edited).unwrap();
            let live = rpc(&launch(&edited), status.clone());
            assert_ne!(live["config"], before["config"]);
            assert!(live["handoff"].is_null());
            private_state::save(&dir.join("edited-live"), &live).unwrap();
        }
        if case == "expired" {
            let marker = dir.join("config.toml.handoff-v1.json");
            let mut t = private_state::read::<Value>(&marker).unwrap().unwrap();
            t["created"] = 0.into();
            private_state::save(&marker, &t).unwrap();
            let restarted = launch(&path);
            let live = rpc(&restarted, status);
            assert!(live["handoff"].is_null());
            assert!(restarted.finish_upgrade(OP, true).is_err());
            private_state::save(&dir.join("live"), &live).unwrap();
        }
    }
}
