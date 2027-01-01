use super::*;
use crate::{
    config::OutboundConfig as Out,
    conns::{ConnectionRecord, ConnectionRegistry, RecordingDnsPurge},
};
use std::path::PathBuf;
use znet_core::SceneRuleGroup;
use znet_transport::MockTransport;

pub(crate) struct Fixture {
    root: PathBuf,
    path: PathBuf,
    pub(crate) state: Arc<DaemonState>,
    purge: Arc<RecordingDnsPurge>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn fixture(edit: impl FnOnce(&mut ZnetConfig)) -> Fixture {
    let root = std::env::temp_dir().join(format!(
        "znet-sync-{}",
        crate::private_state::new_id().unwrap()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("profile.toml");
    let mut c = ZnetConfig::parse(
        r#"
[network]
instance_name="receiver"
network_name="work"
virtual_ipv4="10.144.0.3/24"
[[outbounds]]
type="direct"
name="direct"
[[outbounds]]
name="proxy"
type="socks5"
server="127.0.0.1:7890"
username="private-user"
password="local-secret"
[[outbounds]]
name="tcp-only"
type="socks5"
server="127.0.0.1:7891"
udp_associate=false
[[outbounds]]
name="office"
type="direct-interface"
interface_id="mac:en0:privateid"
"#,
    )
    .unwrap();
    c.source_path = Some(path.clone());
    edit(&mut c);
    c.save_atomic(&path).unwrap();
    let rt = Arc::new(Runtime::build(c.clone(), Arc::new(MockTransport::new())).unwrap());
    let purge = Arc::new(RecordingDnsPurge::default());
    let state = DaemonState::new()
        .with_runtime(rt)
        .with_outbounds(c.outbounds().unwrap())
        .with_config_path(path.clone())
        .with_registry(Arc::new(ConnectionRegistry::with_purge(purge.clone())));
    state.set_exit(&c.default_exit().unwrap()).unwrap();
    Fixture {
        root,
        path,
        state: Arc::new(state),
        purge,
    }
}
fn sample() -> Fixture {
    fixture(|c| {
        c.scenes.push(
            SceneRuleGroup::enabled("corp", "Corp", "proxy").with_rules([
                "PROCESS-NAME,private-program",
                "DOMAIN,corp.example",
                "IP-CIDR,192.0.2.0/24,no-resolve",
            ]),
        );
        c.scenes.push(
            SceneRuleGroup::enabled("private", "LAN", "office")
                .with_rules(["DOMAIN,private.example"]),
        );
        c.scenes.push(
            SceneRuleGroup::enabled("public", "Work", "direct").with_rules(["DOMAIN,work.example"]),
        );
    })
}
fn selection(keys: &[&str]) -> HashSet<String> {
    keys.iter().map(|s| s.to_string()).collect()
}
fn package() -> Value {
    sample()
        .state
        .sync_export(&selection(&["scene:corp", "scene:public"]))
        .unwrap()
}
fn id(p: &Value) -> &str {
    p["id"].as_str().unwrap()
}
fn preview(f: &Fixture, packet: &Value, options: &Choices) -> Value {
    f.state.sync_preview(Some(packet), options, None).unwrap()
}
fn plan() -> Choices {
    Choices {
        mapping: BTreeMap::from([("r1".into(), "proxy".into())]),
        ..Default::default()
    }
}
fn file(f: &Fixture) -> ZnetConfig {
    ZnetConfig::load_validated(&f.path).unwrap()
}
fn journal_path(f: &Fixture) -> PathBuf {
    f.root.join("profile.toml.sync-v2.json")
}

#[test]
fn selected_package_never_includes_password_binding_process_or_other_domains() {
    let f = sample();
    let out = f
        .state
        .sync_export(&selection(&["scene:corp", "line:proxy", "line:office"]))
        .unwrap();
    let body = out.to_string();
    for secret in [
        "private-user",
        "local-secret",
        "127.0.0.1",
        "mac:en0",
        "private-program",
        "work.example",
        "private.example",
        "receiver",
    ] {
        assert!(!body.contains(secret), "{secret}");
    }
    assert_eq!(out["scenes"][0]["excluded_process"], 1);
    assert!(body.contains("corp.example"));
    assert_eq!(out["lines"][1]["strict"], true);
    assert_eq!(out["lines"][0]["kind"]["type"], "mapping");
}

#[test]
fn exported_dns_dependencies_include_custom_and_active_filters_without_disclosing_them() {
    let src = fixture(|c| {
        c.dns.fake_ip_filter = vec!["+private.example".into(), "secret.finance.example".into()];
        let mut other = SceneRuleGroup::enabled("local", "Local", "direct");
        other.fake_ip_filter = vec!["*.corp.example".into()];
        let mut disabled = other.clone();
        disabled.id = "off".into();
        disabled.enabled = false;
        disabled.fake_ip_filter = vec!["public.example".into()];
        c.scenes.extend([other, disabled]);
        for (id, rule) in [
            ("private", "DOMAIN,lab.private.example"),
            ("finance", "DOMAIN-SUFFIX,finance.example"),
            ("corp", "DOMAIN,api.corp.example"),
            ("public", "DOMAIN,public.example"),
            ("ips", "IP-CIDR,192.0.2.0/24,no-resolve"),
        ] {
            c.scenes
                .push(SceneRuleGroup::enabled(id, id, "direct").with_rules([rule]));
        }
    });
    let packet = src
        .state
        .sync_export(&selection(&[
            "scene:private",
            "scene:finance",
            "scene:corp",
            "scene:public",
            "scene:ips",
        ]))
        .unwrap();
    let flags = |b: &Value| {
        b["scenes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["local_dns"] == true)
            .map(|s| s["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(flags(&packet), ["private", "finance", "corp"]);
    for name in [
        "+private.example",
        "secret.finance.example",
        "*.corp.example",
    ] {
        assert!(!packet.to_string().contains(name));
    }
    let dst = fixture(|_| {});
    let mut opts = Choices::default();
    opts.enable.insert("scene:finance".into());
    let blocked = preview(&dst, &packet, &opts);
    assert!(blocked["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["key"] == "scene:finance" && c["status"] == "blocked"));
    opts.confirmed_dns.insert("scene:finance".into());
    let allowed = preview(&dst, &packet, &opts);
    assert!(allowed["applied"]
        .as_array()
        .unwrap()
        .contains(&json!("scene:finance")));
    let legacy = json!(crate::snapshot::ConfigSnapshot::export(&file(&src)));
    let legacy_preview = preview(&dst, &legacy, &Choices::default());
    assert!(flags(&legacy_preview["bundle"]).contains(&"finance".to_string()));
    assert!(!legacy_preview
        .to_string()
        .contains("secret.finance.example"));
    assert!(file(&dst).dns.fake_ip_filter.is_empty());
}

#[test]
fn dns_dependencies_cover_intersecting_wildcards_and_keywords() {
    let src = fixture(|c| {
        c.dns.fake_ip_filter = vec!["git.*.example".into(), "+lab.internal".into()];
        for (id, rule) in [
            ("suffix", "DOMAIN-SUFFIX,corp.example"),
            ("keyword", "DOMAIN-KEYWORD,printer"),
            ("unrelated", "DOMAIN-SUFFIX,public.net"),
            ("exact", "DOMAIN,docs.corp.example"),
        ] {
            c.scenes
                .push(SceneRuleGroup::enabled(id, id, "direct").with_rules([rule]));
        }
    });
    let packet = src
        .state
        .sync_export(&selection(&[
            "scene:suffix",
            "scene:keyword",
            "scene:unrelated",
            "scene:exact",
        ]))
        .unwrap();
    // git.corp.example and printer.lab.internal can bypass Fake-IP.
    let dependencies: Vec<_> = packet["scenes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["local_dns"] == true)
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(dependencies, ["suffix", "keyword"]);
    assert!(!packet.to_string().contains("lab.internal"));
    assert!(!packet.to_string().contains("git.*.example"));
}

#[test]
fn blocks_unknown_fields_duplicate_refs_process_rules_and_missing_dependencies() {
    let f = fixture(|_| {});
    for i in 0..6 {
        let mut data = package();
        match i {
            0 => data["secret"] = json!("illegal"),
            1 => data["lines"][1]["id"] = json!("r1"),
            2 => data["scenes"][0]["rules"] = json!(["PROCESS-NAME,local"]),
            3 => data["scenes"][0]["line"] = json!("missing"),
            4 => data["lines"][0]["kind"]["password"] = json!("bad"),
            _ => data["lines"][1]["kind"]["password"] = json!("bad"),
        }
        assert!(
            f.state.sync_preview(Some(&data), &plan(), None).is_err(),
            "{i}"
        );
    }
    assert!(file(&f).scenes.is_empty());
}

#[test]
fn missing_or_tcp_only_mapping_does_not_redirect_or_block_independent_items() {
    for mapping in ["missing", "tcp-only"] {
        let f = fixture(|_| {});
        let mut opts = plan();
        opts.mapping.insert("r1".to_owned(), mapping.to_owned());
        let p = preview(&f, &package(), &opts);
        assert_eq!(p["applied"], json!(["scene:public"]));
        assert!(p["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["status"] == "blocked"));
        f.state.sync_apply(id(&p)).unwrap();
        let c = file(&f);
        assert_eq!(c.scenes.len(), 1);
        assert!(!c.scenes[0].enabled);
    }
    let f = sample();
    let d = f.state.sync_export(&selection(&["scene:private"])).unwrap();
    assert_eq!(preview(&f, &d, &plan())["applied"], json!([]));
}

#[test]
fn duplicate_apply_noop_and_restart_undo_preserve_private_settings() {
    let f = fixture(|_| {});
    let data = package();
    let p = preview(&f, &data, &plan());
    assert!(!journal_path(&f).exists());
    assert!(file(&f).scenes.is_empty());
    let done = f.state.sync_apply(id(&p)).unwrap();
    assert_eq!(done["state"], "committed");
    assert_eq!(f.state.sync_apply(id(&p)).unwrap(), done);
    assert_eq!(f.state.sync_result(id(&p)).unwrap(), done);
    let c = file(&f);
    assert_eq!(c.scenes.len(), 2);
    assert!(!c.scenes[0].enabled);
    let epoch = f.state.epoch();
    let purge = f.purge.reasons();
    let raw = std::fs::read(&f.path).unwrap();
    let (_, live) = f
        .state
        .register_connection(ConnectionRecord::new("www.example:443").with_outbound("direct"));
    let same = preview(&f, &data, &plan());
    assert_eq!(same["scope"], "none");
    assert_eq!(f.state.sync_apply(id(&same)).unwrap()["state"], "unchanged");
    assert_eq!(f.state.epoch(), epoch);
    assert!(!live.is_cancelled());
    assert_eq!(std::fs::read(&f.path).unwrap(), raw);
    assert_eq!(f.purge.reasons(), purge);
    let record = std::fs::read_to_string(journal_path(&f)).unwrap();
    assert!(
        !record.contains("local-secret")
            && !record.contains("private-user")
            && !record.contains("private-program")
    );
    let restart = DaemonState::new()
        .with_runtime(Arc::new(
            Runtime::build(c, Arc::new(MockTransport::new())).unwrap(),
        ))
        .with_config_path(f.path.clone());
    restart.set_exit("direct").unwrap();
    let undo = restart
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .unwrap();
    restart.sync_apply(id(&undo)).unwrap();
    assert!(file(&f).scenes.is_empty());
    assert!(std::fs::read_to_string(&f.path)
        .unwrap()
        .contains("local-secret"));
}

#[test]
fn compare_and_swap_detects_external_changes_including_comments_and_network_changes() {
    for mode in 0..6 {
        let f = fixture(|_| {});
        let p = preview(&f, &package(), &plan());
        match mode {
            0 => {
                let text = std::fs::read_to_string(&f.path).unwrap();
                // Keep the Windows UTF-8 BOM at the start of the file.
                std::fs::write(&f.path, format!("{text}\n# local\n")).unwrap();
            }
            1 => {
                f.state.set_takeover_persisted(true).unwrap();
            }
            2 => {
                f.state.invalidate_overlay_session();
            }
            3 => {
                f.state
                    .update_config(None, |c| {
                        c.daemon.mtu = 1350;
                        Ok(())
                    })
                    .unwrap();
            }
            4 => {
                f.state.sync.preview.lock().unwrap().as_mut().unwrap().time -= TTL;
            }
            _ => {
                let _held = ConfigFileLock::acquire(&f.path).unwrap();
                assert!(f.state.sync_apply(id(&p)).is_err());
                continue;
            }
        }
        assert!(f.state.sync_apply(id(&p)).is_err(), "{mode}");
        assert!(file(&f).scenes.is_empty());
    }
}

#[test]
fn mixed_scene_cannot_redirect_local_process_and_undo_preserves_rules() {
    let f = sample();
    let mut data = package();
    data["scenes"][0]["rules"] = json!(["DOMAIN,new.example"]);
    let mut opts = plan();
    opts.replace.insert("scene:corp".into());
    opts.mapping.insert("r1".into(), "direct".into());
    let p = preview(&f, &data, &opts);
    assert!(p["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["status"] == "blocked" && r["key"] == "scene:corp"));
    opts.mapping = plan().mapping;
    let old = file(&f);
    let p = preview(&f, &data, &opts);
    f.state.sync_apply(id(&p)).unwrap();
    assert_eq!(
        file(&f).scenes[0].rules,
        ["PROCESS-NAME,private-program", "DOMAIN,new.example"]
    );
    assert!(!std::fs::read_to_string(journal_path(&f))
        .unwrap()
        .contains("private-program"));
    f.state.set_takeover_persisted(true).unwrap();
    let undo = f
        .state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .unwrap();
    f.state.sync_apply(id(&undo)).unwrap();
    assert_eq!(file(&f).scenes, old.scenes);
    assert!(file(&f).daemon.auto_takeover);
}

#[test]
fn nonportable_local_domains_survive_replace_and_undo() {
    // The runtime accepts service names which are outside the portable DNS grammar.
    let f = fixture(|c| {
        c.scenes.push(
            SceneRuleGroup::enabled("corp", "Corp", "proxy")
                .with_rules(["DOMAIN,_lab._tcp.example", "DOMAIN,old.example"]),
        )
    });
    let old = file(&f);
    let mut data = package();
    data["scenes"][0]["rules"] = json!(["DOMAIN,new.example"]);
    let mut opts = plan();
    opts.replace.insert("scene:corp".into());
    opts.mapping.insert("r1".into(), "direct".into());
    let blocked = preview(&f, &data, &opts);
    assert!(!blocked["applied"]
        .as_array()
        .unwrap()
        .contains(&json!("scene:corp")));
    opts.mapping = plan().mapping;
    let p = preview(&f, &data, &opts);
    f.state.sync_apply(id(&p)).unwrap();
    assert_eq!(
        file(&f).scenes[0].rules,
        ["DOMAIN,_lab._tcp.example", "DOMAIN,new.example"]
    );
    assert!(!std::fs::read_to_string(journal_path(&f))
        .unwrap()
        .contains("_lab"));
    let undo = f
        .state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .unwrap();
    f.state.sync_apply(id(&undo)).unwrap();
    assert_eq!(file(&f), old);
}

#[test]
fn unrelated_later_edit_survives_undo_but_editing_same_scene_blocks_undo() {
    let f = fixture(|_| {});
    let p = preview(&f, &package(), &plan());
    f.state.sync_apply(id(&p)).unwrap();
    f.state
        .update_config(None, |c| {
            c.scenes[0].name = "manual change".into();
            Ok(())
        })
        .unwrap();
    assert!(f
        .state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .is_err());
}

#[test]
fn undo_must_not_redirect_a_restored_scene_to_a_replaced_private_line() {
    for use_group in [false, true] {
        let f = fixture(|c| {
            let previous = if use_group {
                c.urltest.push(
                    serde_json::from_value(json!({
                        "name": "group", "nodes": ["proxy"]
                    }))
                    .unwrap(),
                );
                "group"
            } else {
                "proxy"
            };
            c.scenes.push(
                SceneRuleGroup::enabled("corp", "Corp", previous)
                    .with_rules(["DOMAIN,local.example"]),
            );
        });
        let mut options = plan();
        options.mapping.insert("r1".into(), "direct".into());
        options.replace.insert("scene:corp".into());
        let p = preview(&f, &package(), &options);
        let sync = id(&p);
        f.state.sync_apply(sync).unwrap();
        assert_eq!(file(&f).scenes[0].outbound, "direct");
        assert!(!std::fs::read_to_string(journal_path(&f))
            .unwrap()
            .contains("local-secret"));
        f.state
            .update_config(None, |c| {
                let Out::Socks5 { server, .. } = &mut c.outbounds[2] else {
                    unreachable!()
                };
                *server = "127.0.0.1:9781".into();
                Ok(())
            })
            .unwrap();
        f.state
            .sync_preview(None, &Choices::default(), Some(sync))
            .unwrap();
        f.state
            .update_config(None, |c| {
                let Out::Socks5 { server, .. } = &mut c.outbounds[1] else {
                    unreachable!()
                };
                *server = "127.0.0.1:9780".into();
                Ok(())
            })
            .unwrap();
        let current = file(&f);
        assert!(
            f.state
                .sync_preview(None, &Choices::default(), Some(sync))
                .is_err(),
            "must not restore same-named line with a different endpoint (group={use_group})"
        );
        assert_eq!(file(&f), current);
    }
}

#[test]
fn undo_rechecks_subscription_members_without_persisting_credentials_or_timestamps() {
    let sub = znet_sub::SubscriptionConfig {
        id: "lab".into(),
        url: "https://subscription.example/private-link".into(),
        ..Default::default()
    };
    let mut cache =
        znet_sub::parse_subscription(&sub, "anytls://hidden-token@node.example:443#HK").unwrap();
    let f = fixture(|c| {
        cache
            .save_atomic(c.subscription_cache_dir().join("lab.json"))
            .unwrap();
        c.subscriptions.push(sub.clone());
        c.scenes.push(
            SceneRuleGroup::enabled("corp", "Corp", "sub:lab").with_rules(["DOMAIN,local.example"]),
        );
    });
    let mut options = plan();
    options.replace.insert("scene:corp".into());
    let p = preview(&f, &package(), &options);
    f.state.sync_apply(id(&p)).unwrap();
    let record = std::fs::read_to_string(journal_path(&f)).unwrap();
    assert!(!record.contains("private-link") && !record.contains("hidden-token"));
    let current = file(&f);
    assert_eq!(current.scenes[0].outbound, "proxy");
    let cache_file = current.subscription_cache_dir().join("lab.json");
    cache.fetched_at_millis += 1000;
    cache.save_atomic(&cache_file).unwrap();
    f.state.reload_config(&current).unwrap();
    f.state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .unwrap();
    let replaced =
        znet_sub::parse_subscription(&sub, "anytls://changed@other.example:443#HK").unwrap();
    assert_eq!(
        cache.nodes[0].outbound_name,
        replaced.nodes[0].outbound_name
    );
    replaced.save_atomic(&cache_file).unwrap();
    f.state.reload_config(&current).unwrap();
    assert!(f
        .state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .is_err());
    assert_eq!(file(&f), current);
}

#[test]
fn interrupted_write_uses_file_as_commit_point_and_retains_last_undo() {
    let f = fixture(|_| {});
    let old = std::fs::read(&f.path).unwrap();
    let p = preview(&f, &package(), &plan());
    f.state.sync_apply(id(&p)).unwrap();
    let mut j = Journal::load(&f.path).unwrap();
    j.pending = j.last.take();
    j.save(&f.path).unwrap();
    assert_eq!(f.state.sync_result(id(&p)).unwrap()["state"], "committed");
    let mut prior = Journal::load(&f.path).unwrap();
    let done = std::fs::read(&f.path).unwrap();
    prior.pending = Some(Commit {
        id: "other".into(),
        before: hash_bytes(&done),
        after: hash_bytes(&old),
        applied: vec![],
        reverse: Reverse::default(),
        undo: false,
        cancelled: None,
    });
    prior.save(&f.path).unwrap();
    assert_eq!(
        f.state.sync_result("other").unwrap()["state"],
        "not-committed"
    );
    assert_eq!(f.state.sync_catalog().unwrap()["undo_id"], id(&p));
}

#[test]
fn v1_is_only_a_lossy_source_and_never_removes_local_items() {
    let f = sample();
    let old = crate::snapshot::ConfigSnapshot::export(&file(&f));
    let p = preview(&f, &json!(old), &Choices::default());
    assert_eq!(p["legacy"], true);
    assert!(p["warnings"].to_string().contains("旧快照"));
    f.state.sync_apply(id(&p)).unwrap();
    assert_eq!(file(&f).scenes.len(), 3);
    assert!(matches!(file(&f).outbounds[3], Out::DirectInterface { .. }));
}

pub(crate) fn trusted() -> (Fixture, IpAddr, Value) {
    let peer = "10.144.0.2".parse().unwrap();
    let f = fixture(|c| {
        c.network.enabled = true;
        c.network.network_secret = "network-passphrase".to_owned();
        let r = &mut c.daemon.remote_control;
        r.enabled = true;
        r.secret = "42".repeat(32);
        r.allowed_peers.push("10.144.0.2/32".parse().unwrap());
    });
    let state = &f.state;
    state.set_overlay_transport(Some(Arc::new(znet_overlay::OverlayOsTransport::new())));
    state.set_overlay_status(true, None);
    state.update_overlay_snapshot(
        vec![znet_overlay::PeerInfo::new(2, "mac").with_vip(peer)],
        vec![],
    );
    state.set_remote_control_status(true, None);
    let items = selection(&["line:direct"]);
    let packet = state.sync_export(&items).unwrap();
    let result = state
        .sync_grant(
            peer,
            2,
            &(state.instance_id.clone(), state.sync_session()),
            &items,
            &packet,
        )
        .unwrap();
    (f, peer, result)
}

#[test]
fn sync_catalog_preserves_the_decimal_node_id() {
    let (f, ip, _) = trusted();
    f.state.update_overlay_snapshot(
        vec![znet_overlay::PeerInfo::new(u64::MAX, "node").with_vip(ip)],
        vec![],
    );
    let catalog = f.state.sync_catalog().unwrap();
    assert_eq!(catalog["peers"][0]["peer_id_text"], u64::MAX.to_string());
    assert_eq!(catalog["peers"][0]["peer_id"].as_u64(), Some(u64::MAX));
}

#[test]
fn supervised_sync_requires_a_verified_direct_route() {
    use znet_overlay::{mock::MockEasyTierProvider, EasyTierProvider, MeshRoute, PeerInfo};

    let provider: Arc<dyn EasyTierProvider> = Arc::new(MockEasyTierProvider::new());
    let ip = "10.144.0.2".parse().unwrap();
    for latency_first in [false, true] {
        let f = fixture(|c| {
            c.network.enabled = true;
            c.network.latency_first = latency_first;
            c.network.network_secret = "network-passphrase".into();
        });
        let state = &f.state;
        state.set_overlay_transport(Some(Arc::new(znet_overlay::OverlayOsTransport::new())));
        state.set_overlay_status(true, None);
        let mut peer = PeerInfo::new(2, "mac").with_vip(ip);
        state.update_overlay_snapshot(vec![peer.clone()], vec![]);
        assert_eq!(state.sync_direct_peer(ip), (!latency_first).then_some(2));

        for (route, allowed) in [
            // P2P with contradictory detailed routes remains Unknown.
            (MeshRoute::Unknown, None),
            (MeshRoute::Direct, Some(2)),
            // A latency-first route via a relay can coexist with P2P.
            (MeshRoute::Relay(Some(3)), None),
            (MeshRoute::Relay(None), None),
        ] {
            peer.mesh_route = route;
            state.update_supervised_snapshot(
                state.overlay_generation(),
                state.overlay_session(),
                &provider,
                Some(1),
                vec![peer.clone(), PeerInfo::new(3, "hop")],
                vec![],
            );
            assert_eq!(
                state.sync_direct_peer(ip),
                allowed,
                "{latency_first} {route:?}"
            );
        }
    }
}

#[test]
fn grants_require_direct_unique_live_identity_and_exact_confirmed_selection() {
    for mode in 0..11 {
        let (f, peer, grant) = trusted();
        let state = &f.state;
        assert_eq!(state.sync_ticket(peer).as_deref(), Some(id(&grant)));
        let wrong: IpAddr = "10.144.0.9".parse().unwrap();
        assert!(state.consume_sync(wrong, id(&grant)).is_err());
        assert!(state.consume_sync(peer, "other").is_err());
        let mut entry = znet_overlay::PeerInfo::new(2, "mac").with_vip(peer);
        match mode {
            0 => {
                state.sync_revoke(id(&grant)).unwrap();
            }
            1 => state.set_remote_control_status(false, None),
            2 => {
                entry.cost = znet_overlay::PeerCost::Relay;
                state.update_overlay_snapshot(vec![entry], vec![]);
            }
            3 => state.update_overlay_snapshot(
                vec![
                    entry,
                    znet_overlay::PeerInfo::new(3, "other").with_vip(peer),
                ],
                vec![],
            ),
            4 => {
                state.update_overlay_snapshot(vec![], vec![]);
                state.update_overlay_snapshot(vec![entry], vec![]);
            }
            5 => {
                state.set_takeover_persisted(true).unwrap();
            }
            6 => state.set_overlay_transport(None),
            7 => state.sync.grant.lock().unwrap().as_mut().unwrap().expire(),
            8 => state.set_takeover_active(!state.takeover_active()),
            9 => attach_office_link(state),
            _ => {
                let items = selection(&["line:direct"]);
                assert!(state
                    .sync_grant(
                        peer,
                        2,
                        &(state.instance_id.clone(), state.sync_session()),
                        &items,
                        &json!({})
                    )
                    .is_err());
                assert!(state
                    .sync_grant(
                        wrong,
                        2,
                        &(state.instance_id.clone(), state.sync_session()),
                        &items,
                        &state.sync_export(&items).unwrap()
                    )
                    .is_err());
                let data = state.consume_sync(peer, id(&grant)).unwrap();
                assert_eq!(data, state.sync_export(&items).unwrap());
            }
        }
        assert!(state.sync_ticket(peer).is_none(), "{mode}");
        assert!(state.consume_sync(peer, id(&grant)).is_err(), "{mode}");
        assert_eq!(state.sync_catalog().unwrap()["grant"], Value::Null);
    }
}

fn attach_office_link(state: &DaemonState) {
    state.refresh_links(
        vec![crate::desktop_links::Interface {
            id: "mac:en0:privateid".into(),
            label: "Office".into(),
            index: std::num::NonZeroU32::new(1).unwrap(),
            address: "192.0.2.4".parse().unwrap(),
            gateway: None,
            dns: vec![],
        }],
        false,
    );
}

#[test]
fn preview_accounts_for_gateway_rebuild_only_while_capturing() {
    let src = fixture(|c| {
        c.scenes.push(
            SceneRuleGroup::enabled("campus", "Campus", "office")
                .with_rules(["IP-CIDR,10.22.0.0/16,no-resolve"]),
        );
    });
    let data = src
        .state
        .sync_export(&selection(&["scene:campus"]))
        .unwrap();
    let f = fixture(|_| {});
    attach_office_link(&f.state);
    let (_, live) = f
        .state
        .register_connection(ConnectionRecord::new("other.example:443").with_outbound("direct"));
    let mut opts = Choices::default();
    opts.mapping.insert("r1".into(), "office".into());
    opts.enable.insert("scene:campus".into());
    let paused = preview(&f, &data, &opts);
    assert_eq!(paused["scope"], "scenes", "{paused}");
    assert_eq!(paused["affected"], 0);
    f.state.set_takeover_active(true);
    let active = preview(&f, &data, &opts);
    assert_eq!(active["scope"], "all", "{active}");
    assert_eq!(active["affected"], 1);
    assert!(!live.is_cancelled());
    f.state.set_takeover_active(false);
    assert!(f.state.sync_apply(id(&active)).is_err());
    f.state.set_takeover_active(true);
    let active = preview(&f, &data, &opts);
    assert_eq!(
        f.state.sync_apply(id(&active)).unwrap()["connections_cancelled"],
        1
    );
    assert!(live.is_cancelled());
}

#[test]
fn preview_counts_actual_affected_connections_after_lightweight_preference_edit() {
    let f = fixture(|_| {});
    f.state.set_takeover_persisted(true).unwrap();
    let (_, live) = f
        .state
        .register_connection(ConnectionRecord::new("other.example:443").with_outbound("direct"));
    let (_, affected) = f
        .state
        .register_connection(ConnectionRecord::new("corp.example:443").with_outbound("direct"));
    let mut opts = plan();
    opts.enable.insert("scene:corp".into());
    let p = preview(&f, &package(), &opts);
    assert_eq!(p["affected"], 1);
    assert!(!affected.is_cancelled());
    assert_eq!(
        f.state.sync_apply(id(&p)).unwrap()["connections_cancelled"],
        1
    );
    assert!(affected.is_cancelled());
    assert!(!live.is_cancelled());
}

#[test]
fn unknown_interrupted_result_does_not_replay_or_block_a_new_comparison() {
    let f = fixture(|_| {});
    let journal = Journal {
        pending: Some(Commit {
            id: "other".into(),
            before: "before".into(),
            after: "after".into(),
            applied: vec![],
            reverse: Reverse::default(),
            undo: false,
            cancelled: None,
        }),
        ..Default::default()
    };
    journal.save(&f.path).unwrap();
    reconcile(&f.path).unwrap();
    assert_eq!(f.state.sync_result("other").unwrap()["state"], "unknown");
    assert!(file(&f).scenes.is_empty());
    let p = preview(&f, &package(), &plan());
    assert!(p["warnings"].to_string().contains("无法确认"));
    f.state.sync_apply(id(&p)).unwrap();
    assert_eq!(file(&f).scenes.len(), 2);
}

#[test]
fn stale_ui_cannot_grant_a_rejoined_peer_with_same_address() {
    let (f, ip, grant) = trusted();
    let state = &f.state;
    let old = (state.instance_id.clone(), state.sync_session());
    state.sync_revoke(id(&grant)).unwrap();
    let selection = selection(&["line:direct"]);
    let packet = state.sync_export(&selection).unwrap();
    state.update_overlay_snapshot(
        vec![znet_overlay::PeerInfo::new(5, "mac").with_vip(ip)],
        vec![],
    );
    assert!(state.sync_grant(ip, 2, &old, &selection, &packet).is_err());
    assert!(state.sync_grant(ip, 5, &old, &selection, &packet).is_err());
    assert!(state.sync_ticket(ip).is_none());
}

#[test]
fn manual_group_copy_keeps_local_order_then_undo_removes_only_the_added_group() {
    let f = fixture(|c| {
        c.scene_groups.push(znet_core::SceneGroup {
            id: "local".into(),
            name: "local".into(),
            enabled: true,
            source: znet_core::SceneGroupSource::Manual,
            scenes: vec![
                SceneRuleGroup::enabled("old", "old", "direct").with_rules(["DOMAIN,old.example"])
            ],
            skipped_rule_count: 0,
        });
    });
    let mut data = package();
    data["groups"] = json!([{"id":"local","name":"incoming","scenes":data["scenes"]}]);
    data["scenes"] = json!([]);
    let mut opts = plan();
    opts.rename.insert("group:local".into(), "copy".into());
    let p = preview(&f, &data, &opts);
    f.state.sync_apply(id(&p)).unwrap();
    let c = file(&f);
    assert_eq!(c.scene_groups.len(), 2);
    assert_eq!(c.scene_groups[1].id, "copy");
    assert!(!c.scene_groups[1].enabled);
    assert_eq!(c.scene_groups[0].scenes[0].id, "old");
    let undo = f
        .state
        .sync_preview(None, &Choices::default(), Some(id(&p)))
        .unwrap();
    f.state.sync_apply(id(&undo)).unwrap();
    assert_eq!(file(&f).scene_groups, vec![c.scene_groups[0].clone()]);
}

#[test]
fn enabling_a_previously_disabled_group_must_not_reactivate_private_app_rules() {
    let f = fixture(|c| {
        c.scene_groups.push(znet_core::SceneGroup {
            id: "work".into(),
            name: "work".into(),
            enabled: false,
            source: znet_core::SceneGroupSource::Manual,
            scenes: vec![SceneRuleGroup::enabled("public", "Work", "direct")
                .with_rules(["PROCESS-NAME,private-app", "DOMAIN,old.example"])],
            skipped_rule_count: 0,
        });
    });
    let mut data = package();
    data["groups"] = json!([{"id":"work","name":"work","scenes":[data["scenes"][1]]}]);
    data["scenes"] = json!([]);
    let mut choices = Choices::default();
    choices.replace.insert("group:work".into());
    choices.enable.insert("group:work".into());
    let p = preview(&f, &data, &choices);
    assert_eq!(p["applied"], json!([]));
    assert!(!file(&f).scene_groups[0].enabled);
}

#[test]
fn enabling_group_rechecks_unchanged_child_dns_and_peer_exit() {
    for peer in [false, true] {
        let f = fixture(|c| {
            if peer {
                c.outbounds.push(Out::PeerExit {
                    name: "remote".into(),
                    peer: "10.144.0.2".parse().unwrap(),
                    port: 10802,
                    username: None,
                    password: None,
                });
            }
            c.scene_groups.push(znet_core::SceneGroup {
                id: "work".into(),
                name: "Work".into(),
                enabled: false,
                source: znet_core::SceneGroupSource::Manual,
                scenes: vec![SceneRuleGroup::enabled(
                    "a",
                    "A",
                    if peer { "remote" } else { "direct" },
                )
                .with_rules(["DOMAIN,work.example"])],
                skipped_rule_count: 0,
            });
        });
        let mut data = f.state.sync_export(&selection(&["group:work"])).unwrap();
        data["groups"][0]["scenes"][0]["local_dns"] = json!(!peer);
        let mut opts = Choices::default();
        if peer {
            opts.mapping.insert("r1".into(), "remote".into());
        }
        opts.enable.insert("group:work".into());
        opts.replace.insert("group:work".into());
        let report = preview(&f, &data, &opts);
        assert_eq!(report["applied"], json!([]), "{report}");
        assert_eq!(report["changes"][1]["status"], "blocked");
        if !peer {
            opts.confirmed_dns.insert("group:work".into());
            let report = preview(&f, &data, &opts);
            assert_eq!(report["applied"], json!(["group:work"]));
        }
    }
}

#[test]
fn enabling_peer_exit_requires_recent_matching_peer_port_and_capabilities() {
    let (f, peer, _) = trusted();
    let state = &f.state;
    let mut choices = Choices::default();
    choices.create.insert("r1".into(), "remote".into());
    choices.enable.insert("scene:corp".into());
    let data = json!({"version":2,"scenes":[{"id":"corp","name":"Corp","rules":["DOMAIN,corp.example"],"line":"r1"}],
        "groups":[],"lines":[{"id":"r1","label":"remote","strict":false,"udp":true,"kind":{"type":"peer-exit","server":format!("{peer}:10802")}}]});
    assert_eq!(
        state.sync_catalog().unwrap()["exit_peers"][0]["vip"],
        peer.to_string()
    );
    let discover = |port, udp, auth_required| {
        state.remember_sync_exits(
            peer,
            2,
            state.sync_session(),
            &[crate::exit_server::DiscoveredPeerExit {
                id: "office".into(),
                name: "office".into(),
                outbound: "direct".into(),
                port,
                udp,
                auth_required,
            }],
        )
    };
    for (port, udp, auth) in [
        (10803, true, false),
        (10802, false, false),
        (10802, true, true),
    ] {
        discover(port, udp, auth);
        assert_eq!(preview(&f, &data, &choices)["applied"], json!(["line:r1"]));
    }
    discover(10802, true, false);
    let p = preview(&f, &data, &choices);
    assert_eq!(p["applied"], json!(["line:r1", "scene:corp"]));
    state
        .sync
        .exits
        .lock()
        .unwrap()
        .get_mut(&peer)
        .unwrap()
        .time -= Duration::from_secs(31);
    assert!(state.sync_apply(id(&p)).is_err());
    assert!(file(&f).scenes.is_empty());
    // A sleeping system's monotonic clock may not account for elapsed time.
    discover(10802, true, false);
    let p = preview(&f, &data, &choices);
    state
        .sync
        .exits
        .lock()
        .unwrap()
        .get_mut(&peer)
        .unwrap()
        .created -= Duration::from_secs(31);
    assert!(state.sync_apply(id(&p)).is_err());
    discover(10802, true, false);
    let p = preview(&f, &data, &choices);
    state.sync_apply(id(&p)).unwrap();
    assert!(file(&f).scenes[0].enabled);
}
