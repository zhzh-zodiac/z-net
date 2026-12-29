use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use znet_daemon::{
    api::{handle, handle_async, Request},
    config::ZnetConfig,
    conns::ConnectionRecord,
    runtime::Runtime,
    state::DaemonState,
};
use znet_proxy::urltest::NodeLatency;
use znet_sub::{SelectMode, SubscriptionCache};
use znet_transport::MockTransport;
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture {
    dir: PathBuf,
    state: DaemonState,
    transport: Arc<MockTransport>,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "znet-p1-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config=ZnetConfig::parse("[network]\ninstance_name='test'\nnetwork_name='test'\nvirtual_ipv4='10.144.0.3/24'\n[[outbounds]]\nname='direct'\ntype='direct'\n[daemon]\nprocess_matching=false\n").unwrap();
        config.source_path = Some(dir.join("znet.toml"));
        config
            .save_atomic(config.source_path.as_ref().unwrap())
            .unwrap();
        let transport = Arc::new(MockTransport::new());
        let runtime = Arc::new(Runtime::build(config, transport.clone()).unwrap());
        let state = DaemonState::new()
            .with_config_path(dir.join("znet.toml"))
            .with_runtime(runtime);
        Self {
            dir,
            state,
            transport,
        }
    }
    fn import(&self, id: &str) {
        let result=handle(&self.state,&Request::SubscriptionImportText{import_rules:None,id:id.into(),name:Some("Demo".into()),content:"anytls://p@hk.example:443#HK\nsocks5://192.0.2.2:1080#SG\nss://unsupported#other".into()});
        assert!(result.ok, "{result:?}");
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
#[test]
fn offline_import_registers_nodes_groups_dns_and_survives_restart() {
    let f = Fixture::new();
    f.import("demo");
    let rt = f.state.runtime().unwrap();
    for name in [
        "sub:demo",
        "sub:demo:hk",
        "sub:demo:sg",
        "sub:demo/HK",
        "sub:demo/SG",
    ] {
        assert!(rt.router().contains(name), "{name}");
    }
    assert!(!rt.router().contains("sub:demo:jp"));
    assert_eq!(rt.router().kind_of("sub:demo"), Some("urltest"));

    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in "hk.example".split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert!(matches!(
        rt.dns().handle_query(&query, 0).unwrap(),
        znet_stack::dns::DnsDecision::FakeIp { .. }
    ));
    let loaded = ZnetConfig::load_validated(f.dir.join("znet.toml")).unwrap();
    let rebuilt = Runtime::build(loaded, f.transport.clone()).unwrap();
    assert!(rebuilt.router().contains("sub:demo/HK"));
    let rt2 = rt.rebuild(rt.config().clone()).unwrap();
    assert!(Arc::ptr_eq(rt.latency_cache(), rt2.latency_cache()));
    rt.latency_cache().insert(
        "sub:demo/HK",
        NodeLatency {
            latency_ms: Some(42),
            available: true,
            tested_at_millis: 123,
        },
    );
    let list = handle(&f.state, &Request::SubscriptionList);
    let s = &list.data.unwrap()["subscriptions"][0];
    assert_eq!(s["node_count"], 2);
    assert_eq!(s["skipped_count"], 1);
    assert_eq!(s["nodes"][0]["latency_ms"], 42);
    assert!(s.get("url").is_none());
}
#[test]
fn replacing_a_subscription_isolates_late_probes_only_for_its_nodes() {
    let f = Fixture::new();
    f.import("demo");
    f.import("other");
    let old = f.state.runtime().unwrap();
    let sample = |ms| NodeLatency {
        latency_ms: Some(ms),
        available: true,
        tested_at_millis: 123,
    };
    let replaced = "sub:demo/SG";
    let unchanged = "sub:other/HK";
    old.latency_cache().insert(replaced, sample(12));
    old.latency_cache().insert(unchanged, sample(24));
    let result = handle(
        &f.state,
        &Request::SubscriptionImportText {
            id: "demo".into(),
            name: None,
            content: "socks5://192.0.2.99:1080#SG".into(),
            import_rules: None,
        },
    );
    assert!(result.ok, "{result:?}");
    let new = f.state.runtime().unwrap();
    assert!(new.router().contains(replaced));
    assert!(
        new.subscriptions()["demo"].fetched_at_millis
            > old.subscriptions()["demo"].fetched_at_millis
    );
    assert_eq!(new.latency_cache().get(replaced), None);
    assert_eq!(new.latency_cache().get(unchanged), Some(sample(24)));
    // Complete probes still owned by the previous runtime after the new one is published.
    old.latency_cache().insert(replaced, sample(7));
    old.latency_cache().insert(unchanged, sample(32));
    assert_eq!(new.latency_cache().get(replaced), None);
    assert_eq!(new.latency_cache().get(unchanged), Some(sample(32)));
    new.latency_cache().insert(replaced, sample(100));
    old.latency_cache().remove(replaced);
    assert_eq!(new.latency_cache().get(replaced), Some(sample(100)));
}

#[test]
fn selection_and_import_cancel_only_affected_subscription_connections() {
    let f = Fixture::new();
    f.import("demo");
    f.import("other");
    let (_, affected) = f
        .state
        .registry()
        .register(ConnectionRecord::new("target").with_outbound("sub:demo:hk"));
    let (_, unrelated) = f
        .state
        .registry()
        .register(ConnectionRecord::new("target").with_outbound("sub:other"));
    let (_, direct) = f
        .state
        .registry()
        .register(ConnectionRecord::new("target").with_outbound("direct"));
    let result = handle(
        &f.state,
        &Request::SubscriptionSelect {
            id: "demo".into(),
            region: None,
            mode: SelectMode::ManualSelect,
            node: Some("sub:demo/SG".into()),
        },
    );
    assert!(result.ok, "{result:?}");
    assert!(affected.is_cancelled());
    assert!(!unrelated.is_cancelled());
    assert!(!direct.is_cancelled());
    let rt = f.state.runtime().unwrap();
    assert_eq!(rt.router().kind_of("sub:demo"), Some("select"));
    assert_eq!(
        rt.router().resolve_node("sub:demo").as_deref(),
        Some("sub:demo/SG")
    );
    let result = handle(
        &f.state,
        &Request::SubscriptionSelect {
            id: "demo".into(),
            region: Some("hk".into()),
            mode: SelectMode::ManualSelect,
            node: Some("sub:demo/SG".into()),
        },
    );
    assert!(!result.ok);
    let result = handle(
        &f.state,
        &Request::SubscriptionSelect {
            id: "demo".into(),
            region: Some("hk".into()),
            mode: SelectMode::ManualSelect,
            node: Some("sub:demo/HK".into()),
        },
    );
    assert!(result.ok);
    assert_eq!(
        f.state.runtime().unwrap().router().kind_of("sub:demo:hk"),
        Some("select")
    );
    let result = handle(
        &f.state,
        &Request::SubscriptionSelect {
            id: "demo".into(),
            region: Some("hk".into()),
            mode: SelectMode::AutoUrltest,
            node: None,
        },
    );
    assert!(result.ok);
    assert_eq!(
        f.state.runtime().unwrap().router().kind_of("sub:demo:hk"),
        Some("urltest")
    );
}
#[test]
fn references_validation_delete_and_masking() {
    let f = Fixture::new();
    f.import("demo");
    let mut sub = f.state.runtime().unwrap().config().subscriptions[0].clone();
    sub.url = "https://example.com/ssr/SECRET?token=HIDDEN".into();
    assert!(
        handle(
            &f.state,
            &Request::SubscriptionUpsert {
                subscription: sub.clone(),
                refresh: false
            }
        )
        .ok
    );
    let list = serde_json::to_string(&handle(&f.state, &Request::SubscriptionList)).unwrap();
    assert!(!list.contains("SECRET"));
    assert!(!list.contains("HIDDEN"));
    assert!(f.state.set_exit("sub:demo").is_ok());
    assert!(
        handle(
            &f.state,
            &Request::ExitSet {
                outbound: "sub:demo:hk".into()
            }
        )
        .ok
    );
    let mut config = f.state.runtime().unwrap().config().clone();
    config
        .daemon
        .shared_exits
        .push(znet_daemon::config::SharedExitConfig {
            id: "shared".into(),
            name: "shared".into(),
            outbound: "sub:demo".into(),
            port: 10802,
            enabled: true,
            allowed_peers: vec![],
        });
    assert!(config.validate().is_ok());
    f.state.reload_config(&config).unwrap();
    assert!(!handle(&f.state, &Request::SubscriptionDelete { id: "demo".into() }).ok);
    config.daemon.shared_exits.clear();
    f.state.reload_config(&config).unwrap();
    // Deleting the active default_exit subscription succeeds and falls back to `direct`.
    assert!(handle(&f.state, &Request::SubscriptionDelete { id: "demo".into() }).ok);
    assert_eq!(
        f.state.runtime().unwrap().config().daemon.default_exit.as_deref(),
        Some("direct")
    );
    assert!(!f.dir.join("subscriptions/demo.json").exists());
    config.subscriptions.push(sub.clone());
    assert!(config.validate().is_err());
    config.subscriptions.pop();
    config.subscriptions[0].include_regex = "[".into();
    assert!(config.validate().is_err());
}
#[tokio::test]
async fn refresh_metadata_rebuild_and_broken_fetch_keeps_cache() {
    let f = Fixture::new();
    f.import("demo");
    let mut sub = f.state.runtime().unwrap().config().subscriptions[0].clone();
    sub.url = "http://192.0.2.10/sub".into();
    assert!(
        handle(
            &f.state,
            &Request::SubscriptionUpsert {
                subscription: sub,
                refresh: false
            }
        )
        .ok
    );
    let mut listener = f
        .transport
        .listen_addr("192.0.2.10:80".parse().unwrap())
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        for body in ["anytls://p@jp.example:443#JP", "<html>error</html>"] {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                assert_eq!(conn.read(&mut b).await.unwrap(), 1);
                request.push(b[0]);
            }
            conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: total=100\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
    });
    let (_, affected) = f
        .state
        .registry()
        .register(ConnectionRecord::new("target").with_outbound("sub:demo/HK"));
    let (_, other) = f
        .state
        .registry()
        .register(ConnectionRecord::new("target").with_outbound("direct"));
    let response = handle_async(
        &f.state,
        &Request::SubscriptionRefresh {
            id: Some("demo".into()),
        },
    )
    .await;
    assert!(response.ok, "{response:?}");
    assert!(affected.is_cancelled());
    assert!(!other.is_cancelled());
    assert!(f.state.runtime().unwrap().router().contains("sub:demo/JP"));
    let path = f.dir.join("subscriptions/demo.json");
    let before = std::fs::read(&path).unwrap();
    let response = handle_async(
        &f.state,
        &Request::SubscriptionRefresh {
            id: Some("demo".into()),
        },
    )
    .await;
    assert!(!response.ok);
    assert_eq!(before, std::fs::read(path).unwrap());
    assert!(f.state.runtime().unwrap().router().contains("sub:demo/JP"));
    server.await.unwrap();
}
#[test]
fn failed_config_persistence_restores_cache_and_runtime() {
    let f = Fixture::new();
    f.import("demo");
    let path = f.dir.join("subscriptions/demo.json");
    let previous = SubscriptionCache::load(&path).unwrap();
    let runtime = f.state.runtime().unwrap();
    std::fs::remove_file(f.dir.join("znet.toml")).unwrap();
    std::fs::create_dir(f.dir.join("znet.toml")).unwrap();
    let response = handle(
        &f.state,
        &Request::SubscriptionImportText {
            import_rules: None,
            id: "demo".into(),
            name: None,
            content: "anytls://p@new.example:443#JP".into(),
        },
    );
    assert!(!response.ok);
    assert_eq!(SubscriptionCache::load(path).unwrap(), previous);
    assert!(Arc::ptr_eq(&runtime, &f.state.runtime().unwrap()));
}
/// A batch refresh must skip offline (url-less) subscriptions and keep going when
/// one remote subscription fails, still persisting the caches that did succeed.
#[tokio::test]
async fn batch_refresh_skips_offline_subs_and_survives_partial_failure() {
    let f = Fixture::new();
    // Offline subscription imported from text: no `url`, nothing to fetch.
    f.import("offline");
    // A healthy remote subscription served over the mock transport.
    let mut healthy = znet_sub::SubscriptionConfig {
        id: "healthy".into(),
        name: "Healthy".into(),
        url: "http://192.0.2.20/sub".into(),
        ..Default::default()
    };
    healthy.enabled = true;
    assert!(
        handle(
            &f.state,
            &Request::SubscriptionUpsert {
                subscription: healthy,
                refresh: false
            }
        )
        .ok
    );
    // A remote subscription whose host has no listener at all.
    let mut broken = znet_sub::SubscriptionConfig {
        id: "broken".into(),
        name: "Broken".into(),
        url: "http://192.0.2.21/sub".into(),
        ..Default::default()
    };
    broken.enabled = true;
    assert!(
        handle(
            &f.state,
            &Request::SubscriptionUpsert {
                subscription: broken,
                refresh: false
            }
        )
        .ok
    );

    let mut listener = f
        .transport
        .listen_addr("192.0.2.20:80".parse().unwrap())
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            assert_eq!(conn.read(&mut b).await.unwrap(), 1);
            request.push(b[0]);
        }
        let body = "anytls://p@jp.example:443#JP";
        conn.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    });

    let response = handle_async(&f.state, &Request::SubscriptionRefresh { id: None }).await;
    // Partial success: the healthy subscription is applied...
    assert!(response.ok, "{response:?}");
    assert!(f.state.runtime().unwrap().router().contains("sub:healthy/JP"));
    assert!(f.dir.join("subscriptions/healthy.json").exists());
    // ...the offline one was skipped (its cache is still there, untouched)...
    assert!(f.dir.join("subscriptions/offline.json").exists());
    // ...and the failure is reported instead of aborting the batch.
    assert!(response.error.is_none());
    let data = response.data.unwrap();
    assert_eq!(data["refreshed"], serde_json::json!(["healthy"]));
    assert_eq!(data["failures"].as_array().unwrap().len(), 1);
    assert_eq!(data["failures"][0]["id"], "broken");
    assert!(data["failures"][0]["error"]
        .as_str()
        .unwrap()
        .contains("broken"));

    server.await.unwrap();
}

/// Saving a subscription as disabled must fall back `default_exit` to `direct`,
/// exactly like deleting it does, otherwise the next config validation fails.
#[test]
fn disabling_a_subscription_falls_back_default_exit_to_direct() {
    let f = Fixture::new();
    f.import("demo");
    // Only `set_exit_persisted` writes `daemon.default_exit` into the config,
    // which is the field the upsert fallback has to repair.
    f.state.set_exit_persisted("sub:demo").unwrap();
    assert_eq!(
        f.state
            .runtime()
            .unwrap()
            .config()
            .daemon
            .default_exit
            .as_deref(),
        Some("sub:demo")
    );

    let mut sub = f.state.runtime().unwrap().config().subscriptions[0].clone();
    sub.enabled = false;
    let response = handle(
        &f.state,
        &Request::SubscriptionUpsert {
            subscription: sub,
            refresh: false,
        },
    );
    assert!(response.ok, "{response:?}");
    assert_eq!(
        f.state
            .runtime()
            .unwrap()
            .config()
            .daemon
            .default_exit
            .as_deref(),
        Some("direct")
    );
    assert!(!f.state.runtime().unwrap().router().contains("sub:demo"));
}

#[test]
fn subscription_api_defaults_and_snapshot_omit_secrets() {    let request: Request =
        serde_json::from_str(r#"{"cmd":"subscription-upsert","subscription":{"id":"demo"}}"#)
            .unwrap();
    assert!(matches!(
        request,
        Request::SubscriptionUpsert { refresh: false, .. }
    ));
    let f = Fixture::new();
    f.import("demo");
    let snapshot =
        znet_daemon::snapshot::ConfigSnapshot::export(f.state.runtime().unwrap().config());
    let exported = serde_json::to_string(&snapshot).unwrap();
    assert!(!exported.contains("hk.example"));
    assert!(!exported.contains("sub:demo"));
    let mut config = f.state.runtime().unwrap().config().clone();
    config.subscriptions[0].enabled = false;
    config.validate().unwrap();
    let rt = f.state.runtime().unwrap().rebuild(config).unwrap();
    assert!(!rt.router().contains("sub:demo"));
    assert!(rt
        .all_outbounds()
        .unwrap()
        .iter()
        .all(|o| !o.name().starts_with("sub:")));
}

#[test]
fn subscription_scene_references_namespace_and_disabled_cache() {
    let f = Fixture::new();
    f.import("demo");
    let mut config = f.state.runtime().unwrap().config().clone();
    config.scenes.push(znet_core::SceneRuleGroup {
        id: "scene".into(),
        name: "scene".into(),
        enabled: true,
        outbound: "sub:demo:hk".into(),
        rules: vec!["DOMAIN,example.com".into()],
        fake_ip_filter: vec![],
    });
    assert!(config.validate().is_ok());
    config.scenes[0].outbound = "sub:missing".into();
    assert!(config.validate().is_err());
    config.scenes[0].outbound = "sub:demo:nope".into();
    assert!(config.validate().is_err());
    config.scenes.clear();
    let mut outbound = config.outbounds[0].clone();
    if let znet_daemon::config::OutboundConfig::Direct { name, .. } = &mut outbound {
        *name = "sub:demo/HK".into();
    }
    config.outbounds.push(outbound);
    assert!(config.validate().is_err());
    config.outbounds.pop();
    config.subscriptions[0].enabled = false;
    let runtime = Runtime::build(config, f.transport.clone()).unwrap();
    assert!(!runtime.router().contains("sub:demo"));
    assert_eq!(runtime.all_outbounds().unwrap().len(), 1);
    assert_eq!(runtime.subscriptions()["demo"].nodes.len(), 2);
}

#[tokio::test]
async fn proxy_prober_limits_concurrency_and_overlapping_groups_reuse_measurements() {
    use znet_core::{DirectOutbound, Outbound};
    use znet_daemon::runtime::ProxyHttpProber;
    use znet_proxy::urltest::{NodeLatencyCache, UrlTest, UrlTestConfig};
    use znet_transport::StaticHostResolver;
    let transport = Arc::new(MockTransport::new());
    let mut listener = transport
        .listen_addr("192.0.2.1:80".parse().unwrap())
        .await
        .unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let maximum_server = maximum.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let observed = connections.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                break;
            };
            observed.fetch_add(1, Ordering::SeqCst);
            let active = active.clone();
            let maximum = maximum_server.clone();
            tokio::spawn(async move {
                let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(count, Ordering::SeqCst);
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    assert_eq!(conn.read(&mut b).await.unwrap(), 1);
                    req.push(b[0]);
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            });
        }
    });
    let outbounds = (0..24)
        .map(|i| Outbound::Direct(DirectOutbound::new(format!("node{i}"))))
        .collect::<Vec<_>>();
    let names = outbounds
        .iter()
        .map(|n| n.name().to_owned())
        .collect::<Vec<_>>();
    let prober = Arc::new(
        ProxyHttpProber::new(
            transport,
            outbounds,
            Arc::new(StaticHostResolver::default()),
            "http://192.0.2.1/generate_204",
            Arc::new(tokio::sync::Semaphore::new(3)),
        )
        .unwrap(),
    );
    let cache = Arc::new(NodeLatencyCache::new());
    let main = UrlTest::new(names.clone(), prober.clone(), UrlTestConfig::default())
        .with_latency_cache(cache.clone());
    let region = UrlTest::new(names[..12].to_vec(), prober, UrlTestConfig::default())
        .with_latency_cache(cache.clone());
    let (a, b) = tokio::join!(main.run_once(), region.run_once());
    assert!(a.nodes.iter().all(|n| n.available));
    assert!(b.nodes.iter().all(|n| n.available));
    assert_eq!(connections.load(Ordering::SeqCst), 24);
    assert_eq!(maximum.load(Ordering::SeqCst), 3);
    server.abort();
}

#[tokio::test]
async fn anytls_prober_performs_tls_auth_tunnel_and_http_204() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use znet_core::{AnyTlsOutbound, Endpoint, Outbound};
    use znet_proxy::anytls::session::{Frame, FrameReader, CMD_PSH, CMD_SYN};
    use znet_proxy::urltest::Prober;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        cert.key_pair.serialize_der(),
    ));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .unwrap();
    tls.alpn_protocols = vec![b"test-anytls".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(stream)
            .await
            .unwrap();
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(b"test-anytls".as_slice())
        );
        let mut auth = [0; 34];
        stream.read_exact(&mut auth).await.unwrap();
        let pad = u16::from_be_bytes([auth[32], auth[33]]) as usize;
        stream.read_exact(&mut vec![0; pad]).await.unwrap();
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = FrameReader::new(read);
        let mut sid = 0;
        let mut target = false;
        let mut request = Vec::new();
        while let Some(frame) = reader.next().await.unwrap() {
            if frame.cmd == CMD_SYN {
                sid = frame.sid;
            }
            if frame.cmd != CMD_PSH {
                continue;
            }
            if !target {
                assert_eq!(frame.data[0], 3);
                assert!(frame
                    .data
                    .windows(b"www.gstatic.com".len())
                    .any(|v| v == b"www.gstatic.com"));
                target = true;
                continue;
            }
            request.extend_from_slice(&frame.data);
            if request.ends_with(b"\r\n\r\n") {
                assert!(request.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                write
                    .write_all(
                        &Frame::new(CMD_PSH, sid, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())
                            .encode(),
                    )
                    .await
                    .unwrap();
                write.flush().await.unwrap();
                break;
            }
        }
    });
    let mut outbound = AnyTlsOutbound::new("anytls", Endpoint::direct(addr), "secret");
    outbound.sni = Some("localhost".into());
    outbound.skip_cert_verify = true;
    outbound.alpn = vec!["test-anytls".into()];
    let prober = znet_daemon::runtime::ProxyHttpProber::new(
        Arc::new(znet_transport::OsTransport::new()),
        vec![Outbound::AnyTls(outbound)],
        Arc::new(znet_transport::StaticHostResolver::default()),
        "http://www.gstatic.com/generate_204",
        Arc::new(tokio::sync::Semaphore::new(8)),
    )
    .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), prober.probe("anytls"))
            .await
            .unwrap()
            .is_ok()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn http_and_peer_exit_probes_require_successful_proxy_handshake() {
    use znet_core::{Endpoint, HttpOutbound, Outbound, PeerExitOutbound};
    use znet_proxy::urltest::Prober;
    let transport = Arc::new(MockTransport::new());
    let mut http = transport
        .listen_addr("192.0.2.2:8080".parse().unwrap())
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut conn, _) = http.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            assert_eq!(conn.read(&mut b).await.unwrap(), 1);
            head.push(b[0]);
        }
        assert!(head.starts_with(b"CONNECT www.gstatic.com:80 HTTP/1.1\r\n"));
        conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        reply_204(conn).await;
    });
    let mut peer = transport
        .listen_addr("10.144.0.2:10801".parse().unwrap())
        .await
        .unwrap();
    let peer_server = tokio::spawn(async move {
        let (mut conn, _) = peer.accept().await.unwrap();
        let s = znet_proxy::Socks5Server::no_auth(Arc::new(MockTransport::new()));
        let req = s.negotiate(&mut conn).await.unwrap();
        assert_eq!(
            req.target,
            znet_core::Target::domain("www.gstatic.com", 80).unwrap()
        );
        conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        reply_204(conn).await;
    });
    let nodes = vec![
        Outbound::Http(HttpOutbound::new(
            "http",
            Endpoint::direct("192.0.2.2:8080".parse::<std::net::SocketAddr>().unwrap()),
        )),
        Outbound::PeerExit(PeerExitOutbound::new(
            "peer",
            "10.144.0.2".parse().unwrap(),
            10801,
        )),
    ];
    let probe = znet_daemon::runtime::ProxyHttpProber::new(
        Arc::new(OverlayMock(transport)),
        nodes,
        Arc::new(znet_transport::StaticHostResolver::default()),
        "http://www.gstatic.com/generate_204",
        Arc::new(tokio::sync::Semaphore::new(8)),
    )
    .unwrap();
    assert!(probe.probe("http").await.is_ok());
    assert!(probe.probe("peer").await.is_ok());
    server.await.unwrap();
    peer_server.await.unwrap();
}
async fn reply_204(mut conn: znet_transport::BoxStreamConn) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        assert_eq!(conn.read(&mut b).await.unwrap(), 1);
        head.push(b[0]);
    }
    assert!(head.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
    conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
}

// Map virtual endpoints onto the in-memory network while preserving the assertion
// that PeerExit actually used an overlay endpoint.
struct OverlayMock(Arc<MockTransport>);
impl znet_transport::Transport for OverlayMock {
    fn name(&self) -> &str {
        "test-overlay"
    }
    fn dial(
        &self,
        endpoint: znet_core::Endpoint,
    ) -> znet_transport::BoxFuture<'_, znet_core::NetResult<znet_transport::BoxStreamConn>> {
        let endpoint = match endpoint {
            znet_core::Endpoint::Overlay { ip, port } => {
                assert_eq!(ip.to_string(), "10.144.0.2");
                znet_core::Endpoint::direct(std::net::SocketAddr::new(ip, port))
            }
            direct => direct,
        };
        self.0.dial(endpoint)
    }
    fn listen(
        &self,
        endpoint: znet_core::Endpoint,
    ) -> znet_transport::BoxFuture<'_, znet_core::NetResult<znet_transport::BoxStreamAcceptor>>
    {
        self.0.listen(endpoint)
    }
    fn bind_udp(
        &self,
        endpoint: znet_core::Endpoint,
    ) -> znet_transport::BoxFuture<'_, znet_core::NetResult<znet_transport::BoxDatagram>> {
        self.0.bind_udp(endpoint)
    }
}

#[test]
fn enabling_rule_import_creates_managed_group_from_offline_cache() {
    let f = Fixture::new();
    let call = |request| {
        let response = handle(&f.state, &request);
        assert!(response.ok, "{response:?}");
        response.data
    };
    let groups = || call(Request::SceneGroupList { include_rules: true }).unwrap();

    call(Request::SubscriptionImportText {
        id: "offline".into(),
        name: None,
        import_rules: Some(false),
        content: r#"
proxies:
  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}
rules:
  - DOMAIN,exception.example,DIRECT
  - DOMAIN-SUFFIX,example,PROXY
"#
        .into(),
    });
    assert!(groups().as_array().unwrap().is_empty());

    call(Request::SubscriptionSetImportRules {
        id: "offline".into(),
        enabled: true,
    });

    let groups = groups();
    assert_eq!(groups.as_array().unwrap().len(), 1);
    assert_eq!(groups[0]["id"], "sub:offline");
    assert_eq!(groups[0]["scenes"][0]["rules"][0], "DOMAIN,exception.example");
    assert_eq!(groups[0]["scenes"][1]["rules"][0], "DOMAIN-SUFFIX,example");
    let persisted = ZnetConfig::load_validated(f.dir.join("znet.toml")).unwrap();
    assert_eq!(persisted.scene_groups[0].subscription_id(), Some("offline"));
}

#[tokio::test]
async fn editing_subscription_scene_persists_until_refresh_and_rejects_invalid_updates() {
    let f = Fixture::new();
    let call = |request| {
        let response = handle(&f.state, &request);
        assert!(response.ok, "{response:?}");
        response.data.unwrap()
    };
    let scenes = || call(Request::SceneGroupList { include_rules: true })[0]["scenes"].clone();
    let yaml = r#"
proxies:
  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}
rules:
  - DOMAIN,original.example,DIRECT
"#;
    call(Request::SubscriptionImportText {
        id: "demo".into(),
        name: None,
        import_rules: Some(true),
        content: yaml.into(),
    });
    let mut subscription = f.state.runtime().unwrap().config().subscriptions[0].clone();
    subscription.url = "http://192.0.2.10/sub".into();
    call(Request::SubscriptionUpsert { subscription, refresh: false });

    let request = znet_daemon::api::decode_request(r#"{
        "type": "scene-group-sub-update",
        "group_id": "sub:demo",
        "scene_id": "direct",
        "enabled": false,
        "outbound": "sub:demo",
        "rules": ["DOMAIN,edited.example"]
    }"#).unwrap();
    call(request);
    let edited = scenes();
    assert_eq!(edited[0]["enabled"], false);
    assert_eq!(edited[0]["outbound"], "sub:demo");
    assert_eq!(edited[0]["rules"], serde_json::json!(["DOMAIN,edited.example"]));
    let path = f.dir.join("znet.toml");
    let persisted = ZnetConfig::load_validated(&path).unwrap();
    let child = &persisted.scene_groups[0].scenes[0];
    assert!(!child.enabled);
    assert_eq!(child.outbound, "sub:demo");
    assert_eq!(child.rules, ["DOMAIN,edited.example"]);

    let original_bytes = std::fs::read(&path).unwrap();
    for (outbound, rules) in [
        (None, Some(vec!["NOT-A-RULE,example".into()])),
        (Some("missing-outbound".into()), None),
    ] {
        let response = handle(&f.state, &Request::SceneGroupSubUpdate {
            group_id: "sub:demo".into(),
            scene_id: "direct".into(),
            name: Some("Should not be saved".into()),
            enabled: None,
            outbound,
            rules,
        });
        assert!(!response.ok, "{response:?}");
        assert_eq!(scenes(), edited);
        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
    }

    let mut listener = f.transport.listen_addr("192.0.2.10:80".parse().unwrap()).await.unwrap();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            assert_eq!(conn.read(&mut byte).await.unwrap(), 1);
            request.push(byte[0]);
        }
        let body = yaml.replace("original.example", "refreshed.example");
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        conn.write_all(response.as_bytes()).await.unwrap();
    });
    let response = handle_async(
        &f.state,
        &Request::SubscriptionRefresh { id: Some("demo".into()) },
    ).await;
    assert!(response.ok, "{response:?}");
    server.await.unwrap();
    let refreshed = scenes();
    assert_eq!(refreshed[0]["enabled"], false);
    assert_eq!(refreshed[0]["rules"], serde_json::json!(["DOMAIN,refreshed.example"]));
}

#[test]
fn managed_scene_groups_preserve_switches_and_enforce_routing_order() {
    use znet_core::{SceneGroup, SceneGroupSource, SceneRuleGroup};
    use znet_proxy::rules::MatchContext;

    let f = Fixture::new();
    let call = |request| {
        let response = handle(&f.state, &request);
        assert!(response.ok, "{response:?}");
        response.data.unwrap()
    };
    let import = |id: &str, content: String| Request::SubscriptionImportText {
        id: id.into(),
        name: None,
        content,
        import_rules: None,
    };
    let yaml = r#"
proxies:
  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}
rules:
  - DOMAIN,exception.example,DIRECT
  - DOMAIN-SUFFIX,example,PROXY
  - MATCH,PROXY
"#;
    call(import("alpha", yaml.into()));
    call(import("beta", yaml.into()));
    let toggle = |id: &str| Request::SceneGroupToggle { id: id.into(), enabled: Some(true) };
    let groups = || call(Request::SceneGroupList { include_rules: false });
    assert_eq!(groups()[0]["enabled"], false);
    call(Request::UpsertSceneGroup {
        group: SceneGroup {
            id: "manual".into(),
            name: "manual".into(),
            enabled: true,
            source: SceneGroupSource::Manual,
            scenes: vec![SceneRuleGroup::enabled("child", "child", "direct")
                .with_rules(["DOMAIN,manual.example"])],
            skipped_rule_count: 0,
        },
    });
    call(Request::UpsertScene { scene: SceneRuleGroup::enabled("top", "top", "sub:alpha")
        .with_rules(["DOMAIN,exception.example", "DOMAIN,manual.example", "IP-CIDR,172.16.0.0/12"]) });
    call(Request::ExitSet { outbound: "sub:alpha".into() });
    call(toggle("sub:alpha"));
    call(toggle("sub:beta"));
    let summary = groups();
    assert_eq!(summary[0]["enabled"], false);
    assert_eq!(summary[1]["enabled"], true);
    assert_eq!(summary[2]["enabled"], true);

    let decide = |ctx: MatchContext| f.state.runtime().unwrap().rules().evaluate(&ctx).unwrap();
    assert_eq!(decide(MatchContext::domain("exception.example")).group_id.as_deref(), Some("top"));
    assert_eq!(decide(MatchContext::domain("manual.example")).group_id.as_deref(), Some("top"));
    call(Request::DeleteScene { id: "top".into() });
    assert_eq!(decide(MatchContext::domain("manual.example")).group_id.as_deref(), Some("manual/child"));
    assert_eq!(decide(MatchContext::domain("exception.example")).group_id.as_deref(), Some("sub:beta/direct"));
    assert_eq!(decide(MatchContext::domain("other.example")).outbound, "sub:beta");
    assert_eq!(decide(MatchContext::domain("unmatched.test")).outbound, "sub:alpha");
    for address in ["172.20.0.120", "192.168.31.202", "::1"] {
        let route = decide(MatchContext::ip(address.parse().unwrap()));
        assert_eq!(route.outbound, "direct");
        assert_eq!(route.group_id.as_deref(), Some("__bypass__"));
    }
    call(Request::SceneGroupSubToggle { group_id: "sub:beta".into(), scene_id: "direct".into(), enabled: Some(false) });
    call(import("beta", yaml.replace("exception.example", "new.example")));
    assert_eq!(groups()[1]["enabled"], true);
    assert_eq!(groups()[1]["scenes"][0]["enabled"], false);
    assert_eq!(decide(MatchContext::domain("new.example")).outbound, "sub:beta");
    let detailed = call(Request::SceneGroupList { include_rules: true });
    assert_eq!(detailed[1]["scenes"][0]["rules"][0], "DOMAIN,new.example");
    let status = call(Request::Status);
    assert!(status["scene_groups"][1]["scenes"][0]["rules"].is_null());
    let reloaded = ZnetConfig::load_validated(f.dir.join("znet.toml")).unwrap();
    assert!(reloaded.scene_groups[1].enabled);
    assert!(!reloaded.scene_groups[1].scenes[0].enabled);
    call(Request::SubscriptionDelete { id: "beta".into() });
    assert_eq!(groups().as_array().unwrap().len(), 2);
    call(import("alpha", "socks5://192.0.2.1:1080#HK".into()));
    assert_eq!(groups().as_array().unwrap().len(), 1);
}
