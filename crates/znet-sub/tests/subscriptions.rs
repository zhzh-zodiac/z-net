use base64::Engine;
use std::sync::Arc;
use znet_core::{NetError, NetResult, Outbound, Target};
use znet_sub::*;
use znet_transport::{BoxFuture, BoxStreamConn, MockTransport, StaticHostResolver};
fn sub() -> SubscriptionConfig {
    SubscriptionConfig {
        id: "demo".into(),
        name: "Demo".into(),
        ..Default::default()
    }
}
const YAML: &str = r#"
proxies:
  - {name: 香港 AnyTLS, type: anytls, server: proxy.example, port: 443, password: secret, sni: tls.example, skip-cert-verify: true, alpn: [h2, http/1.1], udp: false}
  - {name: 🇸🇬 Singapore, type: socks5, server: 192.0.2.2, port: 1080, username: user, password: pass}
  - {name: US-01, type: http, server: 192.0.2.3, port: 8080}
  - {name: 剩余流量 10GB, type: anytls, server: proxy.example, port: 443, password: secret}
  - {name: 日本, type: ss, server: proxy.example, port: 443}
"#;
#[test]
fn clash_anytls_regions_filters_and_unsupported() {
    let cache = parse_subscription(&sub(), YAML).unwrap();
    assert_eq!(cache.nodes.len(), 3);
    assert_eq!(cache.skipped.len(), 2);
    assert_eq!(
        cache
            .regions
            .iter()
            .map(|r| r.code.as_str())
            .collect::<Vec<_>>(),
        vec!["hk", "sg", "us"]
    );
    assert_eq!(cache.regions[0].group_name, "sub:demo:hk");
    assert_eq!(cache.nodes[0].outbound_name, "sub:demo/香港 AnyTLS");
    let Outbound::AnyTls(node) = &cache.nodes[0].outbound else {
        panic!()
    };
    assert_eq!(node.sni.as_deref(), Some("tls.example"));
    assert!(node.skip_cert_verify);
    assert!(!node.udp);
    assert_eq!(node.alpn, vec!["h2", "http/1.1"]);
    assert!(cache.skipped.iter().any(|n| n.protocol == "ss"));
}
#[test]
fn base64_uri_variants_credentials_and_dedup() {
    let uri="anytls://p%40ss%2Bword@proxy.example:443?sni=tls.example&insecure=1&alpn=h2,http%2F1.1#JP%20Tokyo\nanytls://two@proxy.example:443#JP%20Tokyo\nvmess://abc#unsupported";
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        let cache = parse_subscription(&sub(), &engine.encode(uri)).unwrap();
        assert_eq!(cache.nodes.len(), 2);
        assert_ne!(cache.nodes[0].outbound_name, cache.nodes[1].outbound_name);
        assert_eq!(cache.nodes[0].region_code, "jp");
        assert_eq!(cache.skipped[0].protocol, "vmess");
        let Outbound::AnyTls(node) = &cache.nodes[0].outbound else {
            panic!()
        };
        assert_eq!(node.password, "p@ss+word");
        assert_eq!(node.alpn, vec!["h2", "http/1.1"]);
    }
    let cache = parse_subscription(
        &sub(),
        "socks5://user:p%40ss@192.0.2.1:1080#HK\nhttp://u:p@192.0.2.2:80#TW",
    )
    .unwrap();
    assert_eq!(cache.nodes.len(), 2);
}
#[test]
fn limits_ssrf_html_and_zero_nodes() {
    for host in [
        "127.0.0.1",
        "127.2.3.4",
        "[::1]",
        "localhost",
        "LOCALHOST.",
        "0.0.0.0",
        "169.254.10.1",
        "10.144.9.1",
        "[::ffff:127.0.0.1]",
    ] {
        assert!(
            matches!(
                parse_subscription(&sub(), &format!("anytls://p@{host}:443#x")),
                Err(NetError::Config(_))
            ),
            "{host}"
        );
    }
    for bad in [
        "<!DOCTYPE html><html>login</html>",
        "<html>https://login.example</html>",
        "ss://blah#unsupported",
        "",
    ] {
        assert!(parse_subscription(&sub(), bad).is_err());
    }
    assert!(parse_subscription(&sub(), &"x".repeat(MAX_BODY + 1)).is_err());
    assert!(parse_subscription(
        &sub(),
        &"anytls://p@proxy.example:443#x\n".repeat(MAX_NODES + 1)
    )
    .is_err());
    let mut config = sub();
    config.include_regex = "nothing".into();
    assert!(parse_subscription(&config, YAML).is_err());
    config.include_regex = "[".into();
    assert!(parse_subscription(&config, YAML).is_err());
}
#[test]
fn region_patterns() {
    for (name, code) in [
        ("香港", "hk"),
        ("HK 01", "hk"),
        ("🇸🇬", "sg"),
        ("台湾", "tw"),
        ("Tokyo JP", "jp"),
        ("United States", "us"),
        ("Korea", "kr"),
        ("🇬🇧", "uk"),
        ("Germany", "eu"),
        ("unknown", "other"),
    ] {
        assert_eq!(classify_region(name).0, code);
    }
}
#[test]
fn userinfo_defaults_and_policy() {
    assert_eq!(
        SubscriptionUserInfo::parse("upload=1; download= 2; total=100; expire=1700000000; other=4"),
        SubscriptionUserInfo {
            upload: Some(1),
            download: Some(2),
            total: Some(100),
            expire: Some(1700000000)
        }
    );
    assert_eq!(
        SubscriptionUserInfo::parse("upload=-1; download=oops; expire=-1").expire,
        Some(-1)
    );
    let config: SubscriptionConfig = serde_json::from_str(r#"{"id":"x","name":"X"}"#).unwrap();
    assert!(config.enabled);
    assert_eq!(config.user_agent, "clash-verge/v2.0");
    assert_eq!(config.update_interval_secs, 86400);
    assert!(config.region_groups);
    for policy in [
        FetchPolicy::Auto,
        FetchPolicy::Direct,
        FetchPolicy::Proxy("group".into()),
    ] {
        let text = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<FetchPolicy>(&text).unwrap(), policy);
    }
    assert!(serde_json::from_str::<FetchPolicy>("\"proxy:\"").is_err());
}
#[test]
fn url_redaction_and_atomic_private_cache() {
    assert_eq!(
        redact_url("https://api.efanyunapi.com/ssr/token?key=secret"),
        "https://api.efanyunapi.com/ssr/***"
    );
    assert!(!redact_url("https://user:pass@example.com/sub/token?key=secret").contains("secret"));
    assert_eq!(redact_url("garbage"), "".to_owned() + "***");
    let cache = parse_subscription(&sub(), YAML).unwrap();
    let dir = std::env::temp_dir().join(format!("znet-sub-test-{}", std::process::id()));
    let path = dir.join("cache.json");
    cache.save_atomic(&path).unwrap();
    assert_eq!(SubscriptionCache::load(&path).unwrap(), cache);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    cache.save_atomic(&path).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
async fn mock_response(
    transport: Arc<MockTransport>,
    addr: &str,
    response: String,
) -> tokio::task::JoinHandle<String> {
    let mut listener = transport.listen_addr(addr.parse().unwrap()).await.unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        }
        conn.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(request).unwrap()
    })
}
#[tokio::test]
async fn mock_http_redirect_chunked_and_headers() {
    let transport = Arc::new(MockTransport::new());
    let first = mock_response(
        transport.clone(),
        "192.0.2.1:80",
        "HTTP/1.1 302 Found\r\nLocation: http://next.example/sub\r\nContent-Length: 0\r\n\r\n"
            .into(),
    )
    .await;
    let body = "anytls://secret@proxy.example:443#HK";
    let second=mock_response(transport.clone(),"192.0.2.2:80",format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSubscription-Userinfo: upload=1; total=100\r\nContent-Disposition: attachment; filename=\"Demo\"\r\nProfile-Update-Interval: 12\r\n\r\n{:x};ext=yes\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",body.len(),body)).await;
    let resolver = Arc::new(StaticHostResolver::new([
        ("first.example".into(), "192.0.2.1".parse().unwrap()),
        ("next.example".into(), "192.0.2.2".parse().unwrap()),
    ]));
    let fetcher = SubscriptionFetcher::new(transport, resolver);
    let mut config = sub();
    config.url = "http://first.example/sub/token".into();
    let cache = fetcher
        .fetch(&config)
        .await
        .unwrap()
        .parse(&config)
        .unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert_eq!(cache.userinfo.unwrap().total, Some(100));
    assert_eq!(cache.profile_title.as_deref(), Some("Demo"));
    assert_eq!(cache.update_interval_hours, Some(12));
    let req = first.await.unwrap();
    assert!(req.contains("User-Agent: clash-verge/v2.0"));
    assert!(req.contains("Accept-Encoding: identity"));
    second.await.unwrap();
}
struct Dialer(Arc<MockTransport>);
impl ProxyDialer for Dialer {
    fn dial<'a>(&'a self, name: &'a str, _: &'a Target) -> BoxFuture<'a, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            assert_eq!(name, "proxy");
            self.0.dial_addr("192.0.2.3:80".parse().unwrap()).await
        })
    }
}
#[tokio::test]
async fn auto_falls_back_on_network_failure_and_explicit_proxy_works() {
    for policy in [FetchPolicy::Auto, FetchPolicy::Proxy("proxy".into())] {
        let transport = Arc::new(MockTransport::new());
        let body = "anytls://p@proxy.example:443#SG";
        let server = mock_response(
            transport.clone(),
            "192.0.2.3:80",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        let fetcher =
            SubscriptionFetcher::new(transport.clone(), Arc::new(StaticHostResolver::default()))
                .with_proxy(Arc::new(Dialer(transport)), Some("proxy".into()));
        let mut config = sub();
        config.url = "http://unresolved.example/sub".into();
        config.fetch_policy = policy;
        assert_eq!(fetcher.fetch(&config).await.unwrap().body, body);
        server.await.unwrap();
    }
}
#[tokio::test]
async fn framing_truncation_size_and_redirect_ssrf_are_rejected() {
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 4194305\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/admin\r\n\r\n",
    ] {
        let transport = Arc::new(MockTransport::new());
        let server = mock_response(transport.clone(), "192.0.2.1:80", response.into()).await;
        let fetcher = SubscriptionFetcher::new(transport, Arc::new(StaticHostResolver::default()));
        let mut config = sub();
        config.url = "http://192.0.2.1/sub".into();
        assert!(fetcher.fetch(&config).await.is_err());
        server.await.unwrap();
    }
}

#[tokio::test]
async fn redirect_chunked_fetch_preserves_metadata_and_request_headers() {
    let transport = Arc::new(MockTransport::new());
    let mut listener = transport
        .listen_addr("192.0.2.1:80".parse().unwrap())
        .await
        .unwrap();
    let body = "anytls://p@proxy.example:443#HK";
    let server = tokio::spawn(async move {
        for round in 0..2 {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                assert_eq!(conn.read(&mut b).await.unwrap(), 1);
                request.push(b[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.contains("User-Agent: clash-verge/v2.0\r\n"));
            assert!(request.contains("Accept-Encoding: identity\r\n"));
            assert!(request.contains("Connection: close\r\n"));
            if round == 0 {
                conn.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /real\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
            } else {
                assert!(request.starts_with("GET /real HTTP/1.1"));
                conn.write_all(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSubscription-Userinfo: upload=1; download=2; total=100\r\nContent-Disposition: attachment; filename=\"Demo\"\r\nProfile-Update-Interval: 12\r\n\r\n{:x};ext=yes\r\n{body}\r\n0\r\nX-Trailer: value\r\n\r\n",body.len()).as_bytes()).await.unwrap();
            }
        }
    });
    let fetcher = SubscriptionFetcher::new(transport, Arc::new(StaticHostResolver::default()));
    let mut config = sub();
    config.url = "http://192.0.2.1/sub".into();
    let cache = fetcher
        .fetch(&config)
        .await
        .unwrap()
        .parse(&config)
        .unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert_eq!(cache.userinfo.unwrap().total, Some(100));
    assert_eq!(cache.profile_title.as_deref(), Some("Demo"));
    assert_eq!(cache.update_interval_hours, Some(12));
    server.await.unwrap();
}

/// P3：Clash YAML 对 ss / trojan / vmess / hysteria2 的支持。
const P3_YAML: &str = r#"
proxies:
  - {name: HK-SS, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-256-gcm, password: ss-pass, udp: true}
  - {name: JP-Trojan, type: trojan, server: 192.0.2.11, port: 443, password: tj-pass, sni: tj.example, skip-cert-verify: true, alpn: [h2], udp: false, network: ws, ws-opts: {path: /tj, headers: {Host: cdn.example}}}
  - {name: SG-VMess, type: vmess, server: 192.0.2.12, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, alterId: 0, cipher: auto, tls: true, servername: vm.example, skip-cert-verify: true, network: ws, ws-opts: {path: /vm, headers: {Host: cdn.example}}, udp: true}
  - {name: US-Hy2, type: hysteria2, server: 192.0.2.13, port: 443, password: hy-pass, sni: hy.example, skip-cert-verify: true, obfs: salamander, obfs-password: obfs-pass, up: 100, down: "200 Mbps"}
  - {name: 日本-插件SS, type: ss, server: 192.0.2.14, port: 8388, cipher: aes-128-gcm, password: p, plugin: obfs-local}
  - {name: 韩国-非AEAD, type: vmess, server: 192.0.2.15, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, alterId: 64}
"#;

#[test]
fn clash_p3_protocols_parse_and_skip_cleanly() {
    let cache = parse_subscription(&sub(), P3_YAML).unwrap();
    assert_eq!(cache.nodes.len(), 4, "four supported nodes");
    assert_eq!(cache.skipped.len(), 2, "plugin ss + alterId vmess skipped");

    let kinds: Vec<&str> = cache
        .nodes
        .iter()
        .map(|n| n.outbound.kind().as_str())
        .collect();
    assert_eq!(kinds, vec!["ss", "trojan", "vmess", "hysteria2"]);

    let Outbound::Shadowsocks(ss) = &cache.nodes[0].outbound else {
        panic!("expected ss")
    };
    assert_eq!(ss.cipher, "aes-256-gcm");
    assert_eq!(ss.password, "ss-pass");
    assert!(ss.udp);

    let Outbound::Trojan(tj) = &cache.nodes[1].outbound else {
        panic!("expected trojan")
    };
    assert_eq!(tj.password, "tj-pass");
    assert_eq!(tj.sni.as_deref(), Some("tj.example"));
    assert!(tj.skip_cert_verify);
    assert_eq!(tj.alpn, vec!["h2"]);
    assert!(!tj.udp);
    assert_eq!(tj.ws_path.as_deref(), Some("/tj"));
    assert_eq!(tj.ws_host.as_deref(), Some("cdn.example"));

    let Outbound::Vmess(vm) = &cache.nodes[2].outbound else {
        panic!("expected vmess")
    };
    assert_eq!(vm.uuid, "b831381d-6324-4d53-ad4f-8cda48b30811");
    assert_eq!(vm.security, "auto");
    assert!(vm.tls);
    assert_eq!(vm.sni.as_deref(), Some("vm.example"));
    assert_eq!(vm.ws_path.as_deref(), Some("/vm"));

    let Outbound::Hysteria2(hy) = &cache.nodes[3].outbound else {
        panic!("expected hysteria2")
    };
    assert_eq!(hy.password, "hy-pass");
    assert_eq!(hy.obfs.as_deref(), Some("salamander"));
    assert_eq!(hy.obfs_password.as_deref(), Some("obfs-pass"));
    assert_eq!(hy.up_mbps, Some(100));
    assert_eq!(hy.down_mbps, Some(200));

    assert!(cache
        .skipped
        .iter()
        .any(|s| s.protocol == "ss" && s.reason.contains("plugin")));
    assert!(cache
        .skipped
        .iter()
        .any(|s| s.protocol == "vmess" && s.reason.contains("alterId")));
}

fn p3_uri_list() -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    // SIP002：base64(method:pass)@host:port#name
    let sip002 = format!(
        "ss://{}@192.0.2.20:8388#SS%20SIP002",
        B64.encode("aes-128-gcm:uri-pass")
    );
    // legacy：base64(method:pass@host:port)#name
    let legacy = format!(
        "ss://{}#SS%20Legacy",
        B64.encode("chacha20-ietf-poly1305:legacy-pass@192.0.2.21:8389")
    );
    let trojan = "trojan://tj%40pass@192.0.2.22:443?sni=tj.example&allowInsecure=1&type=ws&path=%2Ftj&host=cdn.example#Trojan%20WS";
    let vmess_json = serde_json::json!({
        "v": "2", "ps": "VMess Node", "add": "192.0.2.23", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "ws", "path": "/vm", "host": "cdn.example",
        "tls": "tls", "sni": "vm.example", "udp": true
    });
    let vmess = format!("vmess://{}", B64.encode(vmess_json.to_string()));
    let hy2 = "hysteria2://hy%40pass@192.0.2.24:443?sni=hy.example&insecure=1&obfs=salamander&obfs-password=ob&up=50&down=100#Hy2%20Node";
    let hy2_short = "hy2://short-pass@192.0.2.25:443#Hy2%20Short";
    // 仍应被干净跳过。
    let vless = "vless://00000000-0000-0000-0000-000000000000@192.0.2.26:443?security=tls&sni=vl.example#VLESS";
    let tuic = "tuic://00000000-0000-0000-0000-000000000000:pw@192.0.2.29:443#TUIC";
    let ssr = "ssr://MTkyLjAuMi4yNzo4Mzg4Om9yaWdpbjphZXMtMjU2LWNmYjpwbGFpbjpjR0Z6Y3c9PQ";
    let vmess_bad_aid = format!(
        "vmess://{}",
        B64.encode(
            serde_json::json!({
                "add": "192.0.2.28", "port": "443",
                "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "64"
            })
            .to_string()
        )
    );
    [
        sip002, legacy, trojan.to_string(), vmess, hy2.to_string(),
        hy2_short.to_string(), vless.to_string(), tuic.to_string(), ssr.to_string(), vmess_bad_aid,
    ]
    .join("\n")
}

#[test]
fn uri_list_p3_protocols_parse_and_unsupported_skipped() {
    let cache = parse_subscription(&sub(), &p3_uri_list()).unwrap();
    assert_eq!(cache.nodes.len(), 7, "seven supported URI nodes");
    assert_eq!(cache.skipped.len(), 3, "tuic / ssr / alterId");

    let Outbound::Shadowsocks(sip002) = &cache.nodes[0].outbound else {
        panic!("expected ss")
    };
    assert_eq!(sip002.cipher, "aes-128-gcm");
    assert_eq!(sip002.password, "uri-pass");

    let Outbound::Shadowsocks(legacy) = &cache.nodes[1].outbound else {
        panic!("expected legacy ss")
    };
    assert_eq!(legacy.cipher, "chacha20-ietf-poly1305");
    assert_eq!(legacy.password, "legacy-pass");

    let Outbound::Trojan(tj) = &cache.nodes[2].outbound else {
        panic!("expected trojan")
    };
    assert_eq!(tj.password, "tj@pass", "percent-decoded password");
    assert!(tj.skip_cert_verify);
    assert_eq!(tj.ws_path.as_deref(), Some("/tj"));
    assert_eq!(tj.ws_host.as_deref(), Some("cdn.example"));

    let Outbound::Vmess(vm) = &cache.nodes[3].outbound else {
        panic!("expected vmess")
    };
    assert_eq!(vm.uuid, "b831381d-6324-4d53-ad4f-8cda48b30811");
    assert!(vm.tls);
    assert_eq!(vm.ws_path.as_deref(), Some("/vm"));

    let Outbound::Hysteria2(hy) = &cache.nodes[4].outbound else {
        panic!("expected hysteria2")
    };
    assert_eq!(hy.password, "hy@pass");
    assert_eq!(hy.up_mbps, Some(50));
    assert_eq!(hy.down_mbps, Some(100));

    let Outbound::Hysteria2(short) = &cache.nodes[5].outbound else {
        panic!("expected hy2://")
    };
    assert_eq!(short.password, "short-pass");

    let Outbound::Vless(vl) = &cache.nodes[6].outbound else {
        panic!("expected vless://")
    };
    assert_eq!(vl.uuid, "00000000-0000-0000-0000-000000000000");
    assert!(vl.tls);
    assert_eq!(vl.sni.as_deref(), Some("vl.example"));

    for protocol in ["tuic", "ssr", "vmess"] {
        assert!(
            cache.skipped.iter().any(|s| s.protocol == protocol),
            "{protocol} should be skipped"
        );
    }
}

/// `ss://...?plugin=...` 必须和 YAML 的 `plugin:` 一样被跳过，而不是当成裸 SS。
#[test]
fn ss_plugin_uri_is_skipped_as_unsupported() {
    use base64::engine::general_purpose::STANDARD as B64;
    let plain = format!("ss://{}@192.0.2.30:8388#Plain", B64.encode("aes-128-gcm:pw"));
    let plugin = format!(
        "ss://{}@192.0.2.31:8388?plugin=obfs-local%3Bobfs%3Dhttp#Plugin",
        B64.encode("aes-128-gcm:pw")
    );
    let cache = parse_subscription(&sub(), &format!("{plain}\n{plugin}")).unwrap();
    assert_eq!(cache.nodes.len(), 1, "only the plugin-free node survives");
    assert_eq!(cache.skipped.len(), 1);
    assert_eq!(cache.skipped[0].protocol, "ss");
    assert!(
        cache.skipped[0].reason.contains("plugin"),
        "reason should name the plugin, got {:?}",
        cache.skipped[0].reason
    );

    // 空 `plugin=` 不算插件，不应误伤。
    let empty_plugin = format!(
        "ss://{}@192.0.2.32:8388?plugin=#EmptyPlugin",
        B64.encode("aes-128-gcm:pw")
    );
    let cache = parse_subscription(&sub(), &empty_plugin).unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert!(cache.skipped.is_empty());
}

/// VMess / Trojan 的未实现传输层必须显式跳过（否则会静默变成 raw TCP）。
#[test]
fn unsupported_transports_are_skipped_in_uri_and_yaml() {
    use base64::engine::general_purpose::STANDARD as B64;
    let mut lines = Vec::new();
    for network in ["grpc", "h2", "kcp", "quic", "httpupgrade"] {
        let vmess = serde_json::json!({
            "ps": format!("VMess {network}"), "add": "192.0.2.40", "port": "443",
            "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
            "scy": "auto", "net": network
        });
        lines.push(format!("vmess://{}", B64.encode(vmess.to_string())));
        lines.push(format!(
            "trojan://pw@192.0.2.41:443?sni=t.example&type={network}#Trojan%20{network}"
        ));
    }
    // 一个仍然支持的节点，确认上面的跳过没有连带影响。
    lines.push("trojan://pw@192.0.2.42:443#Trojan%20TCP".to_string());
    let cache = parse_subscription(&sub(), &lines.join("\n")).unwrap();
    assert_eq!(cache.nodes.len(), 1, "only plain TCP trojan survives");
    assert_eq!(cache.skipped.len(), 10, "5 vmess + 5 trojan transports");
    for network in ["grpc", "h2", "kcp", "quic", "httpupgrade"] {
        assert!(
            cache
                .skipped
                .iter()
                .any(|s| s.protocol == "vmess" && s.reason.contains(network)),
            "vmess {network} should be skipped"
        );
        assert!(
            cache
                .skipped
                .iter()
                .any(|s| s.protocol == "trojan" && s.reason.contains(network)),
            "trojan {network} should be skipped"
        );
    }

    // YAML 走同一套判定。
    let yaml = r#"
proxies:
  - {name: VM, type: vmess, server: 192.0.2.43, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, network: grpc}
  - {name: TJ, type: trojan, server: 192.0.2.44, port: 443, password: pw, network: httpupgrade}
  - {name: OK, type: trojan, server: 192.0.2.45, port: 443, password: pw, network: ws}
"#;
    let cache = parse_subscription(&sub(), yaml).unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert_eq!(cache.skipped.len(), 2);
    assert!(cache
        .skipped
        .iter()
        .any(|s| s.protocol == "vmess" && s.reason.contains("grpc")));
    assert!(cache
        .skipped
        .iter()
        .any(|s| s.protocol == "trojan" && s.reason.contains("httpupgrade")));
}

/// 字面量 IP（含 IPv6）必须作为 `Target::Ip` 交给代理拨号器。
#[tokio::test]
async fn fetch_route_uses_ip_target_for_literal_hosts() {
    use std::sync::Mutex;

    struct Capturing(Arc<MockTransport>, Arc<Mutex<Vec<Target>>>);
    impl ProxyDialer for Capturing {
        fn dial<'a>(
            &'a self,
            _name: &'a str,
            target: &'a Target,
        ) -> BoxFuture<'a, NetResult<BoxStreamConn>> {
            Box::pin(async move {
                self.1.lock().unwrap().push(target.clone());
                self.0.dial_addr("192.0.2.3:80".parse().unwrap()).await
            })
        }
    }

    for (url, expected) in [
        (
            "http://192.0.2.60/sub",
            Target::Ip("192.0.2.60:80".parse().unwrap()),
        ),
        (
            "http://[2001:db8::60]/sub",
            Target::Ip("[2001:db8::60]:80".parse().unwrap()),
        ),
    ] {
        let transport = Arc::new(MockTransport::new());
        let body = "anytls://p@proxy.example:443#HK";
        let server = mock_response(
            Arc::clone(&transport),
            "192.0.2.3:80",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let dyn_transport: Arc<dyn znet_transport::Transport> = transport.clone();
        let fetcher = SubscriptionFetcher::new(
            dyn_transport,
            Arc::new(StaticHostResolver::default()),
        )
        .with_proxy(Arc::new(Capturing(transport, Arc::clone(&seen))), Some("proxy".into()));
        let mut config = sub();
        config.url = url.into();
        config.fetch_policy = FetchPolicy::Proxy("proxy".into());
        assert_eq!(fetcher.fetch(&config).await.unwrap().body, body);
        assert_eq!(
            seen.lock().unwrap().first().cloned(),
            Some(expected),
            "{url} should dial as Target::Ip"
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn text_html_header_allows_non_html_subscription_and_decodes_rfc5987_filename() {
    let transport = Arc::new(MockTransport::new());
    let yaml_body = "proxies:\n  - { name: 'HK 01', type: trojan, server: 198.51.100.1, port: 443, password: secret }\n";
    let server = mock_response(
        transport.clone(),
        "192.0.2.70:80",
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Disposition: attachment;filename*=UTF-8''%E5%AE%9D%E5%8F%AF%E6%A2%A6\r\nContent-Length: {}\r\n\r\n{yaml_body}",
            yaml_body.len()
        ),
    )
    .await;
    let fetcher = SubscriptionFetcher::new(transport, Arc::new(StaticHostResolver::default()));
    let mut config = sub();
    config.url = "http://192.0.2.70/sub".into();
    let resp = fetcher.fetch(&config).await.unwrap();
    assert_eq!(resp.profile_title.as_deref(), Some("宝可梦"));
    let cache = resp.parse(&config).unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert_eq!(cache.profile_title.as_deref(), Some("宝可梦"));
    server.await.unwrap();

    // Actual HTML body with text/html Content-Type must still be rejected.
    let transport = Arc::new(MockTransport::new());
    let html_body = "<!doctype html><html><body>Login required</body></html>";
    let server = mock_response(
        transport.clone(),
        "192.0.2.71:80",
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: {}\r\n\r\n{html_body}",
            html_body.len()
        ),
    )
    .await;
    let fetcher = SubscriptionFetcher::new(transport, Arc::new(StaticHostResolver::default()));
    let mut config = sub();
    config.url = "http://192.0.2.71/sub".into();
    let err = fetcher.fetch(&config).await.unwrap_err().to_string();
    assert!(err.contains("HTML is not a subscription"), "unexpected error: {err}");
    server.await.unwrap();
}

#[test]
fn vless_clash_yaml_and_uri_parsing() {
    let yaml = r#"
proxies:
  - { name: '🇸🇬 【亚洲】新加坡01丨Vless', type: vless, server: 54.255.153.17, port: 443, uuid: 0cba6bad-7533-4a49-a150-819f5880b098, udp: true, flow: xtls-rprx-vision, tls: true, skip-cert-verify: true, client-fingerprint: chrome, servername: www.shopify.com }
  - { name: '🇯🇵 Reality', type: vless, server: 52.195.164.215, port: 443, uuid: 0cba6bad-7533-4a49-a150-819f5880b098, tls: true, reality-opts: { public-key: abc } }
"#;
    let cache = parse_subscription(&sub(), yaml).unwrap();
    assert_eq!(cache.nodes.len(), 1);
    assert_eq!(cache.skipped.len(), 1);
    assert!(cache.skipped[0].reason.contains("reality"));
    let Outbound::Vless(v) = &cache.nodes[0].outbound else {
        panic!("expected vless outbound");
    };
    assert_eq!(v.uuid, "0cba6bad-7533-4a49-a150-819f5880b098");
    assert_eq!(v.flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(v.tls);
    assert!(v.skip_cert_verify);
    assert_eq!(v.sni.as_deref(), Some("www.shopify.com"));
    assert!(v.udp);

    let uri_sub = "vless://0cba6bad-7533-4a49-a150-819f5880b098@52.195.164.215:443?security=tls&sni=www.bing.com&flow=xtls-rprx-vision&allowInsecure=1#JP%20Vless\nvless://0cba6bad-7533-4a49-a150-819f5880b098@52.195.164.215:443?security=reality&pbk=abc#SkipReality";
    let uri_cache = parse_subscription(&sub(), uri_sub).unwrap();
    assert_eq!(uri_cache.nodes.len(), 1);
    assert_eq!(uri_cache.skipped.len(), 1);
    assert_eq!(uri_cache.nodes[0].region_code, "jp");
    let Outbound::Vless(u) = &uri_cache.nodes[0].outbound else {
        panic!("expected vless outbound");
    };
    assert_eq!(u.flow.as_deref(), Some("xtls-rprx-vision"));
    assert!(u.tls);
    assert!(u.skip_cert_verify);
    assert_eq!(u.sni.as_deref(), Some("www.bing.com"));
}
