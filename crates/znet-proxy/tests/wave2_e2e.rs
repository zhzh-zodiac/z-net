//! Wave 2 场景集成测试。
//!
//! 把 `znet-stack` 的 fake-ip DNS、`znet-proxy` 的规则引擎、出口准入与
//! HTTP CONNECT 认证串起来，验证真实使用链路而不是各模块孤立行为：
//!
//! ```text
//! 内网域名 → fake-ip（198.18.0.0/15）→ 反查域名
//!   → 命中「公司内网」规则组 → docker-atrust
//!   → 共享出口按对端虚拟 IP + 凭据准入
//! ```
//!
//! 另有两条基于 `MockTransport` 的端到端用例：
//! - 出口 ACL 在协议握手前丢弃未准入对端；
//! - HTTP CONNECT 缺少 / 携带凭据分别得到 407 与隧道打通。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use znet_core::{Endpoint, NetError, SceneRuleGroup, Target};
use znet_proxy::exit::{ExitAcl, ExitDispatcher, ExitRoute};
use znet_proxy::http::{HttpConnectClient, HttpConnectServer, ProxyAuth};
use znet_proxy::rules::{MatchContext, RuleEngine, RuleTable};
use znet_stack::dns::{build_a_query, DnsDecision, FakeIpDns};
use znet_transport::{MockTransport, StreamAcceptor, Transport};

fn company_group(enabled: bool) -> SceneRuleGroup {
    let mut group = SceneRuleGroup::new("company-vpn", "公司内网", "docker-atrust");
    group.enabled = enabled;
    group.rules = vec!["DOMAIN-SUFFIX,corp.example".into()];
    group.fake_ip_filter = vec!["+corp.internal".into()];
    group
}

#[test]
fn fake_ip_reverse_lookup_drives_scene_routing() {
    let mut dns = FakeIpDns::new();
    let packet = build_a_query(1, "vpn.corp.example");
    let decision = dns.handle_query(&packet, 0).unwrap();
    let ip = decision.fake_ip().expect("内网域名应分配假 IP");
    assert_eq!(ip.octets()[0..2], [198, 18]);

    // 数据面从假 IP 反查出域名，再交给规则引擎。
    let host = dns
        .lookup_domain(IpAddr::V4(ip))
        .expect("假 IP 必须能反查")
        .to_string();
    assert_eq!(host, "vpn.corp.example");

    let engine =
        RuleEngine::new(RuleTable::compile(&[company_group(true)], Some("direct".into())).unwrap());
    let route = engine.evaluate(&MatchContext::domain(&host)).unwrap();
    assert_eq!(route.outbound, "docker-atrust");
    assert_eq!(route.group_id.as_deref(), Some("company-vpn"));

    // 共享出去的 docker-atrust 只允许指定对端 + 凭据。
    let acl = ExitAcl::loopback_only()
        .with_peers(["10.144.0.7"])
        .unwrap()
        .with_credential("phone", "s3cret");
    assert!(acl
        .check_peer(&Target::Ip("10.144.0.7:1080".parse().unwrap()))
        .is_ok());
    assert!(acl
        .check_peer(&Target::Ip("10.144.0.99:1080".parse().unwrap()))
        .is_err());
    assert!(matches!(
        acl.socks5_auth(),
        znet_proxy::Auth::UsernamePassword { .. }
    ));
}

#[test]
fn disabled_group_falls_through_and_enabled_group_contributes_fake_ip_filter() {
    let engine = RuleEngine::new(
        RuleTable::compile(
            &[company_group(false), {
                let mut global = SceneRuleGroup::new("global", "常规出海", "anytls");
                global.enabled = true;
                global.rules = vec!["DOMAIN-SUFFIX,example".into()];
                global
            }],
            Some("direct".into()),
        )
        .unwrap(),
    );

    // 关闭的组不参与匹配，继续落到后面的组。
    assert_eq!(
        engine
            .evaluate(&MatchContext::domain("vpn.corp.example"))
            .unwrap()
            .outbound,
        "anytls"
    );
    // 关闭组的 fake-ip-filter 不应进入白名单。
    assert!(engine.active_fake_ip_filter().is_empty());

    let mut dns = FakeIpDns::new();
    assert!(dns
        .handle_query(&build_a_query(2, "vpn.corp.internal"), 0)
        .unwrap()
        .fake_ip()
        .is_some());

    // 打开组后，组级白名单注入 DNS：内部认证域名改为真实解析。
    let mut reloaded = company_group(true);
    reloaded.rules = vec!["DOMAIN-SUFFIX,corp.example".into()];
    engine.reload(&[reloaded], Some("direct".into())).unwrap();
    for pattern in engine.active_fake_ip_filter() {
        dns.filter_mut().push(&pattern);
    }
    assert_eq!(
        dns.handle_query(&build_a_query(3, "vpn.corp.internal"), 0)
            .unwrap(),
        DnsDecision::Bypass
    );
}

#[test]
fn toggling_scene_reroutes_outstanding_fake_ip_leases_until_expiry() {
    let mut dns = FakeIpDns::new();
    let ip = dns
        .handle_query(&build_a_query(1, "vpn.corp.example"), 0)
        .unwrap()
        .fake_ip()
        .unwrap();

    let engine =
        RuleEngine::new(RuleTable::compile(&[company_group(true)], Some("direct".into())).unwrap());
    let host = dns.lookup_domain(IpAddr::V4(ip)).unwrap();
    assert_eq!(
        engine.evaluate(&MatchContext::domain(host)).unwrap().outbound,
        "docker-atrust"
    );

    // 已发给客户端的地址在租约内仍能反查，选路必须立即应用新规则。
    engine
        .reload(&[company_group(false)], Some("direct".into()))
        .unwrap();
    assert_eq!(dns.clear_cache(), 1);
    assert!(dns.lookup_ip("vpn.corp.example", 0).is_none());
    let expiry = i64::from(dns.ttl_secs()) * 1000;
    dns.purge_expired(expiry - 1);
    let host = dns.lookup_domain(IpAddr::V4(ip)).unwrap();
    assert_eq!(host, "vpn.corp.example");
    assert_eq!(
        engine.evaluate(&MatchContext::domain(host)).unwrap().outbound,
        "direct"
    );
    dns.purge_expired(expiry);
    assert!(dns.lookup_domain(IpAddr::V4(ip)).is_none());
}

#[test]
fn renewed_fake_ip_reroutes_across_scene_changes_without_clearing_pool() {
    let mut dns = FakeIpDns::new();
    let name = "vpn.corp.example";
    let query = build_a_query(1, name);
    let ip = dns.handle_query(&query, 0).unwrap().fake_ip().unwrap();
    let engine =
        RuleEngine::new(RuleTable::compile(&[company_group(true)], Some("direct".into())).unwrap());
    let outbound = |dns: &mut FakeIpDns| {
        let host = dns.lookup_domain_touch(IpAddr::V4(ip)).unwrap();
        assert_eq!(host, name);
        engine
            .evaluate(&MatchContext::domain(host))
            .unwrap()
            .outbound
    };
    assert_eq!(outbound(&mut dns), "docker-atrust");

    let after_ttl = i64::from(dns.ttl_secs()) * 1000 + 1;
    assert_eq!(dns.lookup_ip(name, after_ttl), None);
    assert_eq!(
        dns.handle_query(&query, after_ttl).unwrap().fake_ip(),
        Some(ip)
    );
    assert_eq!(dns.pool().len(), 1);

    // 只热更新规则，已发给客户端的地址应立即按当前场景选路。
    for (enabled, expected) in [(false, "direct"), (true, "docker-atrust")] {
        engine
            .reload(&[company_group(enabled)], Some("direct".into()))
            .unwrap();
        assert_eq!(dns.lookup_ip(name, after_ttl), Some(ip));
        assert_eq!(outbound(&mut dns), expected);
    }
}

fn expect_connect_error(result: Result<Box<dyn znet_transport::StreamConn>, NetError>) -> NetError {
    match result {
        Ok(_) => panic!("expected the request to fail"),
        Err(err) => err,
    }
}

async fn spawn_tcp_echo(transport: &MockTransport, addr: SocketAddr) {
    let mut acceptor = transport
        .listen(Endpoint::direct(addr))
        .await
        .expect("bind echo");
    tokio::spawn(async move {
        while let Ok((mut conn, _peer)) = acceptor.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
}

fn split_net() -> (MockTransport, Arc<dyn Transport>) {
    let server = MockTransport::new();
    let client = MockTransport::with_net(server.net());
    (client, Arc::new(server))
}

#[tokio::test]
async fn exit_acl_drops_unlisted_peers_before_any_handshake() {
    let (client_transport, server_transport) = split_net();
    let addr: SocketAddr = "127.0.0.1:21080".parse().unwrap();

    let mut dispatcher = ExitDispatcher::new(server_transport);
    dispatcher
        .register(ExitRoute::socks5(Endpoint::direct(addr)).with_acl(ExitAcl::deny_all()))
        .unwrap();
    let dispatcher = Arc::new(dispatcher);
    let _handles = dispatcher.spawn_all().await.expect("spawn exit");

    let mut conn = client_transport.dial_addr(addr).await.expect("mock dial");
    // 未准入：服务端直接丢弃连接，读侧只能看到 EOF / 错误。
    let mut buf = [0u8; 2];
    let result = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf)).await;
    match result {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
        Ok(Ok(n)) => panic!("unlisted peer should not get a SOCKS5 greeting, read {n} bytes"),
    }
}

#[tokio::test]
async fn exit_acl_admits_listed_peer_with_credentials() {
    let (client_transport, server_transport) = split_net();
    let addr: SocketAddr = "127.0.0.1:21081".parse().unwrap();

    let mut dispatcher = ExitDispatcher::new(server_transport);
    dispatcher
        .register(
            ExitRoute::socks5(Endpoint::direct(addr))
                .with_acl(ExitAcl::allow_any().with_credential("phone", "s3cret")),
        )
        .unwrap();
    let dispatcher = Arc::new(dispatcher);
    let _handles = dispatcher.spawn_all().await.expect("spawn exit");

    let mut conn = client_transport.dial_addr(addr).await.expect("mock dial");
    // 只提供用户名密码方法，服务端应选 0x02。
    conn.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut method = [0u8; 2];
    conn.read(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);

    // 错误密码应被拒。
    conn.write_all(&[
        0x01, 0x05, b'p', b'h', b'o', b'n', b'e', 0x03, b'b', b'a', b'd',
    ])
    .await
    .unwrap();
    let mut auth = [0u8; 2];
    conn.read(&mut auth).await.unwrap();
    assert_eq!(auth, [0x01, 0x01]);
}

#[tokio::test]
async fn http_connect_requires_credentials_and_then_tunnels() {
    let (client_transport, server_transport) = split_net();
    let proxy_addr: SocketAddr = "127.0.0.1:21082".parse().unwrap();
    let echo_addr: SocketAddr = "127.0.0.1:21083".parse().unwrap();
    spawn_tcp_echo(&client_transport, echo_addr).await;

    let acceptor = server_transport
        .listen(Endpoint::direct(proxy_addr))
        .await
        .expect("bind http exit");
    let server = Arc::new(
        HttpConnectServer::new(server_transport).with_auth(Some(ProxyAuth::new("peer", "s3cret"))),
    );
    tokio::spawn(async move {
        let _ = server.serve(acceptor).await;
    });

    // 不带凭据：必须被 407 拒绝。
    let anonymous = HttpConnectClient::new(
        Arc::new(client_transport.clone()),
        Endpoint::direct(proxy_addr),
        None,
    );
    let err = expect_connect_error(anonymous.connect(&Target::Ip(echo_addr)).await);
    assert!(matches!(err, NetError::Auth(_)), "unexpected error: {err}");

    // 带正确凭据：CONNECT 成功并回显。
    let authenticated = HttpConnectClient::new(
        Arc::new(client_transport),
        Endpoint::direct(proxy_addr),
        Some(ProxyAuth::new("peer", "s3cret")),
    );
    let mut tunnel = tokio::time::timeout(
        Duration::from_secs(5),
        authenticated.connect(&Target::Ip(echo_addr)),
    )
    .await
    .expect("connect timeout")
    .expect("authenticated connect");

    tunnel.write_all(b"through-auth").await.unwrap();
    let mut buf = [0u8; 12];
    let mut filled = 0;
    while filled < buf.len() {
        let n = tunnel.read(&mut buf[filled..]).await.unwrap();
        assert_ne!(n, 0);
        filled += n;
    }
    assert_eq!(&buf, b"through-auth");
}
