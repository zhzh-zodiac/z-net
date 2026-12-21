use super::line::DirectDiagnostics;
use super::*;
use crate::conns::{ConnectionRegistry, RecordingDnsPurge};
use crate::dns_resolver::{dns_a_answer, dns_a_query};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_proxy::urltest::UrlTest;
use znet_proxy::{Auth, Socks5Server};
use znet_stack::{build_udp, parse_udp, UdpKey};
use znet_transport::{
    BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, MockTransport, StreamAcceptor, Transport,
};

pub(super) struct HangingDialTransport {
    pub(super) inner: MockTransport,
    pub(super) slow: SocketAddr,
    pub(super) entered: Arc<tokio::sync::Notify>,
}

impl Transport for HangingDialTransport {
    fn name(&self) -> &str {
        "hanging-dial"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            if dst.as_socket_addr() == Some(self.slow) {
                self.entered.notify_one();
                std::future::pending().await
            } else {
                self.inner.dial(dst).await
            }
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        self.inner.listen(local)
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
        self.inner.bind_udp(local)
    }
}

#[tokio::test]
async fn direct_dial_records_physical_exit_and_classifies_socket_timeout() {
    let registry = Arc::new(crate::diagnostics::DiagnosticsAggregator::default());
    let slow = "192.0.2.1:80".parse().unwrap();
    let transport = Arc::new(HangingDialTransport {
        inner: MockTransport::new(),
        slow,
        entered: Arc::new(tokio::sync::Notify::new()),
    });
    let mut router = LineRouter::new();
    router.insert("direct-test", Line::direct(transport));
    let diagnostics = DirectDiagnostics {
        observer: registry.observer(),
        physical: Arc::from("en8"),
        deadline: tokio::time::Instant::now() + Duration::from_millis(20),
    };
    let result = router
        .dial_observed(Some("direct-test"), &Target::Ip(slow), Some(&diagnostics))
        .await;
    assert!(matches!(result, Err(NetError::Timeout(_))));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let details = registry.details(None, None);
            if let Some(exit) = details.direct_exits.first() {
                assert_eq!(exit.interface, "en8");
                assert_eq!(exit.last_line, "direct-test");
                assert_eq!(exit.last_ten_minutes.timeouts, 1);
                assert_eq!(exit.last_ten_minutes.connected, 0);
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn select_switches_and_falls_back_to_first_registered_member() {
    let transport = transport();
    let mut router = LineRouter::new();
    router.insert("a", Line::direct(transport.clone()));
    router.insert("b", Line::direct(transport));
    router.insert_select(
        "select",
        vec!["gone".into(), "a".into(), "b".into()],
        "gone",
    );
    assert_eq!(router.resolve_node("select").as_deref(), Some("a"));
    assert_eq!(router.kind_of("select"), Some("select"));
    assert!(router.contains("select"));
    assert_eq!(router.len(), 3);
    assert!(router.names().contains(&"select".to_owned()));
    let clone = router.clone();
    router.select_member("select", "b").unwrap();
    assert_eq!(clone.resolve_node("select").as_deref(), Some("b"));
    assert!(router.select_member("select", "missing").is_err());
    assert!(router.select_member("missing", "a").is_err());
    assert_eq!(router.resolve_node("select").as_deref(), Some("b"));
    router.insert_select("empty", vec![], "missing");
    assert_eq!(router.resolve_node("empty"), None);
}

#[tokio::test]
async fn udp_dial_plan_resolves_direct_proxy_and_groups() {
    use znet_proxy::urltest::{Prober, UrlTestConfig};

    struct PreferProxy;
    impl Prober for PreferProxy {
        fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
            Box::pin(async move { Ok(Duration::from_millis(if node == "proxy" { 1 } else { 2 })) })
        }
    }

    let transport = transport();
    let mut router = LineRouter::new();
    router.insert("direct", Line::direct(Arc::clone(&transport)));
    router.insert(
        "proxy",
        Line::socks5(Arc::clone(&transport), Endpoint::loopback(1080)),
    );
    let nodes = vec!["direct".into(), "proxy".into()];
    let test = Arc::new(UrlTest::new(
        nodes.clone(),
        Arc::new(PreferProxy),
        UrlTestConfig::default(),
    ));
    router.insert_urltest("auto", nodes.clone(), Arc::clone(&test));
    router.insert_select("manual", nodes, "direct");
    router.set_default("auto");

    for name in ["direct", "auto", "manual"] {
        assert!(matches!(
            router.plan_udp_dial(Some(name)),
            Ok(UdpDialPlan::Direct { requested_name, transport: selected })
                if requested_name == name && Arc::ptr_eq(&selected, &transport)
        ));
    }
    test.run_once().await;
    router.select_member("manual", "proxy").unwrap();
    for name in ["proxy", "auto", "manual"] {
        assert!(matches!(
            router.plan_udp_dial(Some(name)),
            Ok(UdpDialPlan::Routed { requested_name }) if requested_name == name
        ));
    }
    assert!(matches!(
        router.plan_udp_dial(None),
        Ok(UdpDialPlan::Routed { requested_name }) if requested_name == "auto"
    ));
    assert!(matches!(
        router.plan_udp_dial(Some("missing")),
        Err(NetError::Config(_))
    ));
}

/// 测速组的首选节点建连失败时，必须换下一个成员并回报失败。
#[tokio::test]
async fn urltest_dial_fails_over_to_the_next_member() {
    use std::time::Duration as StdDuration;
    use znet_proxy::urltest::{Prober, UrlTest, UrlTestConfig};

    struct FixedProber;
    impl Prober for FixedProber {
        fn probe<'a>(&'a self, _node: &'a str) -> BoxFuture<'a, NetResult<StdDuration>> {
            Box::pin(async { Ok(StdDuration::from_millis(10)) })
        }
    }

    let transport = transport();
    // `broken` 指向一个没有监听者的地址：拨号必然失败。
    let broken_addr: SocketAddr = "9.9.9.9:1080".parse().unwrap();
    let good_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
    spawn_echo(&transport, good_addr).await;

    let mut router = LineRouter::new();
    router.insert(
        "broken",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(broken_addr)),
    );
    router.insert("good", Line::direct(Arc::clone(&transport)));

    let test = Arc::new(UrlTest::new(
        vec!["broken".into(), "good".into()],
        Arc::new(FixedProber),
        UrlTestConfig {
            interval: StdDuration::from_secs(300),
            timeout: StdDuration::from_secs(1),
            max_failures: 1,
        },
    ));
    router.insert_urltest(
        "auto",
        vec!["broken".into(), "good".into()],
        Arc::clone(&test),
    );
    router.set_default("auto");

    // 候选顺序：首选（缓存为空时是组内第一条）+ 其余成员。
    let candidates = router.urltest_candidates(router.urltest("auto").unwrap());
    assert_eq!(candidates, vec!["broken".to_string(), "good".to_string()]);

    let outcome = router
        .dial(Some("auto"), &Target::Ip("1.2.3.4:443".parse().unwrap()))
        .await;
    let (name, _conn) = outcome.expect("dial must fail over to the healthy member");
    assert_eq!(name, "auto", "the logical line stays the group name");
    assert!(
        !test.is_available("broken"),
        "the failed node must be reported to the urltest group"
    );
}

/// 组内全部成员失败时返回最后一次错误，而不是 panic / 静默切默认线路。
#[tokio::test]
async fn urltest_dial_reports_the_last_error_when_every_member_fails() {
    use std::time::Duration as StdDuration;
    use znet_proxy::urltest::{Prober, UrlTest, UrlTestConfig};

    struct FailingProber;
    impl Prober for FailingProber {
        fn probe<'a>(&'a self, _node: &'a str) -> BoxFuture<'a, NetResult<StdDuration>> {
            Box::pin(async { Err(NetError::Protocol("unreachable".into())) })
        }
    }

    let transport = transport();
    let mut router = LineRouter::new();
    for name in ["dead-a", "dead-b"] {
        router.insert(
            name,
            Line::socks5(
                Arc::clone(&transport),
                Endpoint::direct("9.9.9.9:1080".parse::<SocketAddr>().unwrap()),
            ),
        );
    }
    let test = Arc::new(UrlTest::new(
        vec!["dead-a".into(), "dead-b".into()],
        Arc::new(FailingProber),
        UrlTestConfig {
            interval: StdDuration::from_secs(300),
            timeout: StdDuration::from_secs(1),
            max_failures: 1,
        },
    ));
    router.insert_urltest("auto", vec!["dead-a".into(), "dead-b".into()], test);

    let result = router
        .dial(Some("auto"), &Target::Ip("1.2.3.4:443".parse().unwrap()))
        .await;
    let err = match result {
        Ok(_) => panic!("all members are unreachable, dial must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(err, NetError::Io(_) | NetError::Protocol(_)),
        "expected the underlying dial error, got {err:?}"
    );
}

#[test]
fn builds_rfc1035_a_query() {
    let query = dns_a_query("www.baidu.com").unwrap();
    assert_eq!(&query[2..12], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&query[12..], b"\x03www\x05baidu\x03com\x00\x00\x01\x00\x01");
    assert!(dns_a_query("bad..name").is_err());
}

#[test]
fn parses_compressed_dns_a_answer() {
    let mut response = dns_a_query("www.baidu.com").unwrap();
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    response.extend_from_slice(&[
        0xc0, 0x0c, // compressed answer name
        0, 1, 0, 1, // A, IN
        0, 0, 0, 30, // TTL
        0, 4, 220, 181, 38, 150,
    ]);
    assert_eq!(
        dns_a_answer(&response).unwrap().0,
        Ipv4Addr::new(220, 181, 38, 150)
    );
    assert!(dns_a_answer(&response[..response.len() - 1]).is_err());
}

#[test]
fn skips_cname_before_a_answer() {
    let mut response = dns_a_query("www.baidu.com").unwrap();
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 2;
    response.extend_from_slice(&[
        0xc0, 0x0c, // compressed owner name
        0, 5, 0, 1, // CNAME, IN
        0, 0, 0, 30, // TTL
        0, 2, 0xc0, 0x10, // baidu.com
        0xc0, 0x10, // compressed CNAME target
        0, 1, 0, 1, // A, IN
        0, 0, 0, 30, // TTL
        0, 4, 1, 2, 3, 4,
    ]);
    assert_eq!(
        dns_a_answer(&response).unwrap().0,
        Ipv4Addr::new(1, 2, 3, 4)
    );
}

pub(super) fn transport() -> Arc<dyn Transport> {
    Arc::new(MockTransport::new())
}

pub(super) fn registry() -> (Arc<ConnectionRegistry>, Arc<RecordingDnsPurge>) {
    let purge = Arc::new(RecordingDnsPurge::default());
    (
        Arc::new(ConnectionRegistry::with_purge(purge.clone())),
        purge,
    )
}

pub(super) async fn spawn_echo(transport: &Arc<dyn Transport>, addr: SocketAddr) {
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

pub(super) async fn spawn_socks5(transport: &Arc<dyn Transport>, addr: SocketAddr) {
    let acceptor = transport
        .listen(Endpoint::direct(addr))
        .await
        .expect("bind socks5");
    let transport = Arc::clone(transport);
    tokio::spawn(async move {
        let server = Arc::new(Socks5Server::new(transport, Auth::None));
        let _ = server.serve(acceptor).await;
    });
}

#[tokio::test]
async fn router_dials_direct_and_socks5_lines() {
    let transport = transport();
    let echo_addr: SocketAddr = "1.1.1.1:9000".parse().unwrap();
    spawn_echo(&transport, echo_addr).await;
    let socks_addr: SocketAddr = "1.1.1.1:1080".parse().unwrap();
    spawn_socks5(&transport, socks_addr).await;

    let mut router = LineRouter::new();
    router.insert("direct", Line::direct(Arc::clone(&transport)));
    router.insert(
        "atrust",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(socks_addr)),
    );
    router.insert(
        "clash",
        Line::http(Arc::clone(&transport), Endpoint::direct(socks_addr)),
    );
    router.set_default("direct");
    assert_eq!(router.names(), vec!["atrust", "clash", "direct"]);
    assert_eq!(router.kind_of("atrust"), Some("socks5"));
    assert!(router.contains("clash"));

    let target = Target::Ip(echo_addr);
    let (name, mut conn) = router.dial(None, &target).await.unwrap();
    assert_eq!(name, "direct");
    conn.write_all(b"direct").await.unwrap();
    let mut buf = [0u8; 16];
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"direct");

    let (name, mut conn) = router.dial(Some("atrust"), &target).await.unwrap();
    assert_eq!(name, "atrust");
    conn.write_all(b"via atrust").await.unwrap();
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"via atrust");

    // 域名目标只能交给代理线路：直连必须显式报错而不是悄悄丢掉域名。
    let domain = Target::domain("internal.corp.example", 443).unwrap();
    let err = match router.dial(Some("direct"), &domain).await {
        Ok(_) => panic!("direct line must reject domain targets"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("cannot dial domain"));
    // 未知线路同样是可判定错误
    assert!(router.dial(Some("nope"), &target).await.is_err());
    assert!(LineRouter::new().dial(None, &target).await.is_err());
}

#[tokio::test]
async fn udp_relay_round_trips_through_nat() {
    let transport = transport();
    let echo_addr: SocketAddr = "1.2.3.4:53".parse().unwrap();
    spawn_udp_echo(&transport, echo_addr).await;

    let mut relay = UdpRelay::new(Arc::clone(&transport));
    let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
    let datagram = parse_udp(&build_udp(client, echo_addr, b"dns query").unwrap()).unwrap();
    assert_eq!(relay.outbound(&datagram, 1).await.unwrap(), 9);
    assert_eq!(relay.sessions(), 1);

    let key = UdpKey::new(client, echo_addr);
    let packet = relay.inbound(key, 2).await.unwrap();
    let parsed = parse_udp(&packet).unwrap();
    assert_eq!(parsed.payload, b"dns query");
    assert_eq!(parsed.src, echo_addr);
    assert_eq!(parsed.dst, client);
    assert_eq!(relay.stats(), (1, 1));
    assert!(relay.local_endpoint(&key).is_some());

    // 空闲回收：超过默认 120s 的会话必须被清掉。
    assert_eq!(relay.purge_idle(200_000), 1);
    assert_eq!(relay.sessions(), 0);
    assert!(relay.inbound(key, 200_001).await.is_err());
}

async fn spawn_udp_echo(transport: &Arc<dyn Transport>, addr: SocketAddr) {
    let mut socket = transport
        .bind_udp(Endpoint::direct(addr))
        .await
        .expect("bind udp echo");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((0, _)) | Err(_) => return,
                Ok((n, from)) => {
                    if socket.send_to(&buf[..n], from).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
}
