use super::*;
use znet_stack::build_udp;
use EngineMode::*;
use RouteAction::*;

fn packet(dest: &str) -> Vec<u8> {
    build_udp(
        "10.0.0.1:1234".parse().unwrap(),
        dest.parse().unwrap(),
        b"mobile",
    )
    .unwrap()
}

#[test]
fn ordered_routes_and_fail_closed() {
    let mut c = L3Classifier {
        gateway_dns_addr: Some("10.0.0.2".parse().unwrap()),
        local_dns_addr: Some("10.0.0.2".parse().unwrap()),
        protected_cidrs: vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()],
        gateway_online: true,
        route_default_via_gateway: false,
    };
    let dns = packet("10.0.0.2:53");
    let lan = packet("10.0.0.2:443");
    let v6 = build_udp(
        "[::1]:88".parse().unwrap(),
        "[fd00::1]:53".parse().unwrap(),
        b"data",
    )
    .unwrap();
    assert_eq!(c.classify(Hybrid, &dns), GatewayDns);
    assert_eq!(c.classify(Hybrid, &lan), Gateway);
    assert_eq!(c.classify(Hybrid, &v6), Gateway);
    c.local_dns_addr = Some("198.18.0.1".parse().unwrap());
    assert_eq!(c.classify(Hybrid, &packet("198.18.0.1:53")), LocalDns);
    for dst in ["198.19.0.1:80", "1.1.1.1:53"] {
        let p = packet(dst);
        for mode in [ProxyOnly, Hybrid] {
            assert_eq!(c.classify(mode, &p), Proxy)
        }
        c.route_default_via_gateway = false;
        assert_eq!(c.classify(GatewayOnly, &p), DropFailClosed);
        c.route_default_via_gateway = true;
        assert_eq!(c.classify(GatewayOnly, &p), Gateway);
    }
    for p in [&lan, &dns, &v6] {
        assert_eq!(c.classify(ProxyOnly, p), DropFailClosed)
    }
    c.gateway_online = false;
    for p in [lan, dns, v6, packet("1.1.1.1:80")] {
        assert_eq!(c.classify(GatewayOnly, &p), DropFailClosed);
    }
    assert_eq!(c.classify(Hybrid, &packet("10.1.2.3:80")), DropFailClosed);
    assert_eq!(c.classify(Hybrid, &packet("10.0.0.2:53")), DropFailClosed);
}

#[test]
fn v6_extension_and_malformed_input() {
    let mut p = build_udp(
        "[::1]:100".parse().unwrap(),
        "[fd00::1]:53".parse().unwrap(),
        b"abcd",
    )
    .unwrap();
    let c = L3Classifier {
        local_dns_addr: Some("fd00::1".parse().unwrap()),
        ..Default::default()
    };
    p[6] = 0;
    p[5] += 8;
    p.splice(40..40, [6, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(c.classify(ProxyOnly, &p), LocalDns);
    for n in 0..p.len() {
        assert_eq!(c.classify(ProxyOnly, &p[..n]), DropFailClosed)
    }
    p[6] = 44;
    assert_eq!(c.classify(ProxyOnly, &p), DropFailClosed);
    let mut v4 = packet("1.1.1.1:22");
    v4[6] = 32;
    assert_eq!(c.classify(Hybrid, &v4), DropFailClosed);
}

#[test]
fn split_dns_with_real_cache() {
    use DnsDecision::*;
    let mut d = DnsDispatcher::new(EngineLimits::ios_hybrid().stack);
    d.internal_suffixes.push("home.test".into());
    d.bootstrap_hosts = vec!["wg.example".into(), "nas.home.test".into()];
    d.direct_hosts = vec!["wg.example".into(), "direct.example".into()];
    d.add_filter("filtered.example");
    for (host, expected) in [
        ("HOST.ET.NET.", ForwardGatewayDns),
        ("nas.home.test", ForwardGatewayDns),
        ("wg.example", BootstrapDirect),
        ("direct.example", DirectUpstream),
        ("filtered.example", DirectUpstream),
        ("notet.net", FakeIp),
    ] {
        let (decision, answer) = d
            .dispatch(&znet_stack::dns::build_a_query(7, host), 0)
            .unwrap();
        assert_eq!(decision, expected);
        if expected == FakeIp {
            let ip = answer.unwrap().fake_ip().unwrap();
            assert_eq!(d.cache().lookup_domain(ip.into()), Some(host));
        } else {
            assert!(answer.is_none())
        }
    }
    assert_eq!(d.cache().pool().capacity(), 1024);
    assert!(d.dispatch(&[], 0).is_err());
}

#[test]
fn lifecycle_limits_and_backpressure() {
    let make = |mode, limits| {
        ZnetEngine::new(
            mode,
            limits,
            Default::default(),
            std::sync::Arc::new(znet_transport::NoopPlatformNetwork),
        )
    };
    let a = make(GatewayOnly, EngineLimits::ios_gateway_only());
    assert!(a.tcp.is_none());
    assert_eq!(EngineLimits::desktop_default().relay_max_bytes, 64 << 20);
    assert_eq!(EngineLimits::android_default().max_dns_concurrency, 16);
    let mut e = make(ProxyOnly, EngineLimits::ios_proxy_only());
    assert!(e.tcp.is_some());
    assert!(e.engine_id() > a.engine_id());
    assert_eq!(e.bump_network_generation(), 1);
    assert_eq!(e.network_generation(), 1);
    assert_eq!(e.ingest_batch(&[]), Err(EngineError::NotRunning));
    e.start().unwrap();
    assert!(e.start().is_err());
    let p = packet("8.8.8.8:443");
    assert_eq!(
        e.ingest_batch(&[p.as_slice(); 33]),
        Err(EngineError::BatchTooLarge)
    );
    assert_eq!(
        e.ingest_batch(&[&vec![0; 65537]]),
        Err(EngineError::BatchTooLarge)
    );
    assert_eq!(e.ingest_batch(&[&p, &p, &[]]), Ok(2));
    assert_eq!(e.ingest_batch(&[&p]), Ok(1));
    assert_eq!(e.ingest_batch(&[&p]), Err(EngineError::Backpressure));
    assert_eq!(e.drain_outbound(1)[0].packet, p);
    assert_eq!(e.stop().len(), 2);
    assert_eq!(e.state(), EngineState::Stopped);
    assert!(e.stop().is_empty());
    assert!(e.start().is_err());
    assert!(e.ingest_batch(&[&p]).is_err());
}

#[cfg(feature = "gateway")]
#[test]
fn noise_loopback() {
    fn network(result: TunnResult<'_>) -> Vec<u8> {
        let TunnResult::WriteToNetwork(buf) = result else {
            panic!("expected UDP output: {result:?}")
        };
        buf.to_vec()
    }
    let a = StaticSecret::from([7; 32]);
    let b = StaticSecret::from([9; 32]);
    let ap = PublicKey::from(&a);
    let bp = PublicKey::from(&b);
    let psk = Some([11; 32]);
    let mut client =
        WireGuardTunnel::new(a, bp, psk, "127.0.0.1:51820".parse().unwrap(), None, 1).unwrap();
    let mut gateway =
        WireGuardTunnel::new(b, ap, psk, "127.0.0.1:1234".parse().unwrap(), None, 2).unwrap();
    let mut buf = [0; 2048];
    let request = packet("10.0.0.2:53");
    assert!(matches!(
        client.encapsulate_ip(&request, &mut []),
        TunnResult::Err(_)
    ));
    let init = network(client.encapsulate_ip(&request, &mut buf));
    let response = network(gateway.decapsulate_udp(&init, &mut buf));
    let ack = network(client.decapsulate_udp(&response, &mut buf));
    assert!(matches!(
        gateway.decapsulate_udp(&ack, &mut buf),
        TunnResult::Done
    ));
    let encrypted = network(client.decapsulate_udp(&[], &mut buf));
    assert_ne!(encrypted, request);
    assert!(
        matches!(gateway.decapsulate_udp(&encrypted,&mut buf),TunnResult::WriteToTunnelV4(p,_) if p==request)
    );
    let reply = build_udp(
        "10.0.0.2:53".parse().unwrap(),
        "10.0.0.1:1234".parse().unwrap(),
        b"gateway",
    )
    .unwrap();
    let encrypted = network(gateway.encapsulate_ip(&reply, &mut buf));
    assert_ne!(encrypted, reply);
    assert!(
        matches!(client.decapsulate_udp(&encrypted,&mut buf),TunnResult::WriteToTunnelV4(p,_) if p==reply)
    );
    assert_eq!(client.stats().rx_bytes, reply.len());
    assert_eq!(gateway.stats().rx_bytes, request.len());
    assert!(client.stats().handshake_age.is_some());
    let next = "[::1]:5000".parse().unwrap();
    client.update_endpoint(next);
    assert_eq!(client.endpoint(), next);
    assert!(matches!(client.update_timers(&mut buf), TunnResult::Done));
}

#[test]
fn disconnect_drops_queued_lan_and_releases_pool_bytes() {
    let lan = packet("10.0.0.2:80");
    let public = packet("1.1.1.1:80");
    let limits = EngineLimits {
        packet_pool_bytes: lan.len(),
        ..EngineLimits::ios_hybrid()
    };
    let classifier = L3Classifier {
        gateway_online: true,
        protected_cidrs: vec!["10.0.0.0/8".parse().unwrap()],
        ..Default::default()
    };
    let mut engine = ZnetEngine::new(
        Hybrid,
        limits,
        classifier,
        std::sync::Arc::new(znet_transport::NoopPlatformNetwork),
    );
    engine.start().unwrap();
    assert_eq!(engine.ingest_batch(&[&lan]), Ok(1));
    assert_eq!(
        engine.ingest_batch(&[&public]),
        Err(EngineError::Backpressure)
    );
    engine.classifier.gateway_online = false;
    assert!(engine.drain_outbound(1).is_empty());
    assert_eq!(engine.ingest_batch(&[&public]), Ok(1));
    assert_eq!(engine.drain_outbound(1)[0].action, Proxy);
}
