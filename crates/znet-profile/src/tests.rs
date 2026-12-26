use super::*;
use sha2::{Digest, Sha256};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn hybrid() -> MobileProfile {
    let mut p = MobileProfile::new(42, EngineMode::Hybrid);
    p.gateway = Some(Gateway {
        client_ipv4: None,
        client_ipv6: None,
        management: None,
        endpoint: "gw.example:51820".into(),
        private_key_ref: "keychain:mobile".into(),
        peer_public_key_ref: "keychain:peer".into(),
        preshared_key_ref: None,
        dns_addr: "10.0.0.1".parse().unwrap(),
        allowed_cidrs: vec![net("192.168.1.0/24")],
        home_cidrs: vec![net("192.168.1.0/24")],
        easytier_cidrs: vec![net("100.64.0.0/16")],
        wireguard_cidrs: vec![net("10.0.0.0/24")],
    });
    p.outbounds.push(MobileOutbound {
        name: "proxy".into(),
        protocol: "socks5".into(),
        endpoint: "proxy.example:1080".into(),
        credential_ref: Some("keychain:proxy".into()),
    });
    p
}

#[test]
fn aggregates_before_enforcing_each_limit() {
    let nets = [
        "192.0.2.1/25",
        "192.0.2.128/25",
        "192.0.2.1/25",
        "192.0.2.5/32",
        "fd00::/65",
        "fd00:0:0:0:8000::/65",
        "fd00::5/128",
    ]
    .map(net);
    let out = normalize_excluded_cidrs(&nets, 1, 1).unwrap();
    assert_eq!(out.len(), 2);
    assert!(out.contains(&net("192.0.2.0/24")));
    assert!(out.contains(&net("fd00::/64")));
    assert!(normalize_excluded_cidrs(&nets, 1, 0)
        .unwrap_err()
        .contains("IPv6"));
    let mut p = hybrid();
    p.excluded_cidrs = (0..129).map(|i| net(&format!("172.16.{i}.1/32"))).collect();
    assert!(compile_profile(p.clone(), None)
        .unwrap_err()
        .contains("IPv4"));
    p.excluded_cidrs.pop();
    compile_profile(p, None).unwrap();
}

#[test]
fn conflicts_and_exclusions() {
    let mut p = hybrid();
    assert!(detect_conflicts(&p, None).conflicts.is_empty());
    let wifi = Some(net("192.168.1.32/27"));
    let report = detect_conflicts(&p, wifi);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.conflicts[0].right.0, NetworkKind::PhysicalWifi);
    assert!(compile_profile(p.clone(), wifi).is_err());
    let g = p.gateway.as_mut().unwrap();
    g.home_cidrs.extend([
        net("100.64.0.0/24"),
        net("10.0.0.0/25"),
        net("198.19.0.0/16"),
    ]);
    assert_eq!(detect_conflicts(&p, None).conflicts.len(), 3);
    let mut p = hybrid();
    p.excluded_cidrs.push(net("192.168.0.0/16"));
    assert!(compile_profile(p, None).is_err());
}

#[test]
fn even_disabled_process_rules_need_confirmation() {
    let mut p = hybrid();
    p.scenes.push(SceneRuleGroup {
        id: "work".into(),
        name: "work".into(),
        outbound: "proxy".into(),
        enabled: false,
        rules: vec!["PROCESS-NAME,Browser".into()],
        fake_ip_filter: vec![],
    });
    for enabled in [false, true] {
        p.scenes[0].enabled = enabled;
        assert!(compile_profile(p.clone(), None)
            .unwrap_err()
            .contains("confirmation"));
    }
    p.process_compatibility_confirmed = true;
    assert_eq!(compile_profile(p.clone(), None).unwrap().profile(), &p);
}

#[test]
fn generation_integrity_and_schema() {
    let mut p = hybrid();
    let compiled = compile_profile(p.clone(), None).unwrap();
    assert_eq!(compiled.filename(), "generation-42.bin");
    let data = encode_generation(&compiled).unwrap();
    assert_eq!(decode_and_verify_generation(&data).unwrap(), compiled);
    assert_eq!(
        compiled.digest_hex(),
        hex::encode(Sha256::digest(&data[32..]))
    );
    for i in [0, 32, data.len() - 1] {
        let mut corrupt = data.clone();
        corrupt[i] ^= 1;
        assert!(decode_and_verify_generation(&corrupt).is_err());
    }
    assert!(decode_and_verify_generation(&data[..30]).is_err());
    p.schema_version += 1;
    let payload = serde_json::to_vec(&p).unwrap();
    let mut invalid = Sha256::digest(&payload).to_vec();
    invalid.extend(payload);
    assert!(decode_and_verify_generation(&invalid)
        .unwrap_err()
        .contains("schema"));
}

#[test]
fn rejects_inline_credentials() {
    let mut json = serde_json::to_value(hybrid()).unwrap();
    json["gateway"]["private_key"] = "secret".into();
    assert!(serde_json::from_value::<MobileProfile>(json).is_err());
    let mut p = hybrid();
    p.outbounds[0].endpoint = "user:password@host:123".into();
    assert!(compile_profile(p, None).is_err());
    let mut p = hybrid();
    p.gateway.as_mut().unwrap().private_key_ref = "a".repeat(64);
    assert!(compile_profile(p, None).is_err());
}

#[test]
fn generation_installs_protected_routes_and_bootstrap_names() {
    use znet_engine::{DnsDecision, EngineLimits};
    let mut p = hybrid();
    p.internal_dns_suffixes.push("home.arpa".into());
    let generation = compile_profile(p, None).unwrap();
    let classifier = generation.classifier(None);
    assert!(!classifier.gateway_online);
    assert!(classifier.protected_cidrs.contains(&net("100.64.0.0/16")));
    let dns = generation.dns_dispatcher(EngineLimits::ios_hybrid());
    assert_eq!(dns.decide("nas.home.arpa"), DnsDecision::ForwardGatewayDns);
    for host in ["gw.example", "proxy.example"] {
        assert_eq!(dns.decide(host), DnsDecision::BootstrapDirect);
    }
}

#[test]
fn management_requires_an_assigned_client_and_routed_gateway() {
    let mut p = hybrid();
    p.gateway.as_mut().unwrap().management = Some(Management {
        network_name: "test".into(),
        gateway: ManagementPeer {
            peer_id: "home".into(),
            vip: "10.0.0.1".parse().unwrap(),
            control_port: 10797,
        },
        peers: vec![],
    });
    assert!(validate_profile(&p, None).is_err());
    p.gateway.as_mut().unwrap().client_ipv4 = Some("10.0.0.2".parse().unwrap());
    assert!(validate_profile(&p, None).is_ok());
    p.gateway
        .as_mut()
        .unwrap()
        .management
        .as_mut()
        .unwrap()
        .gateway
        .vip = "192.168.1.1".parse().unwrap();
    assert!(validate_profile(&p, None).is_err());
}
