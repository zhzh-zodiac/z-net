use super::super::{tests::transport, LineRouter};
use super::*;
use znet_core::Outbound;
use znet_transport::{MockTransport, StreamAcceptor};

#[tokio::test]
async fn shutdown_closes_the_udp_stream_after_cancellation() {
    let transport = MockTransport::new();
    let addr = "192.0.2.1:8443".parse().unwrap();
    let mut listener = transport.listen_addr(addr).await.unwrap();
    let cancellation = Cancellation::new();
    let mut conn = UdpStreamConn {
        inner: transport.dial_addr(addr).await.unwrap(),
        cancellation: cancellation.clone(),
    };
    let (mut peer, _) = listener.accept().await.unwrap();

    cancellation.cancel();
    conn.shutdown().await.unwrap();
    let mut buf = [0; 1];
    tokio::select! {
        biased;
        result = peer.read(&mut buf) => assert_eq!(result.unwrap(), 0),
        _ = std::future::ready(()) => panic!("underlying stream is still open"),
    }
}

#[tokio::test]
async fn cancelling_tls_udp_dials_closes_the_pending_tcp_connection() {
    use tokio::io::AsyncReadExt;

    // Measure cancellation after ClientHello independently of cold OS trust-store I/O.
    znet_proxy::tls::native_roots().await.unwrap();
    for protocol in ["anytls", "trojan", "vmess"] {
        tokio::time::timeout(Duration::from_secs(2), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let server = Endpoint::direct(listener.local_addr().unwrap());
                let outbound = match protocol {
                    "anytls" => Outbound::AnyTls(znet_core::AnyTlsOutbound::new(
                        protocol,
                        server,
                        UDP_TEST_PASSWORD,
                    )),
                    "trojan" => Outbound::Trojan(znet_core::TrojanOutbound::new(
                        protocol,
                        server,
                        UDP_TEST_PASSWORD,
                    )),
                    "vmess" => {
                        let mut vmess =
                            znet_core::VmessOutbound::new(protocol, server, UDP_TEST_UUID);
                        vmess.tls = true;
                        Outbound::Vmess(vmess)
                    }
                    _ => unreachable!(),
                };
                let line =
                    Line::from_outbound(Arc::new(znet_transport::OsTransport::new()), &outbound)
                        .unwrap();

                let dest: SocketAddr = "198.18.0.2:443".parse().unwrap();
                let target = Target::domain("udp.example.com", 443).unwrap();
                let mut dial = Box::pin(line.connect_udp_target(&target, dest));
                let mut peer = tokio::select! {
                    result = &mut dial => panic!("{protocol} handshake finished early: {:?}", result.err()),
                    peer = async {
                        let (mut peer, _) = listener.accept().await.unwrap();
                        let mut header = [0; 5];
                        peer.read_exact(&mut header).await.unwrap();
                        assert_eq!(header[0], 0x16, "expected a TLS handshake record");
                        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                        let mut handshake = vec![0; len];
                        peer.read_exact(&mut handshake).await.unwrap();
                        assert_eq!(handshake.first(), Some(&1), "expected ClientHello");
                        peer
                    } => peer,
                };
                drop(dial);
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0, "{protocol}");
            })
            .await
            .unwrap_or_else(|_| panic!("{protocol} TLS cancellation test timed out"));
    }
}

const UDP_TEST_PASSWORD: &str = "udp-test-password";
const UDP_TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const UDP_TEST_ADDRESS: &[u8] = b"\x03\x0bexample.org\x00\x35";
const UDP_TEST_PAYLOAD: &[u8] = b"udp request";
const UDP_TEST_REPLY: &[u8] = b"udp reply";

fn udp_test_target() -> (Target, SocketAddr) {
    (
        Target::domain("example.org", 53).unwrap(),
        "198.18.0.2:53".parse().unwrap(),
    )
}

#[tokio::test]
async fn subscription_udp_capabilities_and_disabled_dials() {
    let server = Endpoint::loopback(443);
    let (target, logical_dest) = udp_test_target();

    for enabled in [true, false] {
        let mut ss =
            znet_core::ShadowsocksOutbound::new("ss", server, "aes-128-gcm", UDP_TEST_PASSWORD);
        ss.udp = enabled;
        let mut trojan = znet_core::TrojanOutbound::new("trojan", server, UDP_TEST_PASSWORD);
        trojan.udp = enabled;
        let mut vmess = znet_core::VmessOutbound::new("vmess", server, UDP_TEST_UUID);
        vmess.udp = enabled;
        let mut hy2 = znet_core::Hysteria2Outbound::new("hy2", server, UDP_TEST_PASSWORD);
        hy2.obfs = (!enabled).then(|| "salamander".into());

        let mut router = LineRouter::new();
        for (name, outbound) in [
            ("ss", Outbound::Shadowsocks(ss)),
            ("trojan", Outbound::Trojan(trojan)),
            ("vmess", Outbound::Vmess(vmess)),
            ("hy2", Outbound::Hysteria2(hy2)),
        ] {
            let line = Line::from_outbound(transport(), &outbound).unwrap();
            assert_eq!(line.supports_udp(), enabled, "{name}");
            router.insert(name, line);
            assert_eq!(router.supports_udp(Some(name)), enabled, "{name}");
            if !enabled {
                let result = router
                    .dial_udp_target(Some(name), &target, logical_dest)
                    .await;
                assert!(matches!(result, Err(NetError::Unsupported(_))), "{name}");
            }
        }
    }
}

async fn subscription_udp_round_trip(outbound: Outbound, reply: &[u8]) {
    let mut router = LineRouter::new();
    router.insert(
        "subscription",
        Line::from_outbound(Arc::new(znet_transport::OsTransport::new()), &outbound).unwrap(),
    );
    let (target, logical_dest) = udp_test_target();
    let (name, mut socket) = router
        .dial_udp_target(Some("subscription"), &target, logical_dest)
        .await
        .unwrap();
    assert_eq!(name, "subscription");
    let endpoint = Endpoint::direct(logical_dest);
    assert_eq!(
        socket.send_to(UDP_TEST_PAYLOAD, endpoint).await.unwrap(),
        UDP_TEST_PAYLOAD.len()
    );
    let mut received = [0; 128];
    assert_eq!(
        socket.recv_from(&mut received).await.unwrap(),
        (reply.len(), endpoint)
    );
    assert_eq!(&received[..reply.len()], reply);
}

#[tokio::test]
async fn shadowsocks_udp_routes_domain() {
    use znet_proxy::ss::{derive_subkey, AeadContext, CipherMethod};

    tokio::time::timeout(Duration::from_secs(5), async {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let method = CipherMethod::from_name("aes-128-gcm").unwrap();
            let master = method.master_key(UDP_TEST_PASSWORD).unwrap();
            let mut wire = [0; 128];
            let (len, source) = peer.recv_from(&mut wire).await.unwrap();
            let (salt, ciphertext) = wire[..len].split_at(method.salt_len());
            let mut cipher =
                AeadContext::new(method, &derive_subkey(method, &master, salt)).unwrap();
            let request = cipher.open(ciphertext).unwrap();
            assert_eq!(request, [UDP_TEST_ADDRESS, UDP_TEST_PAYLOAD].concat());

            let mut response = vec![0x42; method.salt_len()];
            let mut cipher =
                AeadContext::new(method, &derive_subkey(method, &master, &response)).unwrap();
            response.extend(
                cipher
                    .seal(&[UDP_TEST_ADDRESS, UDP_TEST_REPLY].concat())
                    .unwrap(),
            );
            peer.send_to(&response, source).await.unwrap();
        });
        let outbound = znet_core::ShadowsocksOutbound::new(
            "ss",
            Endpoint::direct(addr),
            "aes-128-gcm",
            UDP_TEST_PASSWORD,
        );
        subscription_udp_round_trip(Outbound::Shadowsocks(outbound), UDP_TEST_REPLY).await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

fn udp_tls_acceptor() -> tokio_rustls::TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn trojan_udp_routes_domain() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = udp_tls_acceptor().accept(stream).await.unwrap();
            let hash = znet_proxy::trojan::password_hash_hex(UDP_TEST_PASSWORD);
            let frame = |payload: &[u8]| {
                [
                    UDP_TEST_ADDRESS,
                    &(payload.len() as u16).to_be_bytes(),
                    b"\r\n",
                    payload,
                ]
                .concat()
            };
            let request = [
                hash.as_bytes(),
                b"\r\n\x03",
                UDP_TEST_ADDRESS,
                b"\r\n",
                &frame(UDP_TEST_PAYLOAD),
            ]
            .concat();
            let mut received = vec![0; request.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            stream.write_all(&frame(UDP_TEST_REPLY)).await.unwrap();
        });
        let mut outbound =
            znet_core::TrojanOutbound::new("trojan", Endpoint::direct(addr), UDP_TEST_PASSWORD);
        outbound.sni = Some("localhost".into());
        outbound.skip_cert_verify = true;
        subscription_udp_round_trip(Outbound::Trojan(outbound), UDP_TEST_REPLY).await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_udp_routes_domain() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use znet_proxy::vmess::{cmd_key, kdf, make_nonce, parse_uuid, BodyCipher, CMD_UDP};

    fn cipher(key: &[u8]) -> BodyCipher {
        BodyCipher::Aes128Gcm(key[..16].try_into().unwrap())
    }

    // AES-GCM encrypts the same bytes regardless of associated data. The mock
    // peer reads the client header using the keystream, then checks its fields.
    // The protocol crate's server fixture tests authentication of that header.
    fn decode_header(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let len = ciphertext.len() - 16;
        let keystream = cipher(key)
            .seal(nonce[..12].try_into().unwrap(), &vec![0; len])
            .unwrap();
        ciphertext[..len]
            .iter()
            .zip(keystream)
            .map(|(byte, mask)| byte ^ mask)
            .collect()
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0; 42];
            stream.read_exact(&mut prefix).await.unwrap();
            let path = [&prefix[..16], &prefix[34..]];
            let key = cmd_key(&parse_uuid(UDP_TEST_UUID).unwrap());
            let length = decode_header(
                &kdf(&key, "VMess Header AEAD Key_Length", &path),
                &kdf(&key, "VMess Header AEAD Nonce_Length", &path),
                &prefix[16..34],
            );
            let mut wire =
                vec![0; usize::from(u16::from_be_bytes(length.try_into().unwrap())) + 16];
            stream.read_exact(&mut wire).await.unwrap();
            let header = decode_header(
                &kdf(&key, "VMess Header AEAD Key", &path),
                &kdf(&key, "VMess Header AEAD Nonce", &path),
                &wire,
            );
            assert_eq!(header[34], 1);
            assert_eq!(header[37], CMD_UDP);
            assert_eq!(&header[38..53], b"\x00\x35\x02\x0bexample.org");

            let request_iv = header[1..17].try_into().unwrap();
            let request_key = &header[17..33];
            let len = stream.read_u16().await.unwrap();
            let mut wire = vec![0; usize::from(len)];
            stream.read_exact(&mut wire).await.unwrap();
            let request = cipher(request_key)
                .open(&make_nonce(&request_iv, 0), &wire)
                .unwrap();
            assert_eq!(request, UDP_TEST_PAYLOAD);

            let hash = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .common
                .hash_provider;
            let response_key = hash.hash(request_key);
            let response_key = &response_key.as_ref()[..16];
            let response_iv = hash.hash(&request_iv);
            let response_iv: [u8; 16] = response_iv.as_ref()[..16].try_into().unwrap();
            for (key_label, iv_label, payload) in [
                (
                    "AEAD Resp Header Len Key",
                    "AEAD Resp Header Len IV",
                    &[0, 1][..],
                ),
                (
                    "AEAD Resp Header Key",
                    "AEAD Resp Header IV",
                    &header[33..34],
                ),
            ] {
                let key = kdf(response_key, key_label, &[]);
                let nonce = kdf(&response_iv, iv_label, &[]);
                let wire = cipher(&key)
                    .seal(nonce[..12].try_into().unwrap(), payload)
                    .unwrap();
                stream.write_all(&wire).await.unwrap();
            }
            let reply = cipher(response_key)
                .seal(&make_nonce(&response_iv, 0), UDP_TEST_REPLY)
                .unwrap();
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        let mut outbound =
            znet_core::VmessOutbound::new("vmess", Endpoint::direct(addr), UDP_TEST_UUID);
        outbound.security = "aes-128-gcm".into();
        subscription_udp_round_trip(Outbound::Vmess(outbound), UDP_TEST_REPLY).await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
// Both fixture servers authenticate with UDP_TEST_PASSWORD. The UDP-enabled
// server echoes the datagram for example.org:53; the other advertises Hysteria-UDP: false.
#[ignore = "requires loopback fixtures at ZNET_TEST_HY2_UDP_SERVER and ZNET_TEST_HY2_TCP_ONLY_SERVER"]
async fn hysteria2_udp_routes_domain_and_checks_server_capability() {
    let server = |var: &str| -> SocketAddr { std::env::var(var).unwrap().parse().unwrap() };
    let enabled = server("ZNET_TEST_HY2_UDP_SERVER");
    let disabled = server("ZNET_TEST_HY2_TCP_ONLY_SERVER");
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut outbound =
            znet_core::Hysteria2Outbound::new("hy2", Endpoint::direct(enabled), UDP_TEST_PASSWORD);
        outbound.sni = Some("localhost".into());
        outbound.skip_cert_verify = true;
        subscription_udp_round_trip(Outbound::Hysteria2(outbound.clone()), UDP_TEST_PAYLOAD).await;

        outbound.server = Endpoint::direct(disabled).into();
        let mut router = LineRouter::new();
        router.insert(
            "hy2",
            Line::from_outbound(
                Arc::new(znet_transport::OsTransport::new()),
                &Outbound::Hysteria2(outbound),
            )
            .unwrap(),
        );
        let (target, logical_dest) = udp_test_target();
        let result = router
            .dial_udp_target(Some("hy2"), &target, logical_dest)
            .await;
        assert!(matches!(result, Err(NetError::Unsupported(message))
                if message == "hysteria2 server does not support UDP"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_udp_binds_ephemeral_wildcard() {
    let line = Line::direct(transport());
    for remote in ["192.0.2.99:443", "[2001:db8::1]:443"] {
        let remote: SocketAddr = remote.parse().unwrap();
        let socket = line.connect_udp(remote).await.unwrap();
        let local = socket.local_endpoint().unwrap().as_socket_addr().unwrap();
        assert!(local.ip().is_unspecified());
        assert_eq!(local.is_ipv4(), remote.is_ipv4());
        assert_ne!(local.port(), 0);
    }
}
