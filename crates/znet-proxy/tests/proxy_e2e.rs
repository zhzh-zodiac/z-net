//! `znet-proxy` 端到端测试：TCP 测试使用虚拟网，UDP 测试使用本机回环。
//!
//! 覆盖链路：
//! - SOCKS5 客户端 → SOCKS5 服务端 → 目标回显（TCP CONNECT）
//! - SOCKS5 UDP ASSOCIATE → 服务端中继 → 目标回显（1200 字节数据报）
//! - HTTP CONNECT 客户端 → 服务端 → 目标回显
//! - 认证失败、ATYP=3 域名透传、407 映射等错误路径

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use znet_core::{Endpoint, NetError, Target};
use znet_proxy::{
    Auth, HttpConnectClient, HttpConnectServer, ProxyAuth, Socks5Client, Socks5Server,
};
use znet_transport::{BoxStreamConn, MockTransport, StreamAcceptor, Transport};

/// `BoxStreamConn` 不实现 `Debug`，不能用 `unwrap_err`。
fn expect_err<T>(result: Result<T, NetError>) -> NetError {
    match result {
        Ok(_) => panic!("expected an error, got Ok"),
        Err(err) => err,
    }
}

/// 常驻 TCP echo 服务端。
async fn spawn_tcp_echo(transport: &Arc<dyn Transport>, addr: SocketAddr) {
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

/// 起一个 SOCKS5 服务端。
async fn spawn_socks5(transport: &Arc<dyn Transport>, addr: SocketAddr, auth: Auth) {
    // 先完成 bind 再返回，避免测试里的客户端抢在监听器就绪前拨号。
    let acceptor = transport
        .listen(Endpoint::direct(addr))
        .await
        .expect("bind socks5");
    let transport = Arc::clone(transport);
    let _handle = tokio::spawn(async move {
        let server = Arc::new(Socks5Server::new(transport, auth));
        let _ = server.serve(acceptor).await;
    });
}

/// 起一个 HTTP CONNECT 服务端。
async fn spawn_http(transport: &Arc<dyn Transport>, addr: SocketAddr) {
    let acceptor = transport
        .listen(Endpoint::direct(addr))
        .await
        .expect("bind http connect");
    let transport = Arc::clone(transport);
    let _handle = tokio::spawn(async move {
        let server = Arc::new(HttpConnectServer::new(transport));
        let _ = server.serve(acceptor).await;
    });
}

fn transport() -> Arc<dyn Transport> {
    Arc::new(MockTransport::new())
}

async fn assert_echo(conn: &mut BoxStreamConn, payload: &[u8]) {
    conn.write_all(payload).await.expect("write to tunnel");
    let mut buf = vec![0u8; payload.len()];
    let read = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&buf[..read], payload);
}

#[tokio::test]
async fn socks5_tcp_connect_end_to_end() {
    let transport = transport();
    let target: SocketAddr = "192.0.2.10:9000".parse().unwrap();
    let proxy: SocketAddr = "10.10.0.1:1080".parse().unwrap();
    spawn_tcp_echo(&transport, target).await;
    spawn_socks5(&transport, proxy, Auth::None).await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(proxy));
    let mut conn =
        tokio::time::timeout(Duration::from_secs(5), client.connect(&Target::Ip(target)))
            .await
            .expect("connect timeout")
            .expect("socks5 connect");
    assert_echo(&mut conn, b"hello via socks5").await;
}

#[tokio::test]
async fn socks5_tcp_connect_with_password_auth() {
    let transport = transport();
    let target: SocketAddr = "192.0.2.11:9000".parse().unwrap();
    let proxy: SocketAddr = "10.10.0.1:1081".parse().unwrap();
    spawn_tcp_echo(&transport, target).await;
    spawn_socks5(
        &transport,
        proxy,
        Auth::UsernamePassword {
            username: "user".into(),
            password: "secret".into(),
        },
    )
    .await;

    // 正确凭据
    let client = Socks5Client::new(
        Arc::clone(&transport),
        Endpoint::direct(proxy),
        Auth::UsernamePassword {
            username: "user".into(),
            password: "secret".into(),
        },
    );
    let mut conn = client.connect(&Target::Ip(target)).await.unwrap();
    assert_echo(&mut conn, b"authenticated").await;

    // 错误凭据必须被拒，且错误分类是 Auth。
    let bad = Socks5Client::new(
        Arc::clone(&transport),
        Endpoint::direct(proxy),
        Auth::UsernamePassword {
            username: "user".into(),
            password: "wrong".into(),
        },
    );
    let err = expect_err(bad.connect(&Target::Ip(target)).await);
    assert!(matches!(err, NetError::Auth(_)), "got {err:?}");
}

#[tokio::test]
async fn socks5_udp_associate_end_to_end_1200_bytes() {
    let transport: Arc<dyn Transport> = Arc::new(znet_transport::OsTransport::new());
    let local = Endpoint::direct("127.0.0.1:0".parse::<SocketAddr>().unwrap());
    let acceptor = transport.listen(local).await.expect("bind socks5");
    let proxy = acceptor.local_endpoint().unwrap();
    let server = Arc::new(Socks5Server::new(Arc::clone(&transport), Auth::None));
    tokio::spawn(async move {
        server.serve(acceptor).await.unwrap();
    });

    // Use OS sockets so a wildcard relay bind reports a concrete source on receive.
    let mut echo = transport.bind_udp(local).await.expect("bind udp echo");
    let echo_target = echo.local_endpoint().unwrap().as_socket_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let (len, from) = echo.recv_from(&mut buf).await.expect("udp echo recv");
        let payload = buf[..len].to_vec();
        echo.send_to(&payload, from).await.expect("udp echo send");
    });

    let client = Socks5Client::no_auth(Arc::clone(&transport), proxy);
    let mut association = tokio::time::timeout(Duration::from_secs(5), client.associate_udp())
        .await
        .expect("associate timeout")
        .expect("udp associate");

    let payload = vec![0x5au8; 1200];
    association
        .send_to(&Target::Ip(echo_target), &payload)
        .await
        .expect("send datagram");

    let mut buf = vec![0u8; 2048];
    let (from, len) = tokio::time::timeout(Duration::from_secs(5), association.recv_from(&mut buf))
        .await
        .expect("udp reply timeout")
        .expect("udp reply");
    assert_eq!(from, Target::Ip(echo_target));
    assert_eq!(len, 1200);
    assert!(buf[..len].iter().all(|byte| *byte == 0x5a));
}

#[tokio::test]
async fn http_connect_end_to_end() {
    let transport = transport();
    let target: SocketAddr = "192.0.2.12:443".parse().unwrap();
    let proxy: SocketAddr = "10.10.0.3:8080".parse().unwrap();
    spawn_tcp_echo(&transport, target).await;
    spawn_http(&transport, proxy).await;

    let client = HttpConnectClient::new(Arc::clone(&transport), Endpoint::direct(proxy), None);
    let mut conn =
        tokio::time::timeout(Duration::from_secs(5), client.connect(&Target::Ip(target)))
            .await
            .expect("connect timeout")
            .expect("http connect");
    assert_echo(&mut conn, b"hello via http connect").await;
}

#[tokio::test]
async fn http_connect_preserves_data_after_response_headers() {
    let transport = transport();
    let target: SocketAddr = "192.0.2.13:443".parse().unwrap();
    let proxy: SocketAddr = "10.10.0.4:8080".parse().unwrap();
    spawn_tcp_echo(&transport, target).await;

    // 手工起一个“代理”：回 200 的同时紧跟一段上游数据。
    let mut acceptor = transport
        .listen(Endpoint::direct(proxy))
        .await
        .expect("bind custom proxy");
    tokio::spawn(async move {
        let (mut conn, _) = acceptor.accept().await.expect("accept");
        // 读掉请求头，避免对端写阻塞。
        let mut buf = [0u8; 1024];
        let _ = conn.read(&mut buf).await;
        conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nearly-data")
            .await
            .unwrap();
    });

    let client = HttpConnectClient::new(Arc::clone(&transport), Endpoint::direct(proxy), None);
    let mut conn = client.connect(&Target::Ip(target)).await.expect("connect");
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(&buf[..n], b"early-data", "响应头之后的残余数据不能丢");
}

#[tokio::test]
async fn http_connect_407_maps_to_auth_error() {
    let transport = transport();
    let proxy: SocketAddr = "10.10.0.5:8080".parse().unwrap();
    let mut acceptor = transport
        .listen(Endpoint::direct(proxy))
        .await
        .expect("bind proxy");
    tokio::spawn(async move {
        let (mut conn, _) = acceptor.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = conn.read(&mut buf).await;
        conn.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });

    let client = HttpConnectClient::new(
        Arc::clone(&transport),
        Endpoint::direct(proxy),
        Some(ProxyAuth::new("u", "p")),
    );
    let err = expect_err(
        client
            .connect(&Target::Ip("192.0.2.14:443".parse().unwrap()))
            .await,
    );
    assert!(matches!(err, NetError::Auth(_)), "got {err:?}");
}

/// ATYP=3：域名必须原样透传到服务端（而不是在客户端就解析掉）。
///
/// 当前出口侧没有 DNS 解析器，因此服务端在收到域名后会显式拒绝；能收到
/// `HOST_UNREACHABLE` 类失败，就证明域名确实被编码并送达了服务端。
#[tokio::test]
async fn socks5_domain_target_is_passed_through() {
    let transport = transport();
    let proxy: SocketAddr = "10.10.0.6:1080".parse().unwrap();
    spawn_socks5(&transport, proxy, Auth::None).await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(proxy));
    let target = Target::domain("internal.corp.example", 443).unwrap();
    let err = expect_err(client.connect(&target).await);
    // 服务端回复 REP=4（host unreachable）后关闭；客户端读到非 0 REP。
    assert!(
        matches!(err, NetError::Protocol(_)),
        "domain target should reach the exit and be rejected explicitly, got {err:?}"
    );
}

#[tokio::test]
async fn socks5_connect_to_unreachable_target_replies_refused() {
    let transport = transport();
    let proxy: SocketAddr = "10.10.0.7:1080".parse().unwrap();
    spawn_socks5(&transport, proxy, Auth::None).await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(proxy));
    // 虚拟网上没有监听者 → 服务端拨号失败 → 客户端读到失败 REP。
    let err = expect_err(
        client
            .connect(&Target::Ip("192.0.2.250:9".parse().unwrap()))
            .await,
    );
    assert!(matches!(err, NetError::Protocol(_)), "got {err:?}");
}

#[tokio::test]
async fn socks5_server_rejects_unsupported_command() {
    let transport = transport();
    let proxy: SocketAddr = "10.10.0.8:1080".parse().unwrap();
    spawn_socks5(&transport, proxy, Auth::None).await;

    let mut conn = transport
        .dial(Endpoint::direct(proxy))
        .await
        .expect("dial proxy");
    // 无认证方法协商。
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut chosen = [0u8; 2];
    conn.read(&mut chosen).await.unwrap();
    assert_eq!(chosen, [5, 0]);

    // BIND（0x02）不被支持。
    conn.write_all(&[5, 0x02, 0, 1, 1, 2, 3, 4, 0, 80])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    let mut filled = 0;
    while filled < reply.len() {
        let n = conn.read(&mut reply[filled..]).await.unwrap();
        if n == 0 {
            break;
        }
        filled += n;
    }
    assert_eq!(reply[1], 0x07, "BIND 应回 0x07 command not supported");
}

#[tokio::test]
async fn domain_proxy_servers_resolve_before_tcp_and_udp_dial() {
    use znet_core::ServerAddr;
    use znet_transport::{HostResolver, StaticHostResolver};
    let transport = transport();
    let target: SocketAddr = "192.0.2.10:9000".parse().unwrap();
    spawn_tcp_echo(&transport, target).await;
    spawn_socks5(&transport, "10.10.0.1:1080".parse().unwrap(), Auth::None).await;
    spawn_http(&transport, "10.10.0.1:8080".parse().unwrap()).await;
    let resolver: Arc<dyn HostResolver> = Arc::new(StaticHostResolver::new([(
        "proxy.example".into(),
        "10.10.0.1".parse().unwrap(),
    )]));
    let socks = Socks5Client::no_auth(
        Arc::clone(&transport),
        ServerAddr::parse_direct("proxy.example:1080").unwrap(),
    )
    .with_resolver(Arc::clone(&resolver));
    let mut conn = socks.connect(&Target::ip(target)).await.unwrap();
    assert_echo(&mut conn, b"domain SOCKS5").await;
    assert!(socks.associate_udp().await.is_ok());
    let http = HttpConnectClient::new(
        Arc::clone(&transport),
        ServerAddr::parse_direct("proxy.example:8080").unwrap(),
        None,
    )
    .with_resolver(resolver);
    let mut conn = http.connect(&Target::ip(target)).await.unwrap();
    assert_echo(&mut conn, b"domain HTTP").await;
    let missing = Socks5Client::no_auth(
        transport,
        ServerAddr::parse_direct("proxy.example:1080").unwrap(),
    );
    assert!(matches!(
        missing.connect(&Target::ip(target)).await,
        Err(NetError::Dns(_))
    ));
}

#[tokio::test]
async fn http_tls_outbound_starts_with_client_hello_and_never_falls_back() {
    let transport = transport();
    let proxy = Endpoint::loopback(8443);
    let mut listener = transport.listen(proxy).await.unwrap();
    let mut outbound = znet_core::HttpOutbound::new("tls", proxy);
    outbound.tls = true;
    let client = HttpConnectClient::from_outbound_with_resolver(
        transport,
        &outbound,
        Arc::new(znet_transport::StaticHostResolver::default()),
    );
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = [0; 512];
        assert!(conn.read(&mut buf).await.unwrap() >= 6);
        assert_eq!((buf[0], buf[1], buf[5]), (22, 3, 1));
        conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    });
    let target = Target::domain("example.org", 443).unwrap();
    let error = expect_err(client.connect(&target).await);
    assert!(error.to_string().contains("TLS handshake"));
    server.await.unwrap();
}

#[tokio::test]
async fn connect_and_ws_reject_injected_request_fields() {
    use znet_proxy::ws::{upgrade, WsConfig};
    let transport = transport();
    let proxy = Endpoint::loopback(8888);
    let mut listener = transport.listen(proxy).await.unwrap();
    let client = HttpConnectClient::new(transport.clone(), proxy, None);
    for c in ['\r', '\n', '\0'] {
        let field = format!("bad{c}field");
        let target = Target::Domain {
            host: field.clone(),
            port: 80,
        };
        assert!(matches!(
            client.connect(&target).await,
            Err(NetError::InvalidTarget(_))
        ));
        drop(listener.accept().await.unwrap());
        for cfg in [
            WsConfig::new(&field, "/"),
            WsConfig::new("host", &field),
            WsConfig::new("host", "/").with_header(&field, "v"),
            WsConfig::new("host", "/").with_header("X", &field),
        ] {
            let conn = transport.dial(proxy).await.unwrap();
            assert!(matches!(
                upgrade(conn, &cfg).await,
                Err(NetError::Protocol(_))
            ));
            drop(listener.accept().await.unwrap());
        }
    }
}
