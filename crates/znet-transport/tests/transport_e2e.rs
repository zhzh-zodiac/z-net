//! `znet-transport` 的端到端测试。
//!
//! 覆盖两类实现：
//! - `OsTransport`：真实回环上的 TCP / UDP 收发与接口绑定错误路径；
//! - `MockTransport`：内存虚拟网上的双向转发，供 `znet-proxy` / `znet-stack` 复用。

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use znet_core::{Endpoint, NetError, Target};
use znet_transport::{
    BoxStreamConn, Datagram, InterfaceBinding, MockTransport, OsTransport, StreamAcceptor,
    StreamConn, Transport,
};

/// `BoxStreamConn` / `Box<dyn Datagram>` 不实现 `Debug`，不能用 `unwrap_err`。
fn expect_err<T>(result: Result<T, NetError>) -> NetError {
    match result {
        Ok(_) => panic!("expected an error, got Ok"),
        Err(err) => err,
    }
}

/// 在内存连接上跑一个 echo 循环，直到对端关闭。
async fn echo(mut conn: BoxStreamConn) {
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
}

async fn spawn_os_echo() -> (OsTransport, SocketAddr) {
    let transport = OsTransport::new();
    let acceptor = transport
        .listen(Endpoint::loopback(0))
        .await
        .expect("listen loopback");
    let addr = acceptor
        .local_endpoint()
        .and_then(|ep| ep.as_socket_addr())
        .expect("local addr");
    tokio::spawn(async move {
        let mut acceptor = acceptor;
        while let Ok((conn, _peer)) = acceptor.accept().await {
            tokio::spawn(echo(conn));
        }
    });
    (transport, addr)
}

#[tokio::test]
async fn os_transport_loopback_tcp_round_trip() {
    let (transport, addr) = spawn_os_echo().await;
    let mut conn = transport
        .dial(Endpoint::direct(addr))
        .await
        .expect("dial loopback");
    conn.write_all(b"hello os").await.unwrap();
    let mut buf = [0u8; 64];
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello os");
    conn.shutdown().await.unwrap();
}

#[tokio::test]
async fn os_transport_loopback_tcp_split_round_trip() {
    let (transport, addr) = spawn_os_echo().await;
    let conn = transport.dial(Endpoint::direct(addr)).await.unwrap();
    let (mut read, mut write) = conn.split_conn().expect("tcp supports split_conn");
    write.write_all(b"split").await.unwrap();
    let mut buf = [0u8; 16];
    let n = read.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"split");
    write.shutdown().await.unwrap();
}

#[tokio::test]
async fn os_transport_udp_round_trip() {
    let transport = OsTransport::new();
    let mut server = transport
        .bind_udp(Endpoint::loopback(0))
        .await
        .expect("bind udp server");
    let server_addr = server
        .local_endpoint()
        .and_then(|ep| ep.as_socket_addr())
        .expect("server addr");
    let mut client = transport
        .bind_udp(Endpoint::loopback(0))
        .await
        .expect("bind udp client");

    client
        .send_to(b"ping", Endpoint::direct(server_addr))
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buf))
        .await
        .expect("udp receive timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"ping");

    server.send_to(b"pong", from).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .expect("udp reply timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"pong");
}

#[tokio::test]
async fn os_transport_rejects_overlay_endpoints() {
    let transport = OsTransport::new();
    let overlay = Endpoint::overlay("10.144.0.1".parse().unwrap(), 1080);
    let err = expect_err(transport.dial(overlay).await);
    assert!(matches!(err, NetError::Unsupported(_)), "got {err:?}");

    let err = expect_err(transport.bind_udp(overlay).await);
    assert!(matches!(err, NetError::Unsupported(_)), "got {err:?}");
}

#[tokio::test]
async fn os_transport_unknown_interface_name_is_reported() {
    // 回环地址会主动跳过接口绑定，因此只能用非回环监听触发解析失败。
    let transport = OsTransport::with_interface_name("znet-no-such-interface");
    let bind = "0.0.0.0:0".parse::<SocketAddr>().unwrap();
    let err = expect_err(transport.listen(Endpoint::direct(bind)).await);
    #[cfg(unix)]
    assert!(
        matches!(err, NetError::InvalidEndpoint(_)),
        "expected InvalidEndpoint, got {err:?}"
    );
    #[cfg(not(unix))]
    assert!(
        matches!(err, NetError::Unsupported(_)),
        "expected Unsupported, got {err:?}"
    );
}

#[tokio::test]
async fn os_transport_interface_index_skips_loopback() {
    // 一个必然无效的索引：回环拨号应完全绕过绑定。
    let transport = OsTransport::with_interface_index(NonZeroU32::new(4242).unwrap());
    assert_eq!(
        transport.interface(),
        Some(InterfaceBinding::Index(NonZeroU32::new(4242).unwrap()))
    );
    let other = transport.clone();
    other.update_interface(Some(InterfaceBinding::Index(NonZeroU32::new(4243).unwrap())));
    assert_eq!(transport.interface(),other.interface());
    let (_, addr) = spawn_os_echo().await;
    let conn = transport.dial(Endpoint::direct(addr)).await;
    assert!(conn.is_ok(), "loopback dial should bypass binding");
}

#[tokio::test]
async fn mock_transport_tcp_round_trip() {
    let transport = MockTransport::new();
    let addr = "127.0.0.1:21080".parse::<SocketAddr>().unwrap();
    let mut acceptor = transport.listen_addr(addr).await.expect("mock listen");
    assert_eq!(acceptor.local_endpoint(), Some(Endpoint::direct(addr)));
    tokio::spawn(async move {
        let (conn, peer) = acceptor.accept().await.expect("mock accept");
        assert!(matches!(peer, Target::Ip(_)));
        echo(conn).await;
    });

    let mut conn = transport.dial_addr(addr).await.expect("mock dial");
    conn.write_all(b"mock tcp").await.unwrap();
    let mut buf = [0u8; 32];
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"mock tcp");
}

#[tokio::test]
async fn mock_transport_bidirectional_split_forwarding() {
    let transport = MockTransport::new();
    let addr = "127.0.0.1:21081".parse::<SocketAddr>().unwrap();
    let mut acceptor = transport.listen_addr(addr).await.unwrap();
    tokio::spawn(async move {
        let (conn, _) = acceptor.accept().await.unwrap();
        echo(conn).await;
    });

    let conn = transport.dial_addr(addr).await.unwrap();
    let (mut read, mut write) = conn.split_conn().expect("mock supports split");

    // 写方向独立于读方向：先写、再读，验证两个半部互不阻塞。
    write.write_all(b"concurrent").await.unwrap();
    let mut buf = [0u8; 32];
    let n = read.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"concurrent");
}

#[tokio::test]
async fn mock_transport_udp_round_trip() {
    let transport = MockTransport::new();
    let mut server = transport
        .bind_udp_addr("127.0.0.1:21082".parse().unwrap())
        .await
        .unwrap();
    let mut client = transport
        .bind_udp_addr("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client_addr = client
        .local_endpoint()
        .and_then(|ep| ep.as_socket_addr())
        .unwrap();
    assert_ne!(client_addr.port(), 0, "port 0 should be allocated");

    let server_addr = server
        .local_endpoint()
        .and_then(|ep| ep.as_socket_addr())
        .unwrap();
    client
        .send_to(b"udp ping", Endpoint::direct(server_addr))
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let (n, from) = server.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"udp ping");
    assert_eq!(from, Endpoint::direct(client_addr));

    server.send_to(b"udp pong", from).await.unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"udp pong");
}

#[tokio::test]
async fn mock_transport_clones_share_one_virtual_net() {
    let server_side = MockTransport::new();
    let client_side = MockTransport::with_net(server_side.net());
    let addr = "127.0.0.1:21083".parse::<SocketAddr>().unwrap();
    let mut acceptor = server_side.listen_addr(addr).await.unwrap();
    tokio::spawn(async move {
        let (conn, _) = acceptor.accept().await.unwrap();
        echo(conn).await;
    });

    let mut conn = client_side.dial_addr(addr).await.unwrap();
    conn.write_all(b"shared net").await.unwrap();
    let mut buf = [0u8; 32];
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"shared net");
}

#[tokio::test]
async fn mock_transport_dial_without_listener_is_refused() {
    let transport = MockTransport::new();
    let err = expect_err(
        transport
            .dial_addr("127.0.0.1:21084".parse().unwrap())
            .await,
    );
    match err {
        NetError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused),
        other => panic!("expected io error, got {other:?}"),
    }
}

#[tokio::test]
async fn mock_transport_double_bind_is_addr_in_use() {
    let transport = MockTransport::new();
    let addr = "127.0.0.1:21085".parse::<SocketAddr>().unwrap();
    let _first = transport.listen_addr(addr).await.unwrap();
    let err = expect_err(transport.listen_addr(addr).await);
    match err {
        NetError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse),
        other => panic!("expected AddrInUse, got {other:?}"),
    }
}

#[tokio::test]
async fn mock_transport_rejects_overlay_endpoints() {
    let transport = MockTransport::new();
    let overlay = Endpoint::overlay("10.144.0.2".parse().unwrap(), 53);
    assert!(matches!(
        expect_err(transport.dial(overlay).await),
        NetError::Unsupported(_)
    ));
    assert!(matches!(
        expect_err(transport.listen(overlay).await),
        NetError::Unsupported(_)
    ));
    assert!(matches!(
        expect_err(transport.bind_udp(overlay).await),
        NetError::Unsupported(_)
    ));
}

#[tokio::test]
async fn mock_udp_send_to_unbound_endpoint_is_refused() {
    let transport = MockTransport::new();
    let mut client = transport
        .bind_udp_addr("127.0.0.1:21086".parse().unwrap())
        .await
        .unwrap();
    let err = client
        .send_to(
            b"x",
            Endpoint::direct("127.0.0.1:21087".parse::<SocketAddr>().unwrap()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn mock_udp_recv_buffer_too_small_is_explicit() {
    let transport = MockTransport::new();
    let mut server = transport
        .bind_udp_addr("127.0.0.1:21088".parse().unwrap())
        .await
        .unwrap();
    let mut client = transport
        .bind_udp_addr("127.0.0.1:21089".parse().unwrap())
        .await
        .unwrap();
    client
        .send_to(
            b"0123456789",
            Endpoint::direct("127.0.0.1:21088".parse::<SocketAddr>().unwrap()),
        )
        .await
        .unwrap();

    let mut tiny = [0u8; 4];
    let err = server.recv_from(&mut tiny).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}
