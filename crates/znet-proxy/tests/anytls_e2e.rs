//! AnyTLS 端到端测试：真实 TLS 服务端 + `OsTransport` 客户端。
//!
//! 覆盖：
//! - `skip-cert-verify` 自签证书握手；
//! - ALPN 协商（匹配成功 / 不匹配失败）；
//! - AnyTLS v2 TCP 帧与填充整形（首包带 WASTE 帧，客户端仍能正确解析回程）；
//! - UoT v2 Connect 模式 UDP 回显；
//! - 未跳过证书校验时自签证书必须失败。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use znet_core::{Endpoint, Target};
use znet_proxy::anytls::session::{Frame, FrameReader, CMD_PSH, CMD_SYN};
use znet_proxy::anytls::AnyTlsClient;
use znet_transport::{BoxStreamConn, Datagram, OsTransport, StreamConn, Transport};

/// `BoxStreamConn` 不实现 `Debug`，不能用 `expect_err`。
fn expect_connect_error(result: Result<BoxStreamConn, znet_core::NetError>) -> znet_core::NetError {
    match result {
        Ok(_) => panic!("expected the anytls handshake to fail"),
        Err(err) => err,
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Tcp,
    Udp,
}

/// 起一个自签名 TLS 服务端，返回监听地址。
async fn start_server(mode: Mode, alpn: Vec<&'static str>) -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed certificate");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server certificate");
    config.alpn_protocols = alpn.iter().map(|name| name.as_bytes().to_vec()).collect();

    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = serve(tls, mode).await;
            });
        }
    });

    addr
}

async fn serve(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    mode: Mode,
) -> std::io::Result<()> {
    // 首包：sha256(密码) 32 字节 + u16 填充长度 + 零填充。
    let mut head = [0u8; 34];
    tls.read_exact(&mut head).await?;
    let pad_len = u16::from_be_bytes([head[32], head[33]]) as usize;
    if pad_len > 0 {
        let mut padding = vec![0u8; pad_len];
        tls.read_exact(&mut padding).await?;
    }

    let (read_half, mut write_half) = tokio::io::split(tls);
    let mut reader = FrameReader::new(read_half);
    let mut sid = 0u32;
    let mut payloads_seen = 0usize;

    while let Some(frame) = reader.next().await? {
        match frame.cmd {
            CMD_SYN => sid = frame.sid,
            CMD_PSH => {
                payloads_seen += 1;
                // 第 1 个 PSH 是 AnyTLS 目标地址；UDP 的第 2 个是 UoT 请求。
                let skip = match mode {
                    Mode::Tcp => payloads_seen == 1,
                    Mode::Udp => payloads_seen <= 2,
                };
                if !skip {
                    let echo = Frame::new(CMD_PSH, sid, frame.data).encode();
                    write_half.write_all(&echo).await?;
                    write_half.flush().await?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn client(addr: SocketAddr) -> AnyTlsClient {
    let transport: Arc<dyn Transport> = Arc::new(OsTransport::new());
    AnyTlsClient::new(transport, Endpoint::direct(addr), "test-password")
        .with_sni("localhost")
        .with_skip_cert_verify(true)
}

#[tokio::test]
async fn anytls_tcp_echo_end_to_end() {
    let addr = start_server(Mode::Tcp, vec![]).await;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut conn = client(addr)
            .connect(&Target::domain("echo.example", 80).unwrap())
            .await
            .expect("anytls connect");

        conn.write_all(b"hello-anytls").await.expect("write");
        let mut buf = [0u8; 12];
        let mut filled = 0;
        while filled < buf.len() {
            let n = conn.read(&mut buf[filled..]).await.expect("read");
            assert_ne!(n, 0, "unexpected EOF");
            filled += n;
        }
        assert_eq!(&buf, b"hello-anytls");
    })
    .await;

    result.expect("anytls tcp e2e timed out");
}

#[tokio::test]
async fn anytls_udp_uot_echo_end_to_end() {
    let addr = start_server(Mode::Udp, vec![]).await;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let dest: SocketAddr = "1.2.3.4:5353".parse().unwrap();
        let client = client(addr);
        let mut socket = client.connect_udp(dest).await.expect("anytls udp connect");

        let payload = b"dns-over-uot";
        let sent = socket
            .send_to(payload, Endpoint::direct(dest))
            .await
            .expect("udp send");
        assert_eq!(sent, payload.len());

        let mut buf = [0u8; 64];
        let (n, from) = socket.recv_from(&mut buf).await.expect("udp recv");
        assert_eq!(&buf[..n], payload);
        assert_eq!(from, Endpoint::direct(dest));
    })
    .await;

    result.expect("anytls udp e2e timed out");
}

#[tokio::test]
async fn anytls_alpn_negotiation_is_sent_in_client_hello() {
    let addr = start_server(Mode::Tcp, vec!["h2"]).await;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let mut conn = client(addr)
            .with_alpn(["h2"])
            .connect(&Target::domain("echo.example", 80).unwrap())
            .await
            .expect("anytls connect with matching alpn");

        conn.write_all(b"alpn").await.unwrap();
        let mut buf = [0u8; 4];
        let mut filled = 0;
        while filled < buf.len() {
            let n = conn.read(&mut buf[filled..]).await.unwrap();
            assert_ne!(n, 0);
            filled += n;
        }
        assert_eq!(&buf, b"alpn");
    })
    .await;

    result.expect("alpn e2e timed out");
}

#[tokio::test]
async fn anytls_alpn_mismatch_fails_the_handshake() {
    let addr = start_server(Mode::Tcp, vec!["zzz"]).await;
    let err = expect_connect_error(
        client(addr)
            .with_alpn(["h2"])
            .connect(&Target::domain("echo.example", 80).unwrap())
            .await,
    );
    assert!(
        err.to_string().to_lowercase().contains("handshake")
            || err.to_string().to_lowercase().contains("tls"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn anytls_rejects_self_signed_certificate_without_skip_verify() {
    let addr = start_server(Mode::Tcp, vec![]).await;
    let transport: Arc<dyn Transport> = Arc::new(OsTransport::new());
    let err = expect_connect_error(
        AnyTlsClient::new(transport, Endpoint::direct(addr), "test-password")
            .with_sni("localhost")
            .connect(&Target::domain("echo.example", 80).unwrap())
            .await,
    );
    let message = err.to_string().to_lowercase();
    assert!(
        message.contains("handshake") || message.contains("certificate"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn anytls_domain_server_defaults_sni_and_dials_resolved_ip() {
    use znet_core::ServerAddr;
    use znet_transport::StaticHostResolver;
    let addr = start_server(Mode::Tcp, vec![]).await;
    let client = AnyTlsClient::new(
        Arc::new(OsTransport::new()),
        ServerAddr::parse_direct(&format!("localhost:{}", addr.port())).unwrap(),
        "secret",
    )
    .with_resolver(Arc::new(StaticHostResolver::new([(
        "localhost".into(),
        addr.ip(),
    )])))
    .with_skip_cert_verify(true);
    assert_eq!(client.sni(), "localhost");
    let mut conn = tokio::time::timeout(
        Duration::from_secs(5),
        client.connect(&Target::domain("echo.example", 80).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    conn.write_all(b"domain").await.unwrap();
    let mut buf = [0u8; 6];
    let mut filled = 0;
    while filled < buf.len() {
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf[filled..]))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        filled += n;
    }
    assert_eq!(&buf, b"domain");
    assert_eq!(
        client.with_sni("explicit.example").sni(),
        "explicit.example"
    );
}
