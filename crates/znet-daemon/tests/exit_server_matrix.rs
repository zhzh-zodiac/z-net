//! 共享出口入站 × 多协议出站的正交契约矩阵。
//!
//! 入站侧固定为 [`serve_routed`] 暴露的 SOCKS5 CONNECT；出站侧逐一覆盖
//! `Direct` / `Socks5` / `Shadowsocks` / `Trojan` / `VLESS` / `URLTest` 组，
//! 每条路径都做一次真实双向 payload 往返，并断言
//! [`ConnectionRegistry`] 与 `MetricsEngine` 都记到了非零上行 / 下行字节
//! （即 `relay_split_with_hooks` 的统计钩子确实生效）。
//!
//! 另有两个回归：
//! - 两跳 `PeerExit`（上游再套一层 `serve_routed`）的链式转发；
//! - 上游 `split_conn() == None` 时必须在**成功应答之前**回 SOCKS5 失败码，
//!   不能“先回 `0x00` 再断开”制造假成功。
//!
//! 真实监听端口由 `127.0.0.1:0` 动态分配，进程内目标用 `MockTransport`
//! 的独立虚拟网，因此并发跑 `cargo test` 不会冲突。

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_daemon::config::UrlTestGroupConfig;
use znet_daemon::conns::ConnectionRegistry;
use znet_daemon::exit_server::{serve_routed, ExitRouter, SharedRouter, UdpRelay};
use znet_daemon::forward::{Line, LineRouter};
use znet_daemon::metrics::engine::{now_unix_secs, ActiveDimCounts};
use znet_daemon::metrics::{
    BreakdownQuery, BreakdownSort, MetricDimension, MetricsConfig, MetricsEngine, TimeRange,
};
use znet_proxy::exit::ExitAcl;
use znet_proxy::socks5::Socks5Server;
use znet_proxy::ss::{ChunkOpener, ChunkSealer, CipherMethod};
use znet_proxy::trojan::password_hash_hex;
use znet_proxy::urltest::{Prober, UrlTest, UrlTestConfig};
use znet_proxy::vless;
use znet_proxy::Socks5Client;
use znet_transport::{
    BoxFuture, BoxStreamAcceptor, BoxStreamConn, MockTransport, OsTransport, StaticHostResolver,
    StreamConn, Transport,
};

/// 统一 payload：长度刻意不是 2 的幂，便于暴露分块 / 粘包处理问题。
const PAYLOAD: &[u8] = b"exit-matrix-bidirectional-payload-0123456789abcdef";

const SS_PASSWORD: &str = "ss-exit-matrix-password";
const TROJAN_PASSWORD: &str = "trojan-exit-matrix-password";
const VLESS_UUID: &str = "0cba6bad-7533-4a49-a150-819f5880b098";

const IO_TIMEOUT: Duration = Duration::from_secs(20);

// ============================================================== 公共夹具

fn loopback_port0() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn local_addr(listener: &BoxStreamAcceptor) -> SocketAddr {
    listener
        .local_endpoint()
        .expect("listener must expose its local endpoint")
        .as_socket_addr()
        .expect("mock listeners are direct endpoints")
}

async fn read_exact_stream(conn: &mut BoxStreamConn, buf: &mut [u8]) {
    let mut filled = 0;
    while filled < buf.len() {
        let n = conn.read(&mut buf[filled..]).await.expect("read");
        assert_ne!(n, 0, "unexpected EOF after {filled} bytes");
        filled += n;
    }
}

/// 发一段 payload 并断言原样回显。
async fn echo_roundtrip(conn: &mut BoxStreamConn, payload: &[u8]) {
    conn.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    read_exact_stream(conn, &mut echoed).await;
    assert_eq!(echoed, payload, "echoed bytes must match the payload");
}

/// 在 mock 虚拟网上起一个回显服务端，返回真实绑定地址与任务句柄。
async fn mock_echo_server(mock: &MockTransport) -> (SocketAddr, JoinHandle<()>) {
    let mut listener = mock
        .listen_addr(([192, 0, 2, 9], 0).into())
        .await
        .expect("bind echo");
    let addr = local_addr(&listener);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

fn registry_with_metrics() -> (Arc<ConnectionRegistry>, Arc<MetricsEngine>) {
    let engine = Arc::new(MetricsEngine::new(MetricsConfig::default(), None));
    let registry = Arc::new(ConnectionRegistry::new());
    registry.set_metrics(Arc::clone(&engine));
    (registry, engine)
}

/// 起一个共享出口入站，`outbound` 可以是线路名，也可以是 `URLTest` 组名。
async fn spawn_exit(
    listener: BoxStreamAcceptor,
    router: LineRouter,
    outbound: &str,
    registry: Arc<ConnectionRegistry>,
    urltest: &[UrlTestGroupConfig],
) -> JoinHandle<io::Result<()>> {
    let router: SharedRouter = Arc::new(RwLock::new(Arc::new(ExitRouter::new(
        Arc::new(router),
        vec![],
        urltest,
    ))));
    let outbound = outbound.to_owned();
    tokio::spawn(serve_routed(
        listener,
        router,
        outbound,
        Arc::new(ExitAcl::loopback_only()),
        UdpRelay {
            transport: Arc::new(OsTransport::new()),
            bind: Endpoint::direct(([127, 0, 0, 1], 0)),
        },
        "matrix".into(),
        registry,
    ))
}

/// 断言该出站名在注册表与指标引擎上都记到了非零上下行字节。
fn assert_traffic_recorded(registry: &ConnectionRegistry, engine: &MetricsEngine, outbound: &str) {
    let snapshots = registry.snapshot();
    let record = snapshots
        .iter()
        .find(|snapshot| snapshot.outbound.as_deref() == Some(outbound))
        .unwrap_or_else(|| {
            panic!("no active connection registered for outbound {outbound}: {snapshots:?}")
        });
    assert!(
        record.bytes_up > 0,
        "registry must count upstream bytes for {outbound}: {record:?}"
    );
    assert!(
        record.bytes_down > 0,
        "registry must count downstream bytes for {outbound}: {record:?}"
    );

    let now = now_unix_secs();
    engine.tick_1s(now, None);
    let response = engine.breakdown(
        &BreakdownQuery {
            dim: MetricDimension::Outbound,
            range: TimeRange::Session,
            origin: None,
            outbound: None,
            limit: 32,
            sort: BreakdownSort::Total,
        },
        now,
        &ActiveDimCounts::default(),
    );
    let item = response
        .items
        .iter()
        .find(|item| item.key == outbound)
        .unwrap_or_else(|| {
            panic!("metrics breakdown has no outbound {outbound}: {:?}", response.items)
        });
    assert!(
        item.bytes_up > 0,
        "metrics engine must count upstream bytes for {outbound}: {item:?}"
    );
    assert!(
        item.bytes_down > 0,
        "metrics engine must count downstream bytes for {outbound}: {item:?}"
    );
}

fn domain(host: &str, port: u16) -> Target {
    Target::domain(host, port).expect("valid domain target")
}

// ============================================== 场景 A1：Direct 出站

#[tokio::test]
async fn shared_direct_rejects_local_addresses_even_after_dns() {
    let mock = Arc::new(MockTransport::new());
    let mut router = LineRouter::new();
    let local: SocketAddr = "127.0.0.2:8000".parse().unwrap();
    let metadata: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let _local = mock.listen_addr(local).await.unwrap();
    let _metadata = mock.listen_addr(metadata).await.unwrap();
    router.insert(
        "direct",
        Line::Direct {
            transport: mock.clone(),
            resolver: Some(Arc::new(StaticHostResolver::new([(
                "internal.test".into(),
                metadata.ip(),
            )]))),
        },
    );
    let (addr, server) = spawn_exit_on_mock(
        &mock,
        router,
        "direct",
        Arc::new(ConnectionRegistry::new()),
        &[],
    )
    .await;
    let client = Socks5Client::no_auth(mock, Endpoint::direct(addr));
    for target in [
        Target::Ip(local),
        Target::Ip(metadata),
        domain("internal.test", 80),
    ] {
        assert!(tokio::time::timeout(IO_TIMEOUT, client.connect(&target))
            .await
            .unwrap()
            .is_err());
    }
    server.abort();
}

#[test]
fn http_line_preserves_proxy_tls_setting() {
    let mut http = znet_core::HttpOutbound::new("proxy", Endpoint::loopback(8443));
    for tls in [false, true] {
        http.tls = tls;
        let line = Line::from_outbound(
            Arc::new(MockTransport::new()),
            &znet_core::Outbound::Http(http.clone()),
        )
        .unwrap();
        assert!(matches!(line, Line::Http { tls: enabled, .. } if enabled == tls));
    }
}

#[tokio::test]
async fn direct_outbound_roundtrips_and_records_traffic() {
    let mock = MockTransport::new();
    let (echo_addr, echo_task) = mock_echo_server(&mock).await;
    let transport: Arc<dyn Transport> = Arc::new(mock.clone());

    let mut router = LineRouter::new();
    router.insert(
        "direct",
        Line::Direct {
            transport: Arc::clone(&transport),
            resolver: Some(Arc::new(StaticHostResolver::new([(
                "echo.matrix".to_string(),
                echo_addr.ip(),
            )]))),
        },
    );

    let exit_listener = mock.listen_addr(loopback_port0()).await.expect("bind exit");
    let exit_addr = local_addr(&exit_listener);
    let (registry, engine) = registry_with_metrics();
    let exit_task = spawn_exit(
        exit_listener,
        router,
        "direct",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(
        IO_TIMEOUT,
        client.connect(&domain("echo.matrix", echo_addr.port())),
    )
    .await
    .expect("direct connect timed out")
    .expect("socks5 connect through direct outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "direct");

    exit_task.abort();
    echo_task.abort();
}

// ============================================== 场景 A2：Socks5 出站

#[tokio::test]
async fn socks5_outbound_roundtrips_and_records_traffic() {
    let mock = MockTransport::new();
    let (echo_addr, echo_task) = mock_echo_server(&mock).await;
    let transport: Arc<dyn Transport> = Arc::new(mock.clone());

    let proxy_listener = mock
        .listen_addr(loopback_port0())
        .await
        .expect("bind socks5 upstream");
    let proxy_addr = local_addr(&proxy_listener);
    let proxy = Arc::new(Socks5Server::no_auth(Arc::clone(&transport)));
    let proxy_task = tokio::spawn(async move { proxy.serve(proxy_listener).await });

    let mut router = LineRouter::new();
    router.insert(
        "atrust",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(proxy_addr)),
    );

    let exit_listener = mock.listen_addr(loopback_port0()).await.expect("bind exit");
    let exit_addr = local_addr(&exit_listener);
    let (registry, engine) = registry_with_metrics();
    let exit_task = spawn_exit(
        exit_listener,
        router,
        "atrust",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&Target::Ip(echo_addr)))
        .await
        .expect("socks5 connect timed out")
        .expect("socks5 connect through socks5 outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "atrust");

    exit_task.abort();
    proxy_task.abort();
    echo_task.abort();
}

// ================================= 场景 A2b：两跳链式 PeerExit（上游再经 serve_routed）

#[tokio::test]
async fn socks5_peer_exit_two_hop_chain_roundtrips_and_records_traffic() {
    let mock = MockTransport::new();
    let (echo_addr, echo_task) = mock_echo_server(&mock).await;
    let transport: Arc<dyn Transport> = Arc::new(mock.clone());

    // 第一跳（“对端”）本身就是一台共享出口：它用 Direct 线路转发到回显端。
    let mut peer_router = LineRouter::new();
    peer_router.insert(
        "direct",
        Line::Direct {
            transport: Arc::clone(&transport),
            resolver: None,
        },
    );
    let peer_listener = mock
        .listen_addr(loopback_port0())
        .await
        .expect("bind peer exit");
    let peer_addr = local_addr(&peer_listener);
    let (peer_registry, peer_engine) = registry_with_metrics();
    let peer_task = spawn_exit(
        peer_listener,
        peer_router,
        "direct",
        Arc::clone(&peer_registry),
        &[],
    )
    .await;

    // 第二跳（本机出口）把 PeerExit 当成普通 Socks5 上游。
    let mut router = LineRouter::new();
    router.insert(
        "peer-exit",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(peer_addr)),
    );
    let exit_listener = mock.listen_addr(loopback_port0()).await.expect("bind exit");
    let exit_addr = local_addr(&exit_listener);
    let (registry, engine) = registry_with_metrics();
    let exit_task = spawn_exit(
        exit_listener,
        router,
        "peer-exit",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&Target::Ip(echo_addr)))
        .await
        .expect("two-hop connect timed out")
        .expect("socks5 connect through peer exit");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "peer-exit");
    // 对端那一跳也独立记了一份流量，说明两跳各自的 relay 都跑通了。
    assert_traffic_recorded(&peer_registry, &peer_engine, "direct");

    exit_task.abort();
    peer_task.abort();
    echo_task.abort();
}

/// 起一台“本机共享出口”：入站监听落在 mock 虚拟网上，返回客户端可直接拨号的地址。
async fn spawn_exit_on_mock(
    mock: &MockTransport,
    router: LineRouter,
    outbound: &str,
    registry: Arc<ConnectionRegistry>,
    urltest: &[UrlTestGroupConfig],
) -> (SocketAddr, JoinHandle<io::Result<()>>) {
    let listener = mock.listen_addr(loopback_port0()).await.expect("bind exit");
    let addr = local_addr(&listener);
    let task = spawn_exit(listener, router, outbound, registry, urltest).await;
    (addr, task)
}

// ==================================================== 进程内真实协议服务端

/// 读满 `len` 字节；EOF / 出错时返回已读到的部分，让服务端任务自己收敛。
async fn read_up_to<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match stream.read(&mut buf[filled..]).await {
            Ok(0) => return buf[..filled].to_vec(),
            Ok(n) => filled += n,
            Err(_) => return buf[..filled].to_vec(),
        }
    }
    buf
}

/// 起一个 Shadowsocks 服务端：解掉目标地址块，之后把所有数据块原样回显。
async fn start_ss_echo_server(
    method: CipherMethod,
    password: &'static str,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(loopback_port0()).await.expect("bind ss");
    let addr = listener.local_addr().expect("ss local addr");
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut conn = stream;
                let master = match method.master_key(password) {
                    Ok(master) => master,
                    Err(_) => return,
                };
                let salt = read_up_to(&mut conn, method.salt_len()).await;
                let Ok(mut opener) = ChunkOpener::new(method, &master, &salt) else {
                    return;
                };

                // 第一块是目标地址，读掉即可（本地回显端不关心目标）。
                let len_block = read_up_to(&mut conn, 2 + 16).await;
                if len_block.len() < 2 + 16 {
                    return;
                }
                let Ok(len_plain) = opener.open_chunk_part(&len_block) else {
                    return;
                };
                let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                let target_block = read_up_to(&mut conn, len + 16).await;
                if target_block.len() < len + 16 {
                    return;
                }
                if opener.open_payload_part(&target_block).is_err() {
                    return;
                }

                let Ok(mut sealer) = ChunkSealer::new(method, &master) else {
                    return;
                };
                loop {
                    let len_block = read_up_to(&mut conn, 2 + 16).await;
                    if len_block.len() < 2 + 16 {
                        break;
                    }
                    let Ok(len_plain) = opener.open_chunk_part(&len_block) else {
                        break;
                    };
                    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    let payload = read_up_to(&mut conn, len + 16).await;
                    if payload.len() < len + 16 {
                        break;
                    }
                    let Ok(plain) = opener.open_payload_part(&payload) else {
                        break;
                    };
                    let Ok(sealed) = sealer.seal_chunk(&plain) else {
                        break;
                    };
                    if conn.write_all(&sealed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn self_signed_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server cert");
    TlsAcceptor::from(Arc::new(config))
}

/// 起一个 Trojan (TLS) 服务端：校验 `hex(SHA224(pw))\r\n` 与 CONNECT 头后回显。
async fn start_trojan_echo_server(password: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let acceptor = self_signed_acceptor().await;
    let listener = TcpListener::bind(loopback_port0()).await.expect("bind trojan");
    let addr = listener.local_addr().expect("trojan local addr");
    let expected_hash = password_hash_hex(password);
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let expected_hash = expected_hash.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = [0u8; 56 + 2 + 1];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(&head[..56], expected_hash.as_bytes(), "trojan password hash");
                assert_eq!(&head[56..58], b"\r\n");
                assert_eq!(head[58], 0x01, "CMD_CONNECT");
                let mut atyp = [0u8; 1];
                if tls.read_exact(&mut atyp).await.is_err() {
                    return;
                }
                let addr_len = match atyp[0] {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => {
                        let mut l = [0u8; 1];
                        if tls.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        l[0] as usize
                    }
                    _ => return,
                };
                // 跳过地址 + CRLF（+ 可选 CMD）。
                let mut skip = vec![0u8; addr_len + 2 + 2];
                if tls.read_exact(&mut skip).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn read_vless_request_header<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> (Vec<u8>, Vec<u8>, u8, u16) {
    let mut head = [0u8; 18];
    stream
        .read_exact(&mut head)
        .await
        .expect("vless request head");
    assert_eq!(head[0], 0x00, "vless version");
    let uuid = head[1..17].to_vec();
    let addons_len = head[17] as usize;
    let mut addons = vec![0u8; addons_len];
    if addons_len > 0 {
        stream
            .read_exact(&mut addons)
            .await
            .expect("vless addons");
    }
    let mut cmd_port_atyp = [0u8; 4];
    stream
        .read_exact(&mut cmd_port_atyp)
        .await
        .expect("vless cmd/port/atyp");
    let cmd = cmd_port_atyp[0];
    let port = u16::from_be_bytes([cmd_port_atyp[1], cmd_port_atyp[2]]);
    let addr_len = match cmd_port_atyp[3] {
        0x01 => 4,
        0x03 => 16,
        0x02 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.expect("vless domain len");
            l[0] as usize
        }
        other => panic!("unexpected vless atyp {other}"),
    };
    let mut addr = vec![0u8; addr_len];
    stream.read_exact(&mut addr).await.expect("vless addr");
    (uuid, addons, cmd, port)
}

/// 起一个 VLESS (明文 TCP) 服务端：校验请求头，回 `[0x00, 0x00]` 响应头后回显。
async fn start_vless_echo_server(uuid_hex: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(loopback_port0()).await.expect("bind vless");
    let addr = listener.local_addr().expect("vless local addr");
    let expected_uuid = vless::parse_uuid(uuid_hex).expect("vless uuid");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let (uuid, addons, cmd, _port) = read_vless_request_header(&mut stream).await;
                assert_eq!(uuid, expected_uuid, "vless uuid");
                assert!(addons.is_empty(), "plain vless carries no addons");
                assert_eq!(cmd, vless::CMD_TCP, "vless CMD_TCP");
                stream
                    .write_all(&[0x00, 0x00])
                    .await
                    .expect("vless response header");
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

// ======================================= 场景 A4：Shadowsocks（真实 SsStream）

#[tokio::test]
async fn shadowsocks_outbound_roundtrips_and_records_traffic() {
    let (ss_addr, ss_task) = start_ss_echo_server(CipherMethod::Aes128Gcm, SS_PASSWORD).await;
    let os: Arc<dyn Transport> = Arc::new(OsTransport::new());

    let mut router = LineRouter::new();
    router.insert(
        "hk-ss",
        Line::Shadowsocks {
            transport: Arc::clone(&os),
            server: Endpoint::direct(ss_addr).into(),
            resolver: None,
            cipher: "aes-128-gcm".into(),
            password: SS_PASSWORD.into(),
            udp: false,
        },
    );

    let mock = MockTransport::new();
    let (registry, engine) = registry_with_metrics();
    let (exit_addr, exit_task) = spawn_exit_on_mock(
        &mock,
        router,
        "hk-ss",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let transport: Arc<dyn Transport> = Arc::new(mock);
    let client = Socks5Client::no_auth(transport, Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&domain("echo.matrix", 80)))
        .await
        .expect("shadowsocks connect timed out")
        .expect("socks5 connect through shadowsocks outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "hk-ss");

    exit_task.abort();
    ss_task.abort();
}

// ====================================== 场景 A5：Trojan（真实 TrojanStream + TLS）

#[tokio::test]
async fn trojan_outbound_roundtrips_and_records_traffic() {
    let (trojan_addr, trojan_task) = start_trojan_echo_server(TROJAN_PASSWORD).await;
    let os: Arc<dyn Transport> = Arc::new(OsTransport::new());

    let mut router = LineRouter::new();
    router.insert(
        "jp-trojan",
        Line::Trojan {
            transport: Arc::clone(&os),
            server: Endpoint::direct(trojan_addr).into(),
            resolver: None,
            password: TROJAN_PASSWORD.into(),
            sni: Some("localhost".into()),
            skip_cert_verify: true,
            alpn: vec![],
            ws_path: None,
            ws_host: None,
            udp: false,
        },
    );

    let mock = MockTransport::new();
    let (registry, engine) = registry_with_metrics();
    let (exit_addr, exit_task) = spawn_exit_on_mock(
        &mock,
        router,
        "jp-trojan",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let transport: Arc<dyn Transport> = Arc::new(mock);
    let client = Socks5Client::no_auth(transport, Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&domain("echo.matrix", 443)))
        .await
        .expect("trojan connect timed out")
        .expect("socks5 connect through trojan outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "jp-trojan");

    exit_task.abort();
    trojan_task.abort();
}

// ============================ 场景 A6：VLESS（真实 VlessPlainStream，明文 TCP）

#[tokio::test]
async fn vless_outbound_roundtrips_and_records_traffic() {
    let (vless_addr, vless_task) = start_vless_echo_server(VLESS_UUID).await;
    let os: Arc<dyn Transport> = Arc::new(OsTransport::new());

    let mut router = LineRouter::new();
    router.insert(
        "us-vless",
        Line::Vless {
            transport: Arc::clone(&os),
            server: Endpoint::direct(vless_addr).into(),
            resolver: None,
            uuid: VLESS_UUID.into(),
            flow: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            alpn: vec![],
            ws_path: None,
            ws_host: None,
            udp: false,
        },
    );

    let mock = MockTransport::new();
    let (registry, engine) = registry_with_metrics();
    let (exit_addr, exit_task) = spawn_exit_on_mock(
        &mock,
        router,
        "us-vless",
        Arc::clone(&registry),
        &[],
    )
    .await;

    let transport: Arc<dyn Transport> = Arc::new(mock);
    let client = Socks5Client::no_auth(transport, Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&domain("echo.matrix", 80)))
        .await
        .expect("vless connect timed out")
        .expect("socks5 connect through vless outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    assert_traffic_recorded(&registry, &engine, "us-vless");

    exit_task.abort();
    vless_task.abort();
}

// ============ 场景 A7：URLTest 组（复现 `sub:pokemon`：出口名指向订阅测速组）

/// 模拟订阅测速：固定延迟的探测实现，`hk-ss` 更快。
struct PreferSsProber;

impl Prober for PreferSsProber {
    fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
        Box::pin(async move {
            Ok(Duration::from_millis(if node == "hk-ss" { 5 } else { 40 }))
        })
    }
}

#[tokio::test]
async fn urltest_group_outbound_roundtrips_and_records_traffic() {
    // 组内两个成员都是真实可拨号的代理节点：SS（真实加密流）+ Socks5。
    let (ss_addr, ss_task) = start_ss_echo_server(CipherMethod::Aes128Gcm, SS_PASSWORD).await;
    let mock = MockTransport::new();
    // 备用节点的回显端：只有测速把首选节点判为不可用时才会走到这里。
    let (_echo_addr, echo_task) = mock_echo_server(&mock).await;
    let transport: Arc<dyn Transport> = Arc::new(mock.clone());

    let proxy_listener = mock
        .listen_addr(loopback_port0())
        .await
        .expect("bind socks5 node");
    let proxy_addr = local_addr(&proxy_listener);
    let proxy = Arc::new(Socks5Server::no_auth(Arc::clone(&transport)));
    let proxy_task = tokio::spawn(async move { proxy.serve(proxy_listener).await });

    let os: Arc<dyn Transport> = Arc::new(OsTransport::new());
    let mut router = LineRouter::new();
    router.insert(
        "hk-ss",
        Line::Shadowsocks {
            transport: Arc::clone(&os),
            server: Endpoint::direct(ss_addr).into(),
            resolver: None,
            cipher: "aes-128-gcm".into(),
            password: SS_PASSWORD.into(),
            udp: false,
        },
    );
    router.insert(
        "sg-socks",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(proxy_addr)),
    );

    let nodes = vec!["hk-ss".to_string(), "sg-socks".to_string()];
    let test = Arc::new(UrlTest::new(
        nodes.clone(),
        Arc::new(PreferSsProber),
        UrlTestConfig {
            interval: Duration::from_secs(300),
            timeout: Duration::from_secs(2),
            max_failures: 1,
        },
    ));
    router.insert_urltest("pokemon", nodes.clone(), Arc::clone(&test));
    test.run_once().await;
    assert_eq!(
        router.resolve_node("pokemon").as_deref(),
        Some("hk-ss"),
        "urltest group must resolve to the lowest-latency member"
    );

    let groups = vec![UrlTestGroupConfig {
        name: "pokemon".into(),
        nodes,
        url: "http://cp.cloudflare.com/generate_204".into(),
        interval_secs: 300,
        timeout_millis: 2000,
        max_failures: 1,
    }];
    let (registry, engine) = registry_with_metrics();
    let (exit_addr, exit_task) = spawn_exit_on_mock(
        &mock,
        router,
        "pokemon",
        Arc::clone(&registry),
        &groups,
    )
    .await;

    let client = Socks5Client::no_auth(Arc::clone(&transport), Endpoint::direct(exit_addr));
    let mut conn = tokio::time::timeout(IO_TIMEOUT, client.connect(&domain("echo.matrix", 80)))
        .await
        .expect("urltest group connect timed out")
        .expect("socks5 connect through urltest group outbound");

    echo_roundtrip(&mut conn, PAYLOAD).await;
    // 流量必须记在组名上（与 `sub:pokemon` 场景一致），而不是具体节点名。
    assert_traffic_recorded(&registry, &engine, "pokemon");

    exit_task.abort();
    proxy_task.abort();
    ss_task.abort();
    echo_task.abort();
}

// ============ 场景 B：不可拆分（split_conn() == None）的上游必须给失败码

/// 包一层**不实现** `split_conn` 的连接：默认实现返回 `None`。
struct NoSplitConn(BoxStreamConn);

impl StreamConn for NoSplitConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.0.read(buf).await })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.write_all(buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.0.shutdown().await })
    }
}

/// 故意不支持双向拆分的传输：`dial` 出来的连接一律 `split_conn() == None`。
struct NoSplitTransport {
    inner: MockTransport,
}

impl NoSplitTransport {
    fn new(net: znet_transport::MockNet) -> Self {
        Self {
            inner: MockTransport::with_net(net),
        }
    }
}

impl Transport for NoSplitTransport {
    fn name(&self) -> &str {
        "no-split"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            let addr = dst.as_socket_addr().ok_or_else(|| {
                NetError::Unsupported("no-split transport only carries direct endpoints".into())
            })?;
            let conn = self.inner.dial_addr(addr).await?;
            Ok(Box::new(NoSplitConn(conn)) as BoxStreamConn)
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        self.inner.listen(local)
    }

    fn bind_udp(
        &self,
        local: Endpoint,
    ) -> BoxFuture<'_, NetResult<Box<dyn znet_transport::Datagram>>> {
        self.inner.bind_udp(local)
    }
}

#[tokio::test]
async fn unsplittable_upstream_is_rejected_before_success_reply() {
    let mock = MockTransport::new();
    let (echo_addr, echo_task) = mock_echo_server(&mock).await;
    let no_split: Arc<dyn Transport> = Arc::new(NoSplitTransport::new(mock.net()));

    let mut router = LineRouter::new();
    router.insert(
        "direct",
        Line::Direct {
            transport: Arc::clone(&no_split),
            resolver: None,
        },
    );

    let (exit_addr, exit_task) =
        spawn_exit_on_mock(&mock, router, "direct", Arc::new(ConnectionRegistry::new()), &[]).await;

    let mut client = mock
        .dial_addr(exit_addr)
        .await
        .expect("dial exit listener");
    client.write_all(&[5, 1, 0]).await.expect("socks5 greeting");
    let mut method = [0u8; 2];
    read_exact_stream(&mut client, &mut method).await;
    assert_eq!(method, [5, 0], "exit must accept no-auth");

    let mut request = vec![5, 1, 0, 1, 192, 0, 2, 9];
    request.extend_from_slice(&echo_addr.port().to_be_bytes());
    client
        .write_all(&request)
        .await
        .expect("socks5 CONNECT request");

    let mut reply = [0u8; 10];
    read_exact_stream(&mut client, &mut reply).await;
    assert_eq!(reply[0], 5, "socks5 reply version");
    assert_ne!(
        reply[1], 0,
        "a split-less upstream must never produce a fake success reply"
    );
    assert_eq!(
        reply[1], 1,
        "expected SOCKS5 general failure for unsplittable upstream, got {reply:?}"
    );
    let mut tail = [0u8; 1];
    assert_eq!(
        client.read(&mut tail).await.expect("read after rejection"),
        0,
        "the exit must close the connection right after the failure reply"
    );

    exit_task.abort();
    echo_task.abort();
}
