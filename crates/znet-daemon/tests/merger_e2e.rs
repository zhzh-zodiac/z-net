//! Wave 2.5 全链路端到端合流测试。
//!
//! 一条链路完整覆盖：
//!
//! ```text
//! 内网域名 DNS 查询 -> fake-ip 应答 -> TCP 包进 TcpTerminator
//!   -> 反查域名、按进程命中「公司内网」场景 -> SOCKS5 ATYP=3 透传域名到 docker-atrust
//!   -> 关闭场景 -> 存量连接收敛断开 -> 新连接回退默认线路
//! ```
//!
//! 全部跑在 `MockTransport` 上，不依赖真实网络、EasyTier 或 root。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
    TcpSeqNumber,
};
use tokio::sync::mpsc;
use znet_core::{Endpoint, Target};
use znet_daemon::config::ZnetConfig;
use znet_daemon::conns::ConnectionRegistry;
use znet_daemon::forward::TcpRelay;
use znet_daemon::pipeline::{DnsAction, SceneRouter};
use znet_daemon::runtime::Runtime;
use znet_daemon::DaemonState;
use znet_platform::{PlatformError, ProcessMatch, ProcessResolver, SocketKey, SocketProto};
use znet_proxy::Socks5Server;
use znet_stack::dns::build_a_query;
use znet_stack::{build_udp, parse_udp};
use znet_transport::{MockNet, MockTransport, StreamAcceptor, StreamConn, Transport};

const CLIENT: (u8, u8, u8, u8) = (10, 0, 0, 2);
const CLIENT_PORT: u16 = 40_000;
const SERVER_PORT: u16 = 443;
const DOMAIN: &str = "intranet.corp.example.com";
/// fake-ip 分配与查询共用同一个时间点，避免 TTL 干扰断言。
const NOW: i64 = 10_000;

fn config_toml() -> &'static str {
    r#"
[network]
instance_name = "e2e"
network_name = "e2e-net"
virtual_ipv4 = "10.144.0.3/24"

[daemon]
default_exit = "default-proxy"
process_matching = false

[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"

[[outbounds]]
name = "default-proxy"
type = "socks5"
server = "127.0.0.1:1081"

[[scenes]]
id = "company"
name = "公司内网"
enabled = true
outbound = "atrust"
rules = ["DOMAIN-SUFFIX,corp.example.com"]
fake_ip_filter = ["login.corp.example.com"]
"#
}

/// 在 Mock 网上起一个「docker-atrust」：完成 SOCKS5 协商、上报目标、回显数据。
async fn spawn_socks5_echo(net: MockNet, addr: SocketAddr) -> mpsc::Receiver<Target> {
    let (tx, rx) = mpsc::channel(8);
    let transport: Arc<dyn Transport> = Arc::new(MockTransport::with_net(net));
    let mut acceptor = transport
        .listen(Endpoint::direct(addr))
        .await
        .expect("bind mock socks5");
    tokio::spawn(async move {
        while let Ok((mut conn, _peer)) = acceptor.accept().await {
            let server = Socks5Server::no_auth(Arc::clone(&transport));
            let request = match server.negotiate(&mut conn).await {
                Ok(request) => request,
                Err(_) => continue,
            };
            if tx.send(request.target.clone()).await.is_err() {
                return;
            }
            // SOCKS5 成功应答：VER=5 REP=0 RSV=0 ATYP=1 BND.ADDR=0.0.0.0 BND.PORT=0。
            if conn
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
            {
                continue;
            }
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(len) => {
                            if conn.write_all(&buf[..len]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    rx
}

#[allow(clippy::too_many_arguments)]
fn build_tcp(
    src: (u8, u8, u8, u8),
    dst: (u8, u8, u8, u8),
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: Option<u32>,
    control: TcpControl,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|ack| TcpSeqNumber(ack as i32)),
        window_len: 65_535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::new(src.0, src.1, src.2, src.3),
        dst_addr: Ipv4Address::new(dst.0, dst.1, dst.2, dst.3),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip_repr.emit(&mut ip, &Default::default());
        let header_len = ip_repr.buffer_len();
        let mut tcp = TcpPacket::new_unchecked(&mut buf[header_len..]);
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(ip_repr.src_addr),
            &IpAddress::Ipv4(ip_repr.dst_addr),
            &Default::default(),
        );
    }
    buf
}

fn syn_ack_of(packet: &[u8]) -> u32 {
    let ip = Ipv4Packet::new_checked(packet).expect("valid ipv4");
    let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
    assert!(tcp.syn() && tcp.ack(), "expected SYN-ACK");
    tcp.seq_number().0 as u32
}

fn payloads(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    packets
        .iter()
        .filter_map(|packet| {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            if tcp.payload().is_empty() {
                None
            } else {
                Some(tcp.payload().to_vec())
            }
        })
        .collect()
}

/// 完成三次握手，返回服务端初始序号。
async fn handshake(
    relay: &mut TcpRelay,
    server: (u8, u8, u8, u8),
    client_port: u16,
    now: i64,
) -> u32 {
    // 先推进一次时间：`TcpTerminator` 的监听创建时间取自上一次 poll，
    // 首次 feed 前必须让时钟对齐，否则监听会被 10s 超时立即回收。
    relay.pump(now).await.expect("warm up terminator clock");
    let syn = build_tcp(
        CLIENT,
        server,
        client_port,
        SERVER_PORT,
        1_000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, now).await.expect("syn");
    assert_eq!(relay.pending(), 1, "SYN must create a pending listener");
    let server_seq = syn_ack_of(&outgoing[0]);
    let ack = build_tcp(
        CLIENT,
        server,
        client_port,
        SERVER_PORT,
        1_001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    relay.on_packet(ack, now + 1).await.expect("ack");
    assert_eq!(
        relay.active(),
        1,
        "connection should be established; stats={:?} tuples={:?}",
        relay.stats(),
        relay.established_tuples()
    );
    server_seq
}

#[tokio::test]
async fn async_process_scene_routes_fake_ip_as_atyp3_and_converges() {
    struct GatedResolver {
        started: mpsc::UnboundedSender<SocketKey>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ProcessResolver for GatedResolver {
        fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
            self.started.send(*key).unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .map_err(std::io::Error::other)?;
            Ok(Some(ProcessMatch::new(42, "Browser", "/bin/Browser")))
        }
    }

    let (started, mut lookups) = mpsc::unbounded_channel();
    let (release, gate) = std::sync::mpsc::channel();
    let net = MockNet::new();
    let transport: Arc<dyn Transport> = Arc::new(MockTransport::with_net(net.clone()));
    let mut atrust = spawn_socks5_echo(net.clone(), "127.0.0.1:1080".parse().unwrap()).await;
    let mut fallback = spawn_socks5_echo(net.clone(), "127.0.0.1:1081".parse().unwrap()).await;

    let config = ZnetConfig::parse(
        &config_toml().replace("DOMAIN-SUFFIX,corp.example.com", "PROCESS-NAME,Browser"),
    )
    .expect("config parses");
    let runtime =
        Arc::new(Runtime::build(config, Arc::clone(&transport)).expect("runtime assembles"));

    // 1) DNS:53 -> fake-ip 应答，且反查表能还原域名。
    let interceptor = runtime.dns_interceptor();
    let query = build_a_query(0xbeef, DOMAIN);
    let dns_packet = build_udp(
        "10.0.0.2:40000".parse().unwrap(),
        "10.0.0.1:53".parse().unwrap(),
        &query,
    )
    .expect("dns query packet");
    let DnsAction::Respond(reply) = interceptor.handle(&dns_packet, NOW) else {
        panic!("expected a fake-ip DNS response");
    };
    let reply_udp = parse_udp(&reply).expect("udp reply");
    assert_eq!(reply_udp.src, "10.0.0.1:53".parse().unwrap());
    assert_eq!(reply_udp.dst, "10.0.0.2:40000".parse().unwrap());

    let fake_ip = runtime
        .dns()
        .lookup_ip(DOMAIN, NOW)
        .expect("domain should own a fake ip");
    assert_eq!(
        runtime.dns().lookup_domain(fake_ip),
        Some(DOMAIN.to_owned())
    );
    let server = match fake_ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            (octets[0], octets[1], octets[2], octets[3])
        }
        IpAddr::V6(_) => panic!("fake ip must be v4"),
    };

    // 2) 在 TCP 建连任务中查询归属，查完再登记场景并拨 SOCKS5。
    let registry = Arc::new(ConnectionRegistry::new());
    let state = Arc::new(
        DaemonState::new()
            .with_registry(Arc::clone(&registry))
            .with_scenes(runtime.config().scenes()),
    );
    let scene_router = SceneRouter::new(
        Arc::clone(runtime.rules()),
        Arc::new(GatedResolver {
            started,
            release: std::sync::Mutex::new(gate),
        }),
        Arc::clone(runtime.dns()),
    );
    let mut relay = TcpRelay::new(Arc::clone(runtime.router()), Arc::clone(&registry))
        .with_local(std::net::Ipv4Addr::new(192, 0, 2, 1))
        .with_scene_router(Arc::new(scene_router));

    let mut now = NOW + 10;
    let server_seq = handshake(&mut relay, server, CLIENT_PORT, now).await;
    let key = tokio::time::timeout(Duration::from_secs(1), lookups.recv())
        .await
        .expect("process lookup starts after handshake")
        .unwrap();
    assert_eq!(
        key,
        SocketKey::connection(
            SocketProto::Tcp,
            "10.0.0.2:40000".parse().unwrap(),
            SocketAddr::new(fake_ip, SERVER_PORT),
        )
    );
    let pending = registry.snapshot();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].outbound.is_none());
    assert!(atrust.try_recv().is_err());
    relay
        .pump(now + 2)
        .await
        .expect("relay keeps pumping while the resolver waits");
    release.send(()).unwrap();
    now += 10;

    let data = build_tcp(
        CLIENT,
        server,
        CLIENT_PORT,
        SERVER_PORT,
        1_001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        b"ping-company",
    );
    relay.on_packet(data, now).await.expect("data");

    let mut echoed = Vec::new();
    for _ in 0..200 {
        now += 10;
        let outgoing = relay.pump(now).await.expect("pump");
        let mut got = payloads(&outgoing);
        if !got.is_empty() {
            echoed.append(&mut got);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(echoed.concat(), b"ping-company");

    // docker-atrust 必须收到**域名**（ATYP=3），而不是 fake IP。
    let target = atrust.recv().await.expect("atrust should be dialed");
    assert_eq!(
        target,
        Target::domain(DOMAIN, SERVER_PORT).unwrap(),
        "SOCKS5 must carry the domain, not the fake ip"
    );

    // 连接记录里能看到命中的场景与线路。
    let snapshot = registry.snapshot();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].id, pending[0].id);
    assert_eq!(snapshot[0].scene.as_deref(), Some("company"));
    assert_eq!(snapshot[0].outbound.as_deref(), Some("atrust"));

    // 3) 场景开关关闭：存量长连接收敛断开，规则表热更新。
    let outcome = state
        .toggle_scene("company", Some(false))
        .expect("toggle scene");
    assert!(outcome.changed);
    assert!(outcome.connections_cancelled >= 1, "{outcome:?}");
    runtime
        .rules()
        .reload(&state.scenes(), runtime.config().default_exit())
        .expect("hot reload rules");

    for _ in 0..200 {
        now += 10;
        relay.pump(now).await.expect("pump");
        if relay.active() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(relay.active(), 0, "existing connection must be converged");
    assert!(registry.is_empty());

    // 4) 新连接回退默认线路，且仍然以域名透传（ATYP=3）。
    let server_seq = handshake(&mut relay, server, CLIENT_PORT + 1, now).await;
    now += 10;
    let data = build_tcp(
        CLIENT,
        server,
        CLIENT_PORT + 1,
        SERVER_PORT,
        1_001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        b"ping-default",
    );
    relay.on_packet(data, now).await.expect("new data");

    let target = tokio::time::timeout(Duration::from_secs(1), fallback.recv())
        .await
        .expect("default proxy should be dialed after scene toggle")
        .unwrap();
    assert_eq!(target, Target::domain(DOMAIN, SERVER_PORT).unwrap());
    assert!(
        atrust.try_recv().is_err(),
        "disabled scene must not receive a new connection"
    );

    let snapshot = registry.snapshot();
    assert_eq!(snapshot.len(), 1);
    assert!(snapshot[0].scene.is_none(), "fallback has no scene");
    assert_eq!(snapshot[0].outbound.as_deref(), Some("default-proxy"));
}

/// 反向用例：`fake-ip-filter` 命中的域名必须直通真实 DNS，不产生假 IP。
#[tokio::test]
async fn fake_ip_filter_bypasses_corp_domains_declared_in_scene() {
    let net = MockNet::new();
    let transport: Arc<dyn Transport> = Arc::new(MockTransport::with_net(net));
    let config = ZnetConfig::parse(config_toml()).expect("config parses");
    let runtime = Runtime::build(config, transport).expect("runtime assembles");
    let interceptor = runtime.dns_interceptor();
    let query = build_a_query(0x1234, "login.corp.example.com");
    let packet = build_udp(
        "10.0.0.2:40000".parse().unwrap(),
        "10.0.0.1:53".parse().unwrap(),
        &query,
    )
    .unwrap();
    assert_eq!(
        interceptor.handle(&packet, NOW),
        DnsAction::PassThrough,
        "filtered domain must be forwarded to the real upstream"
    );
    assert!(runtime
        .dns()
        .lookup_ip("login.corp.example.com", NOW)
        .is_none());
}
