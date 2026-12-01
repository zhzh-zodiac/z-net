//! `znet-stack` 端到端测试。
//!
//! 重点复现并验证参考实现的缺陷：**同一目标 IP:Port 的并发 TCP 连接**必须全部
//! 握手成功。这里不依赖真实网络，全部用手工构造的 IPv4 + TCP 报文驱动终结器。
//!
//! UDP 部分在 `MockTransport` 的虚拟网上跑完整的 NAT 往返。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use smoltcp::wire::{
    IpAddress, IpProtocol as WireProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber,
};
use znet_core::Endpoint;
use znet_stack::nat::{UdpKey, UdpNat};
use znet_stack::udp::{build_udp, parse_udp, UDP_MTU};
use znet_stack::{StackError, TcpEvent, TcpTerminator};
use znet_transport::{MockTransport, Transport};

/// 构造一个完整的 IPv4 + TCP 报文（校验和由 smoltcp 计算）。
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
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: 65535,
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
        next_header: WireProtocol::Tcp,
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

/// 从回程包里取出 `(目的端口 = 客户端源端口, 服务器 seq)`。
fn syn_ack_of(packet: &[u8]) -> (u16, u32) {
    let ip = Ipv4Packet::new_checked(packet).expect("valid ipv4");
    let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
    assert!(tcp.syn() && tcp.ack(), "expected SYN-ACK");
    (tcp.dst_port(), tcp.seq_number().0 as u32)
}

const CLIENT: (u8, u8, u8, u8) = (10, 0, 0, 2);
const SERVER: (u8, u8, u8, u8) = (1, 2, 3, 4);
const SERVER_PORT: u16 = 443;

/// 每个四元组独占一条监听通道：同一目标 10 条并发连接必须全部握手成功。
#[test]
fn ten_concurrent_syns_to_same_target_all_establish() {
    let mut terminator = TcpTerminator::new();

    // 1) 10 条纯 SYN，目的地址/端口完全相同，只有客户端源端口不同。
    let mut client_ports = Vec::new();
    for i in 0..10u16 {
        let src_port = 40_000 + i;
        client_ports.push(src_port);
        let syn = build_tcp(
            CLIENT,
            SERVER,
            src_port,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        terminator.feed(syn);
    }

    let events = terminator.poll(1);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, TcpEvent::Established { .. })),
        "ACK 之前不应建立连接"
    );

    // 2) 收集 10 个 SYN-ACK，按客户端源端口索引服务器初始序号。
    let outgoing = terminator.take_outgoing();
    assert_eq!(
        outgoing.len(),
        10,
        "同一目标 10 条连接应各自回一个 SYN-ACK，实际 {}",
        outgoing.len()
    );
    let mut server_seq_by_client: HashMap<u16, u32> = HashMap::new();
    for packet in &outgoing {
        let (dst_port, server_seq) = syn_ack_of(packet);
        let previous = server_seq_by_client.insert(dst_port, server_seq);
        assert!(previous.is_none(), "客户端端口 {dst_port} 收到重复 SYN-ACK");
    }
    for port in &client_ports {
        assert!(
            server_seq_by_client.contains_key(port),
            "客户端端口 {port} 没有收到 SYN-ACK"
        );
    }

    // 3) 逐条回 ACK 完成握手。
    for src_port in &client_ports {
        let server_seq = server_seq_by_client[src_port];
        let ack = build_tcp(
            CLIENT,
            SERVER,
            *src_port,
            SERVER_PORT,
            1001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        terminator.feed(ack);
    }
    let events = terminator.poll(2);
    let established: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            TcpEvent::Established { tuple, .. } => Some(*tuple),
            _ => None,
        })
        .collect();
    assert_eq!(
        established.len(),
        10,
        "10 条并发连接都应完成握手，实际 {}",
        established.len()
    );
    assert_eq!(terminator.established_count(), 10);
    assert_eq!(terminator.pending_count(), 0);

    // 4) 四元组必须互不相同，且服务器侧都指向同一目标。
    let mut tuples: Vec<_> = terminator.established_tuples();
    tuples.sort_by_key(|t| t.client.port());
    tuples.dedup();
    assert_eq!(tuples.len(), 10, "每条连接必须占一个独立四元组");
    for tuple in &tuples {
        assert_eq!(tuple.server.to_string(), "1.2.3.4:443");
        assert_eq!(tuple.client.ip().to_string(), "10.0.0.2");
    }
}

/// 四条连接中的任意一条都可以独立收发数据，互不干扰。
#[test]
fn per_connection_data_round_trip() {
    let mut terminator = TcpTerminator::new();
    let client_port = 41_000u16;

    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        2000,
        None,
        TcpControl::Syn,
        &[],
    );
    terminator.feed(syn);
    terminator.poll(1);
    let outgoing = terminator.take_outgoing();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);

    let ack = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        2001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    terminator.feed(ack);
    let events = terminator.poll(2);
    let handle = events
        .iter()
        .find_map(|e| match e {
            TcpEvent::Established { handle, .. } => Some(*handle),
            _ => None,
        })
        .expect("connection established");
    terminator.take_outgoing(); // 丢掉纯 ACK

    // 客户端上行数据。
    let data = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        2001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        b"hello stack",
    );
    terminator.feed(data);
    let events = terminator.poll(3);
    let received: Vec<u8> = events
        .iter()
        .filter_map(|e| match e {
            TcpEvent::Data { data, .. } => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(received, b"hello stack");

    // 代理回写。
    assert_eq!(terminator.send_to(handle, b"reply"), 5);
    terminator.take_outgoing();
    terminator.poll(4);
    let outgoing = terminator.take_outgoing();
    assert!(!outgoing.is_empty(), "回写应产生下行 TCP 段");
    let ip = Ipv4Packet::new_checked(&outgoing[0]).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(tcp.payload(), b"reply");
    assert_eq!(tcp.dst_port(), client_port);
    assert_eq!(tcp.src_port(), SERVER_PORT);
}

/// 非纯 SYN（SYN+ACK、普通 ACK）不能被当成新连接。
#[test]
fn non_syn_packets_do_not_create_connections() {
    let mut terminator = TcpTerminator::new();
    let syn_ack = build_tcp(
        CLIENT,
        SERVER,
        42_000,
        SERVER_PORT,
        3000,
        Some(1),
        TcpControl::Syn,
        &[],
    );
    // 手工把 ACK 位置 1 改为 SYN+ACK：smoltcp 的 TcpControl 只有一个值，
    // 因此这里直接改标志位，模拟对端发来的 SYN-ACK。
    let mut syn_ack = syn_ack;
    let tcp_offset = 20;
    syn_ack[tcp_offset + 13] |= 0x10;
    terminator.feed(syn_ack);

    let plain_ack = build_tcp(
        CLIENT,
        SERVER,
        42_001,
        SERVER_PORT,
        3001,
        Some(1),
        TcpControl::None,
        &[],
    );
    terminator.feed(plain_ack);
    terminator.poll(1);

    assert_eq!(terminator.established_count(), 0);
    assert_eq!(terminator.pending_count(), 0);
    // 未匹配到四元组的非 SYN 包，smoltcp 可能回 RST；但绝不能回 SYN-ACK。
    for packet in terminator.take_outgoing() {
        let ip = Ipv4Packet::new_checked(&packet).expect("valid ipv4");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
        assert!(!tcp.syn(), "非纯 SYN 不应触发握手");
    }
}

/// UDP NAT：1200 字节数据报完整往返。
#[tokio::test]
async fn udp_nat_round_trip_1200_bytes() {
    let transport = Arc::new(MockTransport::new());
    let echo_addr: SocketAddr = "1.2.3.4:53".parse().unwrap();
    let mut echo = transport
        .bind_udp(Endpoint::direct(echo_addr))
        .await
        .expect("bind echo");

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2000];
        let (len, from) = echo.recv_from(&mut buf).await.expect("echo recv");
        let payload = buf[..len].to_vec();
        echo.send_to(&payload, from).await.expect("echo send");
    });

    let mut nat = UdpNat::new(transport.clone());
    let client: SocketAddr = "10.0.0.2:53000".parse().unwrap();
    let payload = vec![0x42u8; UDP_MTU];
    let packet = build_udp(client, echo_addr, &payload).unwrap();
    let datagram = parse_udp(&packet).unwrap();

    let written = nat.outbound(&datagram, 0).await.expect("nat outbound");
    assert_eq!(written, UDP_MTU);
    assert_eq!(nat.len(), 1);

    let key = UdpKey::new(client, echo_addr);
    assert_eq!(
        nat.local_endpoint(&key)
            .and_then(|ep| ep.as_socket_addr())
            .map(|addr| addr.port() != 0),
        Some(true),
        "出站通道应拿到真实本地端口"
    );

    let reply = tokio::time::timeout(Duration::from_secs(5), nat.inbound(key, 1))
        .await
        .expect("nat inbound timeout")
        .expect("nat inbound");
    let reply = parse_udp(&reply).unwrap();
    assert_eq!(reply.src, echo_addr);
    assert_eq!(reply.dst, client);
    assert_eq!(reply.payload.len(), UDP_MTU);
    assert!(reply.payload.iter().all(|b| *b == 0x42));
}

/// 超过 MTU 的上行必须显式报错，不能悄悄发出半包。
#[tokio::test]
async fn udp_nat_rejects_oversized_datagram() {
    let transport = Arc::new(MockTransport::new());
    let mut nat = UdpNat::new(transport);
    let client: SocketAddr = "10.0.0.2:53001".parse().unwrap();
    let remote: SocketAddr = "1.2.3.4:53".parse().unwrap();
    let packet = build_udp(client, remote, &vec![0u8; UDP_MTU + 1]);
    // 构造阶段就会被 MTU 校验拦住。
    assert!(matches!(
        packet,
        Err(StackError::DatagramTooLarge {
            len,
            mtu
        }) if len == UDP_MTU + 1 && mtu == UDP_MTU
    ));

    // 绕过构造器直接塞一个超长 UdpDatagram，验证 NAT 层同样拒绝。
    let datagram = znet_stack::UdpDatagram {
        src: client,
        dst: remote,
        payload: vec![0u8; UDP_MTU + 1],
    };
    let err = nat.outbound(&datagram, 0).await.unwrap_err();
    assert!(matches!(err, StackError::DatagramTooLarge { .. }));
    assert_eq!(nat.len(), 0, "被拒绝的数据报不应创建会话");
}

/// 空闲会话按超时回收。
#[tokio::test]
async fn udp_nat_purges_idle_sessions() {
    let transport = Arc::new(MockTransport::new());
    let mut echo = transport
        .bind_udp(Endpoint::direct(
            "1.2.3.4:5353".parse::<SocketAddr>().unwrap(),
        ))
        .await
        .unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64];
        if echo.recv_from(&mut buf).await.is_ok() {
            let len = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            let _ = echo
                .send_to(
                    &buf[..len],
                    Endpoint::direct("10.0.0.2:53002".parse::<SocketAddr>().unwrap()),
                )
                .await;
        }
    });

    let mut nat = UdpNat::with_idle_timeout(transport, 1_000);
    let client: SocketAddr = "10.0.0.2:53002".parse().unwrap();
    let remote: SocketAddr = "1.2.3.4:5353".parse().unwrap();
    let datagram = znet_stack::UdpDatagram {
        src: client,
        dst: remote,
        payload: b"hi".to_vec(),
    };
    nat.outbound(&datagram, 100).await.unwrap();
    assert_eq!(nat.len(), 1);

    assert_eq!(nat.purge_idle(500), 0);
    assert_eq!(nat.purge_idle(1_200), 1);
    assert!(nat.is_empty());
}
