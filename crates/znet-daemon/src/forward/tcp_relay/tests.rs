use super::super::{
    tests::{registry, spawn_echo, spawn_socks5, transport, HangingDialTransport},
    Line,
};
use super::*;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
    TcpSeqNumber,
};
use std::net::SocketAddr;
use znet_core::Endpoint;
use znet_transport::{MockTransport, StreamAcceptor, Transport};

const CLIENT: (u8, u8, u8, u8) = (10, 0, 0, 2);
const SERVER: (u8, u8, u8, u8) = (1, 2, 3, 4);
const SERVER_PORT: u16 = 443;

/// 构造完整的 IPv4 + TCP 报文（校验和交给 smoltcp）。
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

fn syn_ack_of(packet: &[u8]) -> (u16, u32) {
    let ip = Ipv4Packet::new_checked(packet).expect("valid ipv4");
    let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
    assert!(tcp.syn() && tcp.ack(), "expected SYN-ACK");
    (tcp.dst_port(), tcp.seq_number().0 as u32)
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

#[tokio::test]
async fn tcp_relay_forwards_through_socks5_line_end_to_end() {
    let transport = transport();
    let echo_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
    spawn_echo(&transport, echo_addr).await;
    let socks_addr: SocketAddr = "127.0.0.1:1080".parse().unwrap();
    spawn_socks5(&transport, socks_addr).await;

    let mut router = LineRouter::new();
    router.insert(
        "atrust",
        Line::socks5(Arc::clone(&transport), Endpoint::direct(socks_addr)),
    );
    router.set_default("atrust");

    let (registry, purge) = registry();
    let mut relay =
        TcpRelay::new(Arc::new(router), Arc::clone(&registry)).with_scene("company-vpn");

    // 1) SYN -> SYN-ACK
    let client_port = 41_000u16;
    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, 1).await.unwrap();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);

    // 2) ACK -> 连接建立（拨号真实经过 MockTransport 上的 SOCKS5 服务端）
    let ack = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    relay.on_packet(ack, 2).await.unwrap();
    assert_eq!(relay.active(), 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        while relay.stats().established == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SOCKS5 dial completes");
    assert_eq!(relay.stats().established, 1);
    assert_eq!(registry.len(), 1, "连接必须登记进注册表");

    // 3) 上行数据 -> 上游 echo -> 下行数据回到 TUN
    let data = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        b"hello relay",
    );
    relay.on_packet(data, 3).await.unwrap();

    let mut received = Vec::new();
    for tick in 0..200 {
        let outgoing = relay.pump(10 + tick).await.unwrap();
        let mut got = payloads(&outgoing);
        if !got.is_empty() {
            received.append(&mut got);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(received.concat(), b"hello relay");
    assert!(relay.stats().bytes_up >= 11);
    assert!(relay.stats().bytes_down >= 11);
    assert_eq!(relay.stats().closed, 0);

    // 4) 场景开关：注册表取消句柄后连接必须收敛，并清 DNS 缓存。
    assert_eq!(registry.converge_scene("company-vpn"), 1);
    assert_eq!(purge.reasons(), vec!["scene-toggle:company-vpn".to_owned()]);
    assert!(registry.is_empty());

    for tick in 0..200 {
        relay.pump(1_000 + tick).await.unwrap();
        if relay.active() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(relay.active(), 0, "被收敛的连接必须从活跃表里消失");
    assert_eq!(relay.stats().closed, 1);
}

/// `update_routing` 必须原地换选路，**不能**把存量会话连带清掉。
#[tokio::test]
async fn update_routing_swaps_lines_without_dropping_live_sessions() {
    let transport = transport();
    let echo_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
    spawn_echo(&transport, echo_addr).await;
    // 换路之后的第二条线路：直连另一个 echo，用不同的回包区分。
    let second_echo: SocketAddr = "5.6.7.8:443".parse().unwrap();
    spawn_echo(&transport, second_echo).await;

    let mut router = LineRouter::new();
    router.insert("first", Line::direct(Arc::clone(&transport)));
    router.set_default("first");
    let (registry, _purge) = registry();
    let mut relay = TcpRelay::new(Arc::new(router), Arc::clone(&registry));

    // 建立第一条连接。
    let client_port = 42_000u16;
    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, 1).await.unwrap();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);
    let ack = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    relay.on_packet(ack, 2).await.unwrap();
    assert_eq!(relay.active(), 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        while relay.stats().established == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("direct dial completes");

    // 换路：默认线路切到另一个 router。
    let mut next = LineRouter::new();
    next.insert("second", Line::direct(Arc::clone(&transport)));
    next.set_default("second");
    let scene = Arc::new(crate::pipeline::SceneRouter::new(
        Arc::new(znet_proxy::rules::RuleEngine::new(
            znet_proxy::rules::RuleTable::compile(&[], None).unwrap(),
        )),
        Arc::new(znet_platform::MockProcessResolver::new()),
        Arc::new(crate::pipeline::SharedDns::with_settings(60, 256, &[])),
    ));
    relay.update_routing(Arc::new(next), Arc::clone(&scene));

    // 存量会话仍在，且继续能收发。
    assert_eq!(
        relay.active(),
        1,
        "update_routing must not drop live sessions"
    );
    assert_eq!(registry.len(), 1, "registration must survive the hot swap");

    let data = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        b"after reload",
    );
    relay.on_packet(data, 3).await.unwrap();
    let mut received = Vec::new();
    for tick in 0..200 {
        let outgoing = relay.pump(10 + tick).await.unwrap();
        let mut got = payloads(&outgoing);
        if !got.is_empty() {
            received.append(&mut got);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        received.concat(),
        b"after reload",
        "the live session must keep forwarding after a routing swap"
    );
}

#[tokio::test]
async fn tcp_relay_keeps_every_inbound_byte_across_socket_buffer_boundary() {
    let transport = transport();
    let server: SocketAddr = "1.2.3.4:443".parse().unwrap();
    // 远超 smoltcp 的 64KB 发送缓冲区：必然产生部分写入。
    let total = 160 * 1024 + 517;
    let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
    let mut acceptor = transport
        .listen(Endpoint::direct(server))
        .await
        .expect("bind blaster");
    let body = payload.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _peer)) = acceptor.accept().await {
            let body = body.clone();
            tokio::spawn(async move {
                if conn.write_all(&body).await.is_err() {
                    return;
                }
                // 写完后继续读，保持连接敞开，让下行只受 smoltcp 窗口约束。
                let mut sink = [0u8; 4096];
                while let Ok(n) = conn.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });

    let mut router = LineRouter::new();
    router.insert("direct", Line::direct(Arc::clone(&transport)));
    router.set_default("direct");
    let (registry, _purge) = registry();
    let mut relay = TcpRelay::new(Arc::new(router), registry);

    // 1) SYN / ACK 握手
    let client_port = 43_000u16;
    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, 1).await.unwrap();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);
    let data_seq = server_seq.wrapping_add(1);
    let ack = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        Some(data_seq),
        TcpControl::None,
        &[],
    );
    relay.on_packet(ack, 2).await.unwrap();

    // 2) 模拟 TUN 侧客户端：不断确认已收到的下行，腾出 smoltcp 发送窗口。
    let mut received = Vec::with_capacity(total);
    let mut now = 3i64;
    for _ in 0..20_000 {
        let outgoing = if received.is_empty() {
            relay.pump(now).await.unwrap()
        } else {
            let ack = build_tcp(
                CLIENT,
                SERVER,
                client_port,
                SERVER_PORT,
                1001,
                Some(data_seq.wrapping_add(received.len() as u32)),
                TcpControl::None,
                &[],
            );
            relay.on_packet(ack, now).await.unwrap()
        };
        for chunk in payloads(&outgoing) {
            received.extend_from_slice(&chunk);
        }
        if received.len() >= total {
            break;
        }
        now += 5;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    assert_eq!(
        received.len(),
        total,
        "下行必须逐字节完整送达，不允许丢弃尾部"
    );
    assert_eq!(received, payload, "下行字节顺序必须与上游一致");
}

fn backpressure_packet(seq: u32, ack: Option<u32>, control: TcpControl, data: &[u8]) -> Vec<u8> {
    build_tcp(CLIENT, SERVER, 42_000, SERVER_PORT, seq, ack, control, data)
}

fn test_chunk(data: &[u8]) -> Chunk {
    Chunk {
        data: data.to_vec(),
        _budget: Arc::new(RelayBudget::desktop_default())
            .semaphore
            .clone()
            .try_acquire_many_owned(data.len() as u32)
            .unwrap(),
    }
}

#[tokio::test]
async fn relay_budgets_are_isolated_and_release_permits() {
    let first = RelayBudget::new(4, 1, 1);
    let second = RelayBudget::new(4, 1, 1);
    let held = first.semaphore.clone().acquire_many_owned(4).await.unwrap();
    assert_eq!(first.semaphore.available_permits(), 0);
    assert_eq!(second.semaphore.available_permits(), 4);
    let waiting = first.semaphore.clone().acquire_many_owned(1);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut waiting)
            .await
            .is_err()
    );
    drop(held);
    let recovered = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.semaphore.available_permits(), 3);
    drop(recovered);
    assert_eq!(first.semaphore.available_permits(), 4);
}

// Complete a real TUN handshake, then control the upstream channels directly.
fn relay_with_test_session() -> (
    TcpRelay,
    SocketHandle,
    u32,
    mpsc::Receiver<Chunk>,
    mpsc::Sender<Chunk>,
) {
    let mut relay = TcpRelay::new(Arc::new(LineRouter::new()), registry().0);
    relay
        .terminator
        .feed(backpressure_packet(1000, None, TcpControl::Syn, &[]));
    relay.terminator.poll(1);
    let (_, server_seq) = syn_ack_of(&relay.terminator.take_outgoing()[0]);
    let ack = server_seq.wrapping_add(1);
    relay
        .terminator
        .feed(backpressure_packet(1001, Some(ack), TcpControl::None, &[]));
    let events = relay.terminator.poll(2);
    let [TcpEvent::Established { handle, .. }] = events.as_slice() else {
        panic!("expected an established TCP connection");
    };
    let (upstream_tx, upstream_rx) = mpsc::channel(TCP_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel(TCP_QUEUE);
    let (id, cancellation) = relay.registry.register(ConnectionRecord::new("test"));
    relay.sessions.insert(
        *handle,
        Session {
            id,
            cancellation,
            upstream_tx: Some(upstream_tx),
            client_fin: false,
            upstream_fin: false,
            fin_sent: false,
            unacked: 0,
            writer: Arc::default(),
            last_activity: Instant::now(),
            inbound_rx,
            pending_inbound: None,
        },
    );
    (relay, *handle, ack, upstream_rx, inbound_tx)
}

#[tokio::test]
async fn client_fin_drains_writer_and_still_accepts_response() {
    use tokio::io::AsyncReadExt;
    let (mut relay, handle, ack, rx, tx) = relay_with_test_session();
    let (stream, mut peer) = tokio::io::duplex(64);
    let s = &relay.sessions[&handle];
    let writer = spawn_writer(
        Box::new(znet_transport::WriteHalfConn(stream)),
        rx,
        s.writer.clone(),
        s.cancellation.clone(),
        None,
    );
    relay
        .on_packet(
            backpressure_packet(1001, Some(ack), TcpControl::Fin, b"request"),
            3,
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    writer.await.unwrap();
    assert_eq!(bytes, b"request");
    assert!(relay.sessions[&handle].writer_done());
    tx.send(test_chunk(b"response")).await.unwrap();
    drop(tx);
    let packets = relay.pump(4).await.unwrap();
    assert!(packets.iter().any(|p| p.ends_with(b"response")));
    assert!(relay.sessions[&handle].upstream_fin);
}

#[tokio::test]
async fn upstream_fin_keeps_writer_alive_through_time_wait() {
    use tokio::io::AsyncReadExt;
    let (mut relay, handle, ack, rx, tx) = relay_with_test_session();
    drop(tx);
    let packets = relay.pump(3).await.unwrap();
    assert!(packets.iter().any(|p| p[33] & 1 == 1));
    let s = &relay.sessions[&handle];
    assert!(s.upstream_fin && !s.cancellation.is_cancelled());
    let (stream, mut peer) = tokio::io::duplex(64);
    let writer = spawn_writer(
        Box::new(znet_transport::WriteHalfConn(stream)),
        rx,
        s.writer.clone(),
        s.cancellation.clone(),
        None,
    );
    let ack = ack.wrapping_add(1);
    relay
        .on_packet(
            backpressure_packet(1001, Some(ack), TcpControl::None, b"more"),
            4,
        )
        .await
        .unwrap();
    relay
        .on_packet(
            backpressure_packet(1005, Some(ack), TcpControl::Fin, b"tail"),
            5,
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    writer.await.unwrap();
    assert_eq!(bytes, b"moretail");
    relay.pump(6).await.unwrap();
    assert_eq!(relay.active(), 0);
    assert!(relay.registry.is_empty());
}

#[tokio::test]
async fn client_ack_renews_half_close_deadline() {
    let (mut relay, handle, ack, _rx, tx) = relay_with_test_session();
    tx.try_send(test_chunk(b"reply")).unwrap();
    drop(tx);
    relay.pump(3).await.unwrap();
    let session = relay.sessions.get_mut(&handle).unwrap();
    assert_eq!(session.unacked, 5);
    session.last_activity -= HALF_CLOSE_IDLE;
    let packet = backpressure_packet(1001, Some(ack.wrapping_add(5)), TcpControl::None, &[]);
    relay.on_packet(packet, 4).await.unwrap();
    assert_eq!(relay.sessions[&handle].unacked, 0);
}

#[tokio::test]
async fn stalled_downlink_after_eof_is_reaped_without_sending_early_fin() {
    let (mut relay, handle, _, _rx, tx) = relay_with_test_session();
    for _ in 0..5 {
        tx.try_send(test_chunk(&[0; 16384])).unwrap();
    }
    drop(tx);
    relay.pump(3).await.unwrap();
    let session = relay.sessions.get_mut(&handle).unwrap();
    assert!(session.upstream_fin && !session.fin_sent);
    assert!(session.pending_inbound.is_some());
    session.last_activity -= HALF_CLOSE_IDLE;
    relay.pump(4).await.unwrap();
    assert_eq!(relay.active(), 0);
    assert!(relay.registry.is_empty());
}

#[tokio::test]
async fn only_half_closed_idle_sessions_expire() {
    let (mut relay, handle, _ack, _rx, tx) = relay_with_test_session();
    relay.sessions.get_mut(&handle).unwrap().last_activity -= HALF_CLOSE_IDLE;
    relay.pump(3).await.unwrap();
    assert_eq!(relay.active(), 1);
    drop(tx);
    relay.pump(4).await.unwrap();
    assert_eq!(relay.active(), 1);
    relay.sessions.get_mut(&handle).unwrap().last_activity -= HALF_CLOSE_IDLE;
    relay.pump(5).await.unwrap();
    assert_eq!(relay.active(), 0);
}

#[tokio::test]
async fn cancellation_interrupts_blocked_writer_and_full_downlink() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut relay, handle, _, rx, tx) = relay_with_test_session();
    let (stream, mut peer) = tokio::io::duplex(1);
    let (read, write) = tokio::io::split(stream);
    let s = &relay.sessions[&handle];
    for _ in 0..TCP_QUEUE {
        tx.try_send(test_chunk(b"x")).unwrap();
    }
    s.upstream_tx
        .as_ref()
        .unwrap()
        .try_send(test_chunk(b"blocked"))
        .unwrap();
    let writer = spawn_writer(
        Box::new(znet_transport::WriteHalfConn(write)),
        rx,
        s.writer.clone(),
        s.cancellation.clone(),
        None,
    );
    let reader = spawn_reader(
        Box::new(znet_transport::ReadHalfConn(read)),
        tx,
        s.cancellation.clone(),
        None,
        Arc::clone(&relay.budget),
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        peer.write_all(b"ab").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'b');
        s.cancellation.cancel();
        // Keep the receive queue alive and full until both tasks have exited.
        reader.await.unwrap();
        writer.await.unwrap();
    })
    .await
    .unwrap();
    relay.pump(3).await.unwrap();
    assert_eq!(relay.stats().bytes_down, 0);
    assert!(relay.registry.is_empty());
}

#[tokio::test]
async fn tcp_relay_applies_backpressure_until_upstream_consumes() {
    let (mut relay, handle, ack, mut upstream_rx, _inbound_tx) = relay_with_test_session();
    let mut expected = Vec::new();
    let mut seq = 1001;
    for i in 0..TCP_QUEUE as u16 {
        let data = i.to_be_bytes();
        relay
            .on_packet(
                backpressure_packet(seq, Some(ack), TcpControl::None, &data),
                3 + i64::from(i),
            )
            .await
            .unwrap();
        seq += data.len() as u32;
        expected.extend_from_slice(&data);
    }
    assert_eq!(upstream_rx.len(), TCP_QUEUE);

    // Buffer more than one 16 KiB read while the channel has no slots.
    let tail: Vec<u8> = (0..24 * 1024).map(|i| (i % 251) as u8).collect();
    for segment in tail.chunks(1024) {
        relay.terminator.feed(backpressure_packet(
            seq,
            Some(ack),
            TcpControl::None,
            segment,
        ));
        seq += segment.len() as u32;
    }
    relay.pump(259).await.unwrap();
    assert!(relay.sessions.contains_key(&handle));
    assert_eq!(relay.stats().bytes_up, expected.len() as u64);

    let mut received = upstream_rx.try_recv().unwrap().data;
    relay.pump(260).await.unwrap();
    assert_eq!(upstream_rx.len(), TCP_QUEUE);
    assert_eq!(relay.stats().bytes_up, (expected.len() + 16 * 1024) as u64);
    assert!(relay.sessions.contains_key(&handle));

    while let Ok(chunk) = upstream_rx.try_recv() {
        received.extend(chunk.data);
    }
    relay.pump(261).await.unwrap();
    received.extend(upstream_rx.try_recv().unwrap().data);
    assert!(upstream_rx.try_recv().is_err());
    expected.extend(tail);
    assert_eq!(received, expected);
    assert_eq!(relay.active(), 1);
}

#[tokio::test]
async fn tcp_relay_reclaims_session_when_upstream_writer_exits() {
    let (mut relay, handle, _, upstream_rx, _inbound_tx) = relay_with_test_session();
    let session = &relay.sessions[&handle];
    let cancellation = Arc::clone(&session.cancellation);
    for _ in 0..TCP_QUEUE {
        session
            .upstream_tx
            .as_ref()
            .unwrap()
            .try_send(test_chunk(&[0]))
            .unwrap();
    }
    relay.pump(3).await.unwrap();
    assert_eq!(relay.active(), 1);

    drop(upstream_rx);
    relay.pump(4).await.unwrap();
    assert_eq!(relay.active(), 0);
    assert_eq!(relay.terminator.established_count(), 0);
    assert_eq!(relay.stats().closed, 1);
    assert!(relay.registry.is_empty());
    assert!(cancellation.is_cancelled());

    let syn = backpressure_packet(2000, None, TcpControl::Syn, &[]);
    assert_eq!(relay.on_packet(syn, 5).await.unwrap().len(), 1);
    assert_eq!(relay.pending(), 1);
}

#[tokio::test]
async fn tcp_relay_closes_when_line_cannot_dial() {
    // 线路表为空：拨号必然失败，连接必须被正常关闭而不是挂死。
    let (registry, _purge) = registry();
    let mut relay = TcpRelay::new(Arc::new(LineRouter::new()), Arc::clone(&registry));

    let client_port = 42_000u16;
    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        5000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, 1).await.unwrap();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);
    let ack = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        5001,
        Some(server_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    let mut outgoing = relay.on_packet(ack, 2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while relay.stats().dial_failures == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("failed dial completes");
    outgoing.extend(relay.pump(3).await.unwrap());
    assert_eq!(relay.stats().dial_failures, 1);
    assert!(registry.is_empty());
    assert_eq!(relay.active(), 0);
    // 拨号失败要产生关闭帧（FIN/RST）：再推进一次时间后必须能看到下行报文，
    // 不能静默丢包让客户端一直等。
    outgoing.extend(relay.pump(4).await.unwrap());
    assert!(!outgoing.is_empty());
}

fn fake_ip_relay(dns: Arc<crate::pipeline::SharedDns>, line: Line) -> TcpRelay {
    use crate::pipeline::SceneRouter;
    use znet_proxy::rules::{RuleEngine, RuleTable};

    let mut router = LineRouter::new();
    router.insert("direct", line);
    router.set_default("direct");
    let scene_router = SceneRouter::with_optional_process(
        Arc::new(RuleEngine::new(RuleTable::compile(&[], None).unwrap())),
        None,
        dns,
    );
    let (registry, _) = registry();
    TcpRelay::new(Arc::new(router), registry).with_scene_router(Arc::new(scene_router))
}

async fn connect_fake_ip(relay: &mut TcpRelay, ip: Ipv4Addr, port: u16, now: i64) {
    let [a, b, c, d] = ip.octets();
    let packet = |seq, ack, control| {
        build_tcp(
            CLIENT,
            (a, b, c, d),
            port,
            SERVER_PORT,
            seq,
            ack,
            control,
            &[],
        )
    };
    let before = relay.stats();
    let syn = packet(1000, None, TcpControl::Syn);
    let outgoing = relay.on_packet(syn, now).await.unwrap();
    let (_, seq) = syn_ack_of(&outgoing[0]);
    let ack = packet(1001, Some(seq.wrapping_add(1)), TcpControl::None);
    relay.on_packet(ack, now + 1).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().dial_failures == before.dial_failures
            && relay.stats().established == before.established
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TCP dial must finish promptly");
}

#[tokio::test]
async fn unknown_tcp_fake_ip_reports_missing_and_closes_without_dialing() {
    use crate::diagnostics::{AlertCode, AlertConfidence, DiagnosticsAggregator};

    // 末地址也可分配。让错误的直拨一定能成功，以区分拒绝拨号和拨号失败。
    let ip = Ipv4Addr::new(198, 19, 255, 255);
    let transport = Arc::new(MockTransport::new());
    let mut listener = transport
        .listen_addr((ip, SERVER_PORT).into())
        .await
        .unwrap();
    let dns = Arc::new(crate::pipeline::SharedDns::with_settings(3, 16, &[]));
    let diagnostics = Arc::new(DiagnosticsAggregator::default());
    let mut relay = fake_ip_relay(dns, Line::direct(transport));
    relay.set_diagnostics(diagnostics.observer(), Arc::from("en0"), true);

    // 同一客户端的三个独立连接达到 FakeIpMappingMissing 的告警阈值。
    for i in 0..3 {
        let now = i64::from(i) * 10;
        connect_fake_ip(&mut relay, ip, 42_000 + i, now).await;
        assert!(relay.sessions.values().all(Session::writer_done));
        relay.pump(now + 2).await.unwrap();
        assert_eq!(relay.active(), 0);
        assert!(relay.registry.is_empty());
    }
    assert!(tokio::time::timeout(Duration::ZERO, listener.accept())
        .await
        .is_err());
    assert_eq!(relay.stats().dial_failures, 3);
    assert_eq!(relay.stats().established, 0);
    assert_eq!(relay.stats().closed, 3);

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(alert) = diagnostics.summary().top_alerts.first() {
                assert_eq!(alert.code, AlertCode::FakeIpMappingMissing);
                assert_eq!(alert.scope, "10.0.0.2");
                assert_eq!(alert.occurrences, 3);
                assert_eq!(alert.confidence, AlertConfidence::Suspected);
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("missing Fake-IP observations must reach diagnostics");
}

#[tokio::test]
async fn invalid_tcp_fake_ip_domain_cannot_fall_back_to_ip_without_diagnostics() {
    let dns = Arc::new(crate::pipeline::SharedDns::with_settings(3, 16, &[]));
    let ip = dns
        .handle_query(&znet_stack::dns::build_a_query(1, "bad name.example"), 0)
        .unwrap()
        .fake_ip()
        .unwrap();
    let transport = Arc::new(MockTransport::new());
    let mut listener = transport
        .listen_addr((ip, SERVER_PORT).into())
        .await
        .unwrap();
    let mut relay = fake_ip_relay(dns, Line::direct(transport));
    connect_fake_ip(&mut relay, ip, 42_000, 1).await;
    assert!(tokio::time::timeout(Duration::ZERO, listener.accept())
        .await
        .is_err());
    assert_eq!(relay.stats().dial_failures, 1);
    relay.pump(3).await.unwrap();
    assert!(relay.registry.is_empty());
}

#[tokio::test]
async fn tcp_fake_ip_uses_domain_on_default_line_even_without_a_matching_rule() {
    let dns = Arc::new(crate::pipeline::SharedDns::with_settings(3, 16, &[]));
    let host = "service.example";
    let ip = dns
        .handle_query(&znet_stack::dns::build_a_query(1, host), 0)
        .unwrap()
        .fake_ip()
        .unwrap();
    let transport = Arc::new(MockTransport::new());
    let real = "192.0.2.10:443".parse::<SocketAddr>().unwrap();
    let _listener = transport.listen_addr(real).await.unwrap();
    let resolver = znet_transport::StaticHostResolver::new([(host.into(), real.ip())]);
    let line = Line::Direct {
        transport,
        resolver: Some(Arc::new(resolver)),
    };
    let mut relay = fake_ip_relay(dns, line);
    connect_fake_ip(&mut relay, ip, 42_000, 1).await;
    assert_eq!(relay.stats().established, 1);
    let records = relay.registry.snapshot();
    assert_eq!(records[0].domain.as_deref(), Some(host));
    assert_eq!(records[0].dst_ip, Some(ip.to_string()));
}

#[tokio::test]
async fn process_lookup_timeout_falls_back_and_forwards_tcp() {
    use crate::pipeline::{SceneRouter, SharedDns};
    use znet_core::SceneRuleGroup;
    use znet_platform::{PlatformError, ProcessMatch, ProcessResolver, SocketKey};
    use znet_proxy::rules::{RuleEngine, RuleTable};

    struct BlockedResolver {
        entered: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ProcessResolver for BlockedResolver {
        fn resolve(&self, _: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
            self.entered.notify_one();
            let _ = self.release.lock().unwrap().recv();
            Ok(Some(ProcessMatch::new(42, "Browser", "/bin/browser")))
        }
    }

    let entered = Arc::new(tokio::sync::Notify::new());
    // Dropping the sender also releases the worker if an assertion fails.
    let (release, blocked) = std::sync::mpsc::channel();
    let groups = [
        SceneRuleGroup::enabled("browser", "Browser", "proxy").with_rules(["PROCESS-NAME,Browser"]),
        SceneRuleGroup::enabled("ip", "IP fallback", "direct").with_rules(["IP-CIDR,1.2.3.4/32"]),
    ];
    let scene_router = Arc::new(SceneRouter::new(
        Arc::new(RuleEngine::new(RuleTable::compile(&groups, None).unwrap())),
        Arc::new(BlockedResolver {
            entered: Arc::clone(&entered),
            release: std::sync::Mutex::new(blocked),
        }),
        Arc::new(SharedDns::with_settings(60, 128, &[])),
    ));
    let transport = transport();
    spawn_echo(&transport, "1.2.3.4:443".parse().unwrap()).await;
    let mut router = LineRouter::new();
    router.insert("direct", Line::direct(transport));
    let (registry, _) = registry();
    let mut relay = TcpRelay::new(Arc::new(router), Arc::clone(&registry))
        .with_scene_router(Arc::clone(&scene_router));
    relay.process_lookup_timeout = Duration::from_millis(100);

    let client_port = 43_002;
    let syn = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(syn, 1).await.unwrap();
    let (_, server_seq) = syn_ack_of(&outgoing[0]);
    let ack = Some(server_seq.wrapping_add(1));
    let packet = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        ack,
        TcpControl::None,
        &[],
    );
    relay.on_packet(packet, 2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("TCP routing must attempt the process lookup");

    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.stats().established == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("TCP must establish while the process resolver is still blocked");
    assert_eq!(scene_router.process_lookup_errors(), 1);
    assert_eq!(relay.stats().dial_failures, 0);
    let records = registry.snapshot();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].scene.as_deref(), Some("ip"));
    assert_eq!(records[0].outbound.as_deref(), Some("direct"));

    let message = b"forwarded after process lookup timeout";
    let data = build_tcp(
        CLIENT,
        SERVER,
        client_port,
        SERVER_PORT,
        1001,
        ack,
        TcpControl::None,
        message,
    );
    relay.on_packet(data, 3).await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut tick = 4;
        while received.len() < message.len() {
            received.extend(payloads(&relay.pump(tick).await.unwrap()).concat());
            tick += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("fallback route must relay data in both directions");
    assert_eq!(received, message);
    release.send(()).unwrap();
}

#[tokio::test]
async fn hanging_dial_does_not_block_another_tcp_connection() {
    let slow: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let fast: SocketAddr = "1.2.3.5:443".parse().unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let transport: Arc<dyn Transport> = Arc::new(HangingDialTransport {
        inner: MockTransport::new(),
        slow,
        entered: Arc::clone(&entered),
    });
    spawn_echo(&transport, fast).await;
    let mut router = LineRouter::new();
    router.insert("direct", Line::direct(transport));
    router.set_default("direct");
    let (registry, _) = registry();
    let mut relay = TcpRelay::new(Arc::new(router), registry);

    let slow_syn = build_tcp(
        CLIENT,
        SERVER,
        43_000,
        SERVER_PORT,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = relay.on_packet(slow_syn, 1).await.unwrap();
    let (_, slow_seq) = syn_ack_of(&outgoing[0]);
    let slow_ack = build_tcp(
        CLIENT,
        SERVER,
        43_000,
        SERVER_PORT,
        1001,
        Some(slow_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    tokio::time::timeout(Duration::from_secs(1), relay.on_packet(slow_ack, 2))
        .await
        .expect("slow connection must not block on_packet")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("slow dial entered");

    let fast_server = (1, 2, 3, 5);
    let fast_syn = build_tcp(
        CLIENT,
        fast_server,
        43_001,
        SERVER_PORT,
        2000,
        None,
        TcpControl::Syn,
        &[],
    );
    let outgoing = tokio::time::timeout(Duration::from_secs(1), relay.on_packet(fast_syn, 3))
        .await
        .expect("second SYN must not block")
        .unwrap();
    let (_, fast_seq) = syn_ack_of(&outgoing[0]);
    let fast_ack = build_tcp(
        CLIENT,
        fast_server,
        43_001,
        SERVER_PORT,
        2001,
        Some(fast_seq.wrapping_add(1)),
        TcpControl::None,
        &[],
    );
    tokio::time::timeout(Duration::from_secs(1), relay.on_packet(fast_ack, 4))
        .await
        .expect("second ACK must not block")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while relay.stats().established == 0 {
            relay.pump(5).await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("fast connection establishes while slow dial hangs");
    assert_eq!(relay.active(), 2);
}
