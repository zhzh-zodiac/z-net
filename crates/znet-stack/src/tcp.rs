//! 四元组 TCP 终结器：把 TUN 里的 TCP 连接接到代理。
//!
//! TUN 收到的包目的地址是**真实服务器**（`1.2.3.4:443`），不是本机地址，
//! 所以启用 smoltcp 的 `AnyIP`：目的地址不属于本机的包也交给用户态栈。
//!
//! # 为什么必须是四元组，而不是 `(dst_ip, dst_port)`
//!
//! 参考实现 `surge/surge-rs/crates/rea-tcpip` 的 `maybe_listen` 按
//! `(dst_ip, dst_port)` 去重：当浏览器同时向同一站点开 6 条连接（`example.com:443`
//! 的并发请求、HTTP/2 之外的多流下载、多个标签页）时，第二条之后的 SYN 会被
//! 判为「已有连接」而直接丢给 smoltcp——此时那条 socket 已经处于 `SynReceived`，
//! 不会再接受新的握手，于是第二条连接**永久卡在 SYN**，直到客户端超时重试。
//!
//! 这里的规则是：**每个不同的四元组都创建一个监听 socket**，去重键是
//! `(源 IP, 源端口, 目的 IP, 目的端口)`。同一目标的不同客户端端口因此各自拥有一条
//! 独立的握手通道。握手完成后按 socket 实际协商出的 `remote_endpoint` 回填映射，
//! 即使在并发下 smoltcp 把 SYN 分派给了另一个监听 socket，四元组也不会串线。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpProtocol};

use crate::device::QueueDevice;
#[cfg(test)]
use crate::device::MAX_QUEUE;
use crate::StackLimits;

/// 单条连接每个方向的 smoltcp 缓冲区。
pub const SOCKET_BUF: usize = 64 * 1024;
/// 只创建了监听 socket 却迟迟没有完成握手的回收时限。
pub const LISTEN_TIMEOUT_MILLIS: i64 = 10_000;
#[cfg(test)]
const MAX_PENDING_LISTENERS: usize = 512;
#[cfg(test)]
const MAX_ESTABLISHED_CONNS: usize = 2048;
/// AnyIP 的占位地址（与 fake-ip 段一致）；实际接受任意目的地址。
const PLACEHOLDER_LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// 一条 TCP 连接的四元组。
///
/// `client` 是 TUN 侧（发起方），`server` 是被访问的真实目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FourTuple {
    pub client: SocketAddr,
    pub server: SocketAddr,
}

impl FourTuple {
    pub fn new(client: SocketAddr, server: SocketAddr) -> Self {
        Self { client, server }
    }
}

impl std::fmt::Display for FourTuple {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} -> {}", self.client, self.server)
    }
}

/// 终结器上发生的事件。
#[derive(Debug)]
pub enum TcpEvent {
    /// 三次握手完成，可以开始转发。
    Established {
        handle: SocketHandle,
        tuple: FourTuple,
    },
    /// 客户端发来的字节流。
    Data { handle: SocketHandle, data: Vec<u8> },
    /// 客户端 FIN 之前的字节已全部交付，下行仍可继续。
    ReadClosed { handle: SocketHandle },
    /// 连接结束（RST / FIN 处理完，或握手失败被回收）。
    Closed { handle: SocketHandle },
}

/// 等待握手完成的监听 socket。
#[derive(Debug, Clone, Copy)]
struct PendingListener {
    tuple: FourTuple,
    created_millis: i64,
}

/// 因终结器容量上限丢弃的 SYN 报文数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TerminatorStats {
    pub dropped_syn_pending_limit: u64,
    pub dropped_syn_conn_limit: u64,
}

struct Connection {
    tuple: FourTuple,
    read_closed: bool,
}

/// 四元组 TCP 终结器。
pub struct TcpTerminator {
    device: QueueDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// 已建立：socket → 四元组。
    conns: HashMap<SocketHandle, Connection>,
    scan: Vec<SocketHandle>,
    /// 等待握手：socket → 监听记录。
    listeners: HashMap<SocketHandle, PendingListener>,
    /// 四元组 → socket。**这是唯一的去重依据**。
    tuples: HashMap<FourTuple, SocketHandle>,
    /// 最近一次 `poll` 的时间，用于给 `feed` 创建的监听打时间戳。
    now_millis: i64,
    stats: TerminatorStats,
    limits: StackLimits,
}

impl TcpTerminator {
    /// 用默认占位地址构造。
    pub fn new() -> Self {
        Self::with_local(PLACEHOLDER_LOCAL)
    }

    /// 用指定本机地址构造（AnyIP 会同时接受其它目的地址）。
    pub fn with_local(local: Ipv4Addr) -> Self {
        Self::with_limits(local, StackLimits::desktop_default())
    }

    pub fn with_limits(local: Ipv4Addr, limits: StackLimits) -> Self {
        let mut device = QueueDevice::with_limits(limits);
        let config = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local), 15));
        });
        // 关键：TUN 里所有包的目的地址都不是本机。
        iface.set_any_ip(true);

        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            conns: HashMap::new(),
            scan: Vec::new(),
            listeners: HashMap::new(),
            tuples: HashMap::new(),
            now_millis: 0,
            stats: TerminatorStats::default(),
            limits,
        }
    }

    /// 喂入一个从 TUN 收到的 IP 报文。
    ///
    /// 必须先识别新 SYN 并建好监听 socket，再入队：smoltcp 在 `poll` 时
    /// 若发现无人监听会直接丢弃该 SYN，晚一步就得等客户端重传。
    pub fn feed(&mut self, packet: Vec<u8>) {
        if self.device.rx_len() < self.limits.device_queue_depth && self.maybe_listen(&packet) {
            self.device.push_rx(packet);
        }
    }

    /// 为新四元组创建监听 socket，容量不足时拒绝将 SYN 入队。
    fn maybe_listen(&mut self, packet: &[u8]) -> bool {
        let Some(tuple) = parse_tcp_syn(packet) else {
            return true;
        };

        // 已有同四元组（握手中或已建立）→ 这是重传 SYN，不重复建 socket。
        // 注意这里用的是**完整四元组**，不是 (dst_ip, dst_port)。
        if self.tuples.contains_key(&tuple) {
            return true;
        }
        if self.listeners.len() >= self.limits.max_pending_listeners {
            self.stats.dropped_syn_pending_limit += 1;
            return false;
        }
        if self.conns.len() + self.listeners.len() >= self.limits.max_established_conns {
            self.stats.dropped_syn_conn_limit += 1;
            return false;
        }

        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; self.limits.socket_buf_bytes]),
            tcp::SocketBuffer::new(vec![0u8; self.limits.socket_buf_bytes]),
        );
        let endpoint = smoltcp::wire::IpListenEndpoint {
            addr: Some(to_smoltcp_ip(tuple.server.ip())),
            port: tuple.server.port(),
        };
        if socket.listen(endpoint).is_err() {
            return true;
        }

        let handle = self.sockets.add(socket);
        self.listeners.insert(
            handle,
            PendingListener {
                tuple,
                created_millis: self.now_millis,
            },
        );
        self.tuples.insert(tuple, handle);
        true
    }

    /// 推进状态机并返回本轮事件。
    ///
    /// 调用方应先 [`Self::feed`] 完本轮所有新包，再调用本方法一次。
    pub fn poll(&mut self, now_millis: i64) -> Vec<TcpEvent> {
        self.poll_inner(now_millis, |_, _| true, false)
    }

    /// 推进状态机，每个允许读取的连接至多产出一个数据块。
    pub fn poll_with(
        &mut self,
        now_millis: i64,
        mut can_read: impl FnMut(SocketHandle) -> bool,
    ) -> Vec<TcpEvent> {
        self.poll_inner(now_millis, |handle, _| can_read(handle), true)
    }

    /// 每个 Data 事件出队前按实际长度申请一次预算，拒绝时字节仍在 TCP 窗口内。
    pub fn poll_with_budget(
        &mut self,
        now_millis: i64,
        reserve: impl FnMut(SocketHandle, usize) -> bool,
    ) -> Vec<TcpEvent> {
        self.poll_inner(now_millis, reserve, true)
    }

    /// 同一轮内冲刷新写入的响应和 FIN，无需再扫描入站事件。
    pub fn poll_egress(&mut self) {
        let now = Instant::from_millis(self.now_millis);
        while self
            .iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
            == smoltcp::iface::PollResult::SocketStateChanged
        {}
    }

    fn poll_inner(
        &mut self,
        now_millis: i64,
        can_read: impl FnMut(SocketHandle, usize) -> bool,
        single_chunk: bool,
    ) -> Vec<TcpEvent> {
        self.now_millis = now_millis;
        let now = Instant::from_millis(now_millis);
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let mut events = Vec::new();
        self.finish_handshakes(now_millis, &mut events);
        self.drain_data(&mut events, can_read, single_chunk);
        events
    }

    /// 把握手完成的监听 socket 迁移到连接表，回收失败的监听 socket。
    fn finish_handshakes(&mut self, now_millis: i64, events: &mut Vec<TcpEvent>) {
        self.scan.clear();
        self.scan.extend(self.listeners.keys().copied());

        while let Some(handle) = self.scan.pop() {
            let socket = self.sockets.get::<tcp::Socket>(handle);
            let state = socket.state();
            let local = socket.local_endpoint();
            let remote = socket.remote_endpoint();

            match state {
                tcp::State::Established | tcp::State::CloseWait => {
                    let Some(pending) = self.listeners.remove(&handle) else {
                        continue;
                    };
                    let tuple = match (local, remote) {
                        (Some(local), Some(remote)) => FourTuple {
                            client: socket_addr(&remote),
                            server: socket_addr(&local),
                        },
                        _ => pending.tuple,
                    };
                    // 并发下 smoltcp 可能把某个 SYN 分给了“另一位客户端”的监听
                    // socket；以 socket 实际协商结果为准修正映射，避免串线。
                    if tuple != pending.tuple && self.tuples.get(&pending.tuple) == Some(&handle) {
                        self.tuples.remove(&pending.tuple);
                    }
                    self.tuples.insert(tuple, handle);
                    self.conns.insert(
                        handle,
                        Connection {
                            tuple,
                            read_closed: false,
                        },
                    );
                    events.push(TcpEvent::Established { handle, tuple });
                }
                tcp::State::Listen | tcp::State::SynReceived => {
                    let expired = self
                        .listeners
                        .get(&handle)
                        .is_some_and(|p| now_millis - p.created_millis >= LISTEN_TIMEOUT_MILLIS);
                    if expired {
                        self.recycle_listener(handle);
                        events.push(TcpEvent::Closed { handle });
                    }
                }
                // 握手失败 / 被 RST：直接回收。
                _ => {
                    self.recycle_listener(handle);
                    events.push(TcpEvent::Closed { handle });
                }
            }
        }
    }

    fn recycle_listener(&mut self, handle: SocketHandle) {
        if let Some(pending) = self.listeners.remove(&handle) {
            if self.tuples.get(&pending.tuple) == Some(&handle) {
                self.tuples.remove(&pending.tuple);
            }
        }
        self.sockets.remove(handle);
    }

    /// 读出所有已建立连接的上行数据，并回收已结束的连接。
    fn drain_data(
        &mut self,
        events: &mut Vec<TcpEvent>,
        mut can_read: impl FnMut(SocketHandle, usize) -> bool,
        single_chunk: bool,
    ) {
        self.scan.clear();
        self.scan.extend(self.conns.keys().copied());
        let mut buf = [0u8; 16 * 1024];

        while let Some(handle) = self.scan.pop() {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            while socket.can_recv() && can_read(handle, socket.recv_queue().min(buf.len())) {
                match socket.recv_slice(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => events.push(TcpEvent::Data {
                        handle,
                        data: buf[..n].to_vec(),
                    }),
                }
                if single_chunk {
                    break;
                }
            }
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            ) && socket.recv_queue() == 0
            {
                let conn = self.conns.get_mut(&handle).expect("scanned connection");
                if !conn.read_closed {
                    conn.read_closed = true;
                    events.push(TcpEvent::ReadClosed { handle });
                }
            }
            if socket.state() != tcp::State::Closed
                && (socket.is_active() || socket.recv_queue() != 0)
            {
                continue;
            }
            self.abort(handle);
            events.push(TcpEvent::Closed { handle });
        }
    }

    /// 向某个连接写入数据（来自代理的响应），返回实际写入字节数。
    ///
    /// 返回 0 说明 smoltcp 发送缓冲区已满，调用方应等待下一次 `poll` 再试。
    pub fn send_to(&mut self, handle: SocketHandle, data: &[u8]) -> usize {
        if !self.conns.contains_key(&handle) {
            return 0;
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        socket.send_slice(data).unwrap_or_default()
    }

    /// Bytes still waiting for a client acknowledgement, including unsent data.
    pub fn send_queue(&self, handle: SocketHandle) -> usize {
        if self.conns.contains_key(&handle) {
            self.sockets.get::<tcp::Socket>(handle).send_queue()
        } else {
            0
        }
    }

    /// Immediately release a pending or established socket and its tuple.
    pub fn abort(&mut self, handle: SocketHandle) {
        let tuple = self
            .conns
            .remove(&handle)
            .map(|c| c.tuple)
            .or_else(|| self.listeners.remove(&handle).map(|p| p.tuple));
        if let Some(tuple) = tuple {
            if self.tuples.get(&tuple) == Some(&handle) {
                self.tuples.remove(&tuple);
            }
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            self.sockets.remove(handle);
        }
    }

    /// 主动关闭连接（代理侧结束），走正常的 FIN 挥手。
    pub fn close(&mut self, handle: SocketHandle) {
        if self.conns.contains_key(&handle) {
            self.sockets.get_mut::<tcp::Socket>(handle).close();
        }
    }

    /// 取出所有待写回 TUN 的 IP 报文。
    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(packet) = self.device.pop_tx() {
            out.push(packet);
        }
        out
    }

    pub fn stats(&self) -> TerminatorStats {
        self.stats
    }

    /// 当前已建立连接数。
    pub fn established_count(&self) -> usize {
        self.conns.len()
    }

    /// 正在等待握手的连接数。
    pub fn pending_count(&self) -> usize {
        self.listeners.len()
    }

    /// 连接的服务器侧地址（诊断用）。
    pub fn remote_of(&self, handle: SocketHandle) -> Option<SocketAddr> {
        self.conns.get(&handle).map(|conn| conn.tuple.server)
    }

    /// 连接的四元组（诊断用）。
    pub fn tuple_of(&self, handle: SocketHandle) -> Option<FourTuple> {
        self.conns.get(&handle).map(|c| c.tuple)
    }

    /// 当前所有已建立连接的四元组。
    pub fn established_tuples(&self) -> Vec<FourTuple> {
        self.conns.values().map(|c| c.tuple).collect()
    }
}

impl Default for TcpTerminator {
    fn default() -> Self {
        Self::new()
    }
}

fn socket_addr(endpoint: &smoltcp::wire::IpEndpoint) -> SocketAddr {
    SocketAddr::new(from_smoltcp_ip(endpoint.addr), endpoint.port)
}

fn to_smoltcp_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn from_smoltcp_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}

/// 从 IP 包里取出完整四元组，并确认它是**纯 SYN**（SYN=1, ACK=0）。
fn parse_tcp_syn(packet: &[u8]) -> Option<FourTuple> {
    match packet.first()? >> 4 {
        4 => parse_tcp_syn_v4(packet),
        6 => parse_tcp_syn_v6(packet),
        _ => None,
    }
}

fn parse_tcp_syn_v4(packet: &[u8]) -> Option<FourTuple> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return None;
    }
    if packet[9] != IpProtocol::Tcp.into() {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len > packet.len() {
        return None;
    }
    // 只有首分片才带完整 TCP 头。
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x1fff != 0 {
        return None;
    }

    let src = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    let tcp = &packet[ihl..];
    if tcp[13] & 0x02 == 0 || tcp[13] & 0x10 != 0 {
        return None;
    }
    Some(FourTuple::new(
        SocketAddr::new(src, u16::from_be_bytes([tcp[0], tcp[1]])),
        SocketAddr::new(dst, u16::from_be_bytes([tcp[2], tcp[3]])),
    ))
}

fn parse_tcp_syn_v6(packet: &[u8]) -> Option<FourTuple> {
    if packet.len() < 40 + 20 {
        return None;
    }
    if packet[6] != IpProtocol::Tcp.into() {
        return None;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    let tcp = &packet[40..];
    if tcp[13] & 0x02 == 0 || tcp[13] & 0x10 != 0 {
        return None;
    }
    Some(FourTuple::new(
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(src)),
            u16::from_be_bytes([tcp[0], tcp[1]]),
        ),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(dst)),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};

    fn packet(port: u16, control: TcpControl, ack: Option<TcpSeqNumber>, data: &[u8]) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: port,
            dst_port: 443,
            control,
            seq_number: TcpSeqNumber(if control == TcpControl::Syn { 100 } else { 101 }),
            ack_number: ack,
            window_len: u16::MAX,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: data,
        };
        let ip = Ipv4Repr {
            src_addr: Ipv4Addr::new(10, 0, 0, 2),
            dst_addr: Ipv4Addr::new(1, 2, 3, 4),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let checksum = Default::default();
        let mut bytes = vec![0; ip.buffer_len() + tcp.buffer_len()];
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut bytes), &checksum);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut bytes[ip.buffer_len()..]),
            &IpAddress::Ipv4(ip.src_addr),
            &IpAddress::Ipv4(ip.dst_addr),
            &checksum,
        );
        bytes
    }

    fn handshake(terminator: &mut TcpTerminator, port: u16) -> (SocketHandle, TcpSeqNumber) {
        terminator.feed(packet(port, TcpControl::Syn, None, &[]));
        terminator.poll(1);
        let outgoing = terminator.take_outgoing();
        let ip = Ipv4Packet::new_checked(&outgoing[0]).unwrap();
        let ack = TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1;
        terminator.feed(packet(port, TcpControl::None, Some(ack), &[]));
        let events = terminator.poll(2);
        let [TcpEvent::Established { handle, .. }] = events.as_slice() else {
            panic!("expected an established TCP connection");
        };
        (*handle, ack)
    }

    #[test]
    fn batched_ack_and_fin_wait_for_byte_budget() {
        let mut term = TcpTerminator::new();
        let port = 40_000;
        term.feed(packet(port, TcpControl::Syn, None, &[]));
        term.poll(1);
        let out = term.take_outgoing();
        let ip = Ipv4Packet::new_checked(&out[0]).unwrap();
        let ack = TcpPacket::new_checked(ip.payload()).unwrap().seq_number() + 1;
        term.feed(packet(port, TcpControl::None, Some(ack), &[]));
        term.feed(packet(port, TcpControl::Fin, Some(ack), b"body"));
        let events = term.poll_with_budget(2, |_, n| n <= 3);
        assert!(matches!(events.as_slice(), [TcpEvent::Established { .. }]));
        let events = term.poll_with_budget(3, |_, n| n == 4);
        assert!(matches!(events.as_slice(), [TcpEvent::Data { data, .. },
            TcpEvent::ReadClosed { .. }] if data == b"body"));
        assert!(term.poll(4).is_empty());
    }

    #[test]
    fn full_rx_skips_listener_allocation() {
        let mut terminator = TcpTerminator::new();
        for _ in 0..MAX_QUEUE {
            terminator.feed(vec![]);
        }
        terminator.feed(packet(40_000, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.pending_count(), 0);
    }

    #[test]
    fn poll_with_leaves_blocked_data_in_the_receive_buffer() {
        let mut terminator = TcpTerminator::new();
        let (handle, ack) = handshake(&mut terminator, 40_000);
        let data = b"buffered until the upstream has capacity";
        terminator.feed(packet(40_000, TcpControl::Fin, Some(ack), data));

        assert!(terminator.poll_with(3, |h| h != handle).is_empty());
        assert_eq!(
            terminator.sockets.get::<tcp::Socket>(handle).recv_queue(),
            data.len()
        );
        let events = terminator.poll_with(4, |h| h == handle);
        assert!(matches!(
            events.as_slice(),
            [TcpEvent::Data { handle: h, data: received }, TcpEvent::ReadClosed { handle: fin }] if *h == handle && *fin == handle && received == data
        ));
        assert!(terminator.poll(5).is_empty());
        assert_eq!(
            terminator.sockets.get::<tcp::Socket>(handle).recv_queue(),
            0
        );
    }

    #[test]
    fn poll_with_reclaims_reset_connection_while_reads_are_blocked() {
        let mut terminator = TcpTerminator::new();
        let (handle, ack) = handshake(&mut terminator, 40_000);
        terminator.feed(packet(40_000, TcpControl::Rst, Some(ack), &[]));

        assert!(matches!(
            terminator.poll_with(3, |_| false).as_slice(),
            [TcpEvent::Closed { handle: h }] if *h == handle
        ));
        assert_eq!(terminator.established_count(), 0);
    }

    #[test]
    fn syn_limits_count_only_rejected_new_tuples() {
        let mut terminator = TcpTerminator::new();
        // Only the admission tables are relevant here. Empty sockets avoid allocating
        // full TCP buffers for thousands of connections.
        for port in 1..=MAX_PENDING_LISTENERS as u16 {
            let syn = packet(port, TcpControl::Syn, None, &[]);
            let tuple = parse_tcp_syn(&syn).unwrap();
            let handle = terminator.sockets.add(tcp::Socket::new(
                tcp::SocketBuffer::new(Vec::new()),
                tcp::SocketBuffer::new(Vec::new()),
            ));
            terminator.listeners.insert(
                handle,
                PendingListener {
                    tuple,
                    created_millis: 0,
                },
            );
            terminator.tuples.insert(tuple, handle);
        }

        terminator.feed(packet(1, TcpControl::Syn, None, &[]));
        terminator.feed(packet(40_000, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.device.rx_len(), 1);
        assert_eq!(terminator.stats().dropped_syn_pending_limit, 1);
        assert_eq!(terminator.stats().dropped_syn_conn_limit, 0);

        terminator
            .conns
            .extend(terminator.listeners.drain().map(|(h, p)| {
                (
                    h,
                    Connection {
                        tuple: p.tuple,
                        read_closed: false,
                    },
                )
            }));
        for port in (MAX_PENDING_LISTENERS + 1) as u16..=MAX_ESTABLISHED_CONNS as u16 {
            let syn = packet(port, TcpControl::Syn, None, &[]);
            let tuple = parse_tcp_syn(&syn).unwrap();
            let handle = terminator.sockets.add(tcp::Socket::new(
                tcp::SocketBuffer::new(Vec::new()),
                tcp::SocketBuffer::new(Vec::new()),
            ));
            terminator.conns.insert(
                handle,
                Connection {
                    tuple,
                    read_closed: false,
                },
            );
            terminator.tuples.insert(tuple, handle);
        }

        terminator.feed(packet(1, TcpControl::Syn, None, &[]));
        terminator.feed(packet(40_000, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.device.rx_len(), 2);
        assert_eq!(terminator.stats().dropped_syn_pending_limit, 1);
        assert_eq!(terminator.stats().dropped_syn_conn_limit, 1);
    }

    #[test]
    fn custom_pending_and_connection_limits_reject_new_syns() {
        let limits = StackLimits {
            max_pending_listeners: 2,
            max_established_conns: 3,
            ..StackLimits::ios_proxy_only()
        };
        let mut terminator = TcpTerminator::with_limits(PLACEHOLDER_LOCAL, limits);
        for port in 1..=2 {
            terminator.feed(packet(port, TcpControl::Syn, None, &[]));
        }
        assert_eq!(terminator.pending_count(), 2);
        terminator.feed(packet(3, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.pending_count(), 2);
        assert_eq!(terminator.stats().dropped_syn_pending_limit, 1);

        let handle = *terminator.listeners.keys().next().unwrap();
        let pending = terminator.listeners.remove(&handle).unwrap();
        terminator.conns.insert(
            handle,
            Connection {
                tuple: pending.tuple,
                read_closed: false,
            },
        );
        terminator.feed(packet(3, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.pending_count(), 2);
        let handle = *terminator.listeners.keys().next().unwrap();
        let pending = terminator.listeners.remove(&handle).unwrap();
        terminator.conns.insert(
            handle,
            Connection {
                tuple: pending.tuple,
                read_closed: false,
            },
        );
        terminator.feed(packet(4, TcpControl::Syn, None, &[]));
        assert_eq!(terminator.stats().dropped_syn_conn_limit, 1);
    }
}
