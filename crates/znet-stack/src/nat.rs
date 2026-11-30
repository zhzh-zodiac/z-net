//! UDP NAT 会话表。
//!
//! TUN 侧一个 UDP「连接」只是 `(客户端地址, 目标地址)` 这个四元组。NAT 的职责：
//!
//! 1. 每个四元组分配一条**独立的出站 UDP 通道**（`Transport::bind_udp`），
//!    这样不同会话的响应不会互相串线，也不必在共享 socket 上做端口复用；
//! 2. 上行把 TUN 数据报的载荷转发到真实目标；
//! 3. 下行把目标回来的数据报重新封成 TUN 可消费的 IP 包；
//! 4. 会话空闲超过阈值后回收，避免长期占用端口。
//!
//! 所有出站都经过 [`Transport`]，因此测试可以用 `MockTransport` 完整跑通，
//! 生产环境则走 `OsTransport` 或 `OverlayTransport`。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use znet_core::Endpoint;
use znet_transport::{Datagram, Transport};

use crate::error::StackError;
use crate::udp::{build_udp, UdpDatagram, UDP_MTU};

/// 默认空闲回收时间（秒级即可；UDP 的 QUIC / DNS 会话不需要长留）。
pub const DEFAULT_IDLE_TIMEOUT_MILLIS: i64 = 120_000;
/// 下行接收缓冲区：按 TUN MTU 取，超出的数据报由传输层截断或报错。
const RECV_BUF: usize = 1500;

/// UDP NAT 会话键：客户端地址 + 真实目标地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpKey {
    pub client: SocketAddr,
    pub remote: SocketAddr,
}

impl UdpKey {
    pub fn new(client: SocketAddr, remote: SocketAddr) -> Self {
        Self { client, remote }
    }
}

impl std::fmt::Display for UdpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} -> {}", self.client, self.remote)
    }
}

/// 一条 NAT 会话。
struct Session {
    datagram: Box<dyn Datagram>,
    last_activity_millis: i64,
    local: Option<Endpoint>,
}

/// UDP NAT 会话表。
pub struct UdpNat {
    transport: Arc<dyn Transport>,
    sessions: HashMap<UdpKey, Session>,
    idle_timeout_millis: i64,
}

impl UdpNat {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self::with_idle_timeout(transport, DEFAULT_IDLE_TIMEOUT_MILLIS)
    }

    pub fn with_idle_timeout(transport: Arc<dyn Transport>, idle_timeout_millis: i64) -> Self {
        Self {
            transport,
            sessions: HashMap::new(),
            idle_timeout_millis,
        }
    }

    /// 上行：把 TUN 收到的数据报转发给真实目标。
    ///
    /// 返回实际写入的字节数。载荷超过 [`UDP_MTU`] 时返回
    /// [`StackError::DatagramTooLarge`]，**不会静默截断**。
    pub async fn outbound(
        &mut self,
        datagram: &UdpDatagram,
        now_millis: i64,
    ) -> Result<usize, StackError> {
        datagram.check_mtu()?;
        let key = UdpKey::new(datagram.src, datagram.dst);

        if !self.sessions.contains_key(&key) {
            let local = SocketAddr::new(unspecified_for(datagram.dst.ip()), 0);
            let socket = self.transport.bind_udp(Endpoint::direct(local)).await?;
            let bound = socket.local_endpoint();
            self.sessions.insert(
                key,
                Session {
                    datagram: socket,
                    last_activity_millis: now_millis,
                    local: bound,
                },
            );
        }

        let session = self
            .sessions
            .get_mut(&key)
            .expect("session was just inserted");
        let written = session
            .datagram
            .send_to(&datagram.payload, Endpoint::direct(datagram.dst))
            .await?;
        session.last_activity_millis = now_millis;
        Ok(written)
    }

    /// 下行：从会话的出站通道收一个数据报，封成 TUN 可用的完整 IP 包。
    ///
    /// 返回的包方向是 `远端 → 客户端`。
    pub async fn inbound(
        &mut self,
        key: UdpKey,
        now_millis: i64,
    ) -> Result<Vec<u8>, StackError> {
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| StackError::UnknownSession(key.to_string()))?;

        let mut buf = vec![0u8; RECV_BUF];
        let (len, from) = session.datagram.recv_from(&mut buf).await?;
        let expected = match from {
            Endpoint::Direct { addr } => addr,
            Endpoint::Overlay { ip, port } => SocketAddr::new(ip, port),
        };
        // 只接受来自该会话目标的响应；其它来源直接丢弃（NAT 语义要求）。
        if expected != key.remote {
            return Err(StackError::Malformed(format!(
                "udp session {key} received datagram from unexpected {expected}"
            )));
        }
        session.last_activity_millis = now_millis;
        build_udp(expected, key.client, &buf[..len])
    }

    /// 回收空闲超时的会话，返回回收数量。
    pub fn purge_idle(&mut self, now_millis: i64) -> usize {
        let timeout = self.idle_timeout_millis;
        let before = self.sessions.len();
        self.sessions
            .retain(|_, session| now_millis - session.last_activity_millis < timeout);
        before - self.sessions.len()
    }

    /// 当前会话数。
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// 某会话的出站绑定端点（诊断用）。
    pub fn local_endpoint(&self, key: &UdpKey) -> Option<Endpoint> {
        self.sessions.get(key).and_then(|s| s.local)
    }

    /// 窢取一个数据报的上行上限，供调用方提前校验。
    pub fn max_payload() -> usize {
        UDP_MTU
    }
}

fn unspecified_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}