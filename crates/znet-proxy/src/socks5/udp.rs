//! SOCKS5 UDP ASSOCIATE 的数据报封装与客户端会话。
//!
//! UDP 数据报格式（RFC 1928 §7）：
//!
//! ```text
//! +----+------+------+----------+----------+----------+
//! |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//! +----+------+------+----------+----------+----------+
//! | 2  |  1   |  1   | variable |    2     | variable |
//! +----+------+------+----------+----------+----------+
//! ```
//!
//! 不支持分片（`FRAG != 0` 直接报错）：z-net 只承载整包 UDP，分片重组会把
//! 一个无连接协议变成有状态协议，且 QUIC 已自带分片。

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamConn, Datagram};

use super::{decode_address, encode_address};

/// 解析一个 SOCKS5 UDP 数据报，返回 `(目标, 载荷)`。
pub fn decode_datagram(buf: &[u8]) -> NetResult<(Target, &[u8])> {
    if buf.len() < 4 {
        return Err(NetError::Protocol("socks5 udp datagram too short".into()));
    }
    if buf[0] != 0x00 || buf[1] != 0x00 {
        return Err(NetError::Protocol(
            "socks5 udp datagram has non-zero RSV".into(),
        ));
    }
    if buf[2] != 0x00 {
        return Err(NetError::Protocol(format!(
            "socks5 udp fragmentation is not supported (FRAG={:#x})",
            buf[2]
        )));
    }
    let (target, used) = decode_address(&buf[3..])?;
    Ok((target, &buf[3 + used..]))
}

/// 把一个目标与载荷封装成 SOCKS5 UDP 数据报。
pub fn encode_datagram(target: &Target, payload: &[u8]) -> NetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + 19 + payload.len());
    out.extend_from_slice(&[0x00, 0x00]); // RSV
    out.push(0x00); // FRAG
    encode_address(&mut out, target)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// 一条 UDP ASSOCIATE 会话。
///
/// 持有控制连接（RFC 1928 要求）：一旦控制连接断开，服务端应结束中继，
/// 因此这里把它与数据通道绑在一起，避免调用方忘记保活。
pub struct Socks5UdpAssociation {
    control: BoxStreamConn,
    datagram: Box<dyn Datagram>,
    relay: Endpoint,
    recv_packet: Vec<u8>,
}

impl Socks5UdpAssociation {
    pub(crate) fn new(
        control: BoxStreamConn,
        datagram: Box<dyn Datagram>,
        relay: Endpoint,
    ) -> Self {
        Self {
            control,
            datagram,
            relay,
            recv_packet: Vec::new(),
        }
    }

    /// 服务端 UDP 中继地址。
    pub fn relay_endpoint(&self) -> Endpoint {
        self.relay
    }

    /// 本端 UDP 绑定端点。
    pub fn local_endpoint(&self) -> Option<Endpoint> {
        self.datagram.local_endpoint()
    }

    /// 发送一个数据报到 `target`，返回载荷字节数。
    pub async fn send_to(&mut self, target: &Target, payload: &[u8]) -> NetResult<usize> {
        let packet = encode_datagram(target, payload)?;
        self.datagram
            .send_to(&packet, self.relay)
            .await
            .map_err(NetError::Io)?;
        Ok(payload.len())
    }

    /// 接收一个数据报，返回 `(来源目标, 载荷长度)`。
    pub async fn recv_from(&mut self, buf: &mut [u8]) -> NetResult<(Target, usize)> {
        self.recv_packet.resize(65536, 0);
        let len = loop {
            let (len, from) = self
                .datagram
                .recv_from(&mut self.recv_packet)
                .await
                .map_err(NetError::Io)?;
            if from == self.relay {
                break len;
            }
        };
        let (target, payload) = decode_datagram(&self.recv_packet[..len])?;
        if payload.len() > buf.len() {
            return Err(NetError::Protocol(format!(
                "socks5 udp payload of {} bytes does not fit in {} byte buffer",
                payload.len(),
                buf.len()
            )));
        }
        buf[..payload.len()].copy_from_slice(payload);
        Ok((target, payload.len()))
    }

    /// 取回控制连接，用于显式关闭或诊断。
    pub fn take_control(self) -> BoxStreamConn {
        self.control
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn association_ignores_packets_from_non_relay_endpoints() {
        let transport = znet_transport::MockTransport::new();
        let relay_addr = "127.0.0.1:1080".parse().unwrap();
        let control_addr = "127.0.0.1:1079".parse().unwrap();
        let mut listener = transport.listen_addr(control_addr).await.unwrap();
        let control = transport.dial_addr(control_addr).await.unwrap();
        let _peer = listener.accept().await.unwrap();
        let mut relay = transport.bind_udp_addr(relay_addr).await.unwrap();
        let mut other = transport
            .bind_udp_addr("127.0.0.1:1081".parse().unwrap())
            .await
            .unwrap();
        let datagram = transport
            .bind_udp_addr("127.0.0.1:1082".parse().unwrap())
            .await
            .unwrap();
        let local = datagram.local_endpoint().unwrap();
        let mut association =
            Socks5UdpAssociation::new(control, datagram, Endpoint::direct(relay_addr));
        let target = Target::Ip("1.2.3.4:53".parse().unwrap());
        other.send_to(b"invalid header", local).await.unwrap();
        let packet = encode_datagram(&target, b"dns").unwrap();
        relay.send_to(&packet, local).await.unwrap();

        let mut buf = [0; 16];
        let (source, len) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            association.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(source, target);
        assert_eq!(&buf[..len], b"dns");
    }

    #[test]
    fn datagram_round_trip_ipv4() {
        let target = Target::Ip("1.2.3.4:53".parse().unwrap());
        let packet = encode_datagram(&target, b"dns").unwrap();
        assert_eq!(&packet[..4], &[0, 0, 0, 1]);
        let (decoded, payload) = decode_datagram(&packet).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"dns");
    }

    #[test]
    fn datagram_round_trip_ipv6() {
        let target = Target::Ip("[2001:db8::1]:443".parse().unwrap());
        let packet = encode_datagram(&target, b"quic").unwrap();
        let (decoded, payload) = decode_datagram(&packet).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"quic");
    }

    #[test]
    fn datagram_round_trip_domain() {
        let target = Target::domain("example.com", 443).unwrap();
        let packet = encode_datagram(&target, b"http").unwrap();
        let (decoded, payload) = decode_datagram(&packet).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"http");
    }

    #[test]
    fn fragment_is_rejected() {
        let mut packet = encode_datagram(&Target::Ip("1.2.3.4:53".parse().unwrap()), b"x").unwrap();
        packet[2] = 1;
        assert!(decode_datagram(&packet).is_err());
    }

    #[test]
    fn nonzero_rsv_is_rejected() {
        let mut packet = encode_datagram(&Target::Ip("1.2.3.4:53".parse().unwrap()), b"x").unwrap();
        packet[0] = 9;
        assert!(decode_datagram(&packet).is_err());
    }

    #[test]
    fn truncated_datagram_is_rejected() {
        assert!(decode_datagram(&[0, 0]).is_err());
        assert!(decode_datagram(&[0, 0, 0]).is_err());
    }
}
