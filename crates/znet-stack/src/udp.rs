//! TUN 侧 UDP 报文的编解码。
//!
//! TUN 里没有连接概念，UDP 只能靠四元组维持「会话」。这一层只做**纯编解码**：
//! 从 IP 包中取出 UDP 数据报，以及把回程数据报包装成合法的 IPv4/IPv6 包。
//! 会话表见 [`crate::nat`]。
//!
//! 用 smoltcp 的 `wire` 构造包，是为了让 IP 头校验和与 UDP 校验和都由经过验证的
//! 实现算出来——手写校验和是这类代码最容易出错的地方（错一位，对端静默丢弃）。
//!
//! # MTU
//!
//! 隧道内 UDP 载荷上限定为 [`UDP_MTU`]（1472 字节，标准 1500 以太网 MTU 减去 IPv4/UDP 头，
//! 避免截断 EasyTier / WireGuard / QUIC 等大包 UDP 隧道载荷）。超限必须**显式报错**：
//! UDP 没有重传，静默分片或截断只会表现为「偶发解析失败」。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
};

use crate::error::StackError;

/// 隧道内单个 UDP 载荷的上限（1500 - 20 IPv4 - 8 UDP）。
pub const UDP_MTU: usize = 1472;

/// 从 TUN 收到的一个 UDP 数据报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// 校验载荷是否超过隧道 MTU。
    pub fn check_mtu(&self) -> Result<(), StackError> {
        check_len(self.payload.len())
    }

    pub fn check_mtu_with(&self, mtu: usize) -> Result<(), StackError> {
        check_len_with(self.payload.len(), mtu)
    }
}

fn check_len(len: usize) -> Result<(), StackError> {
    check_len_with(len, UDP_MTU)
}

fn check_len_with(len: usize, mtu: usize) -> Result<(), StackError> {
    if len > mtu {
        return Err(StackError::DatagramTooLarge { len, mtu });
    }
    Ok(())
}

/// 解析一个 IP 报文里的 UDP 数据报。
///
/// 非 UDP、分片包、截断报文都会返回 [`StackError::Malformed`]，而不是静默 `None`：
/// 上层需要知道是「格式错误」而不是「没有数据」。
pub fn parse_udp(packet: &[u8]) -> Result<UdpDatagram, StackError> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => parse_v4(packet),
        Some(6) => parse_v6(packet),
        Some(other) => Err(StackError::Malformed(format!(
            "unsupported ip version {other}"
        ))),
        None => Err(StackError::Malformed("empty packet".into())),
    }
}

fn parse_v4(packet: &[u8]) -> Result<UdpDatagram, StackError> {
    let ip = Ipv4Packet::new_checked(packet)
        .map_err(|err| StackError::Malformed(format!("bad ipv4 packet: {err}")))?;
    if ip.next_header() != IpProtocol::Udp {
        return Err(StackError::Malformed("ipv4 next header is not udp".into()));
    }
    // 非首分片没有 UDP 头，无法解析。
    if ip.frag_offset() != 0 {
        return Err(StackError::Malformed("fragmented udp packet".into()));
    }
    let payload = ip.payload();
    let udp = UdpPacket::new_checked(payload)
        .map_err(|err| StackError::Malformed(format!("bad udp header: {err}")))?;

    Ok(UdpDatagram {
        src: SocketAddr::new(IpAddr::V4(ip.src_addr()), udp.src_port()),
        dst: SocketAddr::new(IpAddr::V4(ip.dst_addr()), udp.dst_port()),
        payload: udp.payload().to_vec(),
    })
}

fn parse_v6(packet: &[u8]) -> Result<UdpDatagram, StackError> {
    let ip = Ipv6Packet::new_checked(packet)
        .map_err(|err| StackError::Malformed(format!("bad ipv6 packet: {err}")))?;
    if ip.next_header() != IpProtocol::Udp {
        return Err(StackError::Malformed(
            "ipv6 next header is not udp (extension headers unsupported)".into(),
        ));
    }
    let payload = ip.payload();
    let udp = UdpPacket::new_checked(payload)
        .map_err(|err| StackError::Malformed(format!("bad udp header: {err}")))?;

    Ok(UdpDatagram {
        src: SocketAddr::new(IpAddr::V6(ip.src_addr()), udp.src_port()),
        dst: SocketAddr::new(IpAddr::V6(ip.dst_addr()), udp.dst_port()),
        payload: udp.payload().to_vec(),
    })
}

/// 构造回程 UDP 包（完整 IP 报文）。`src`/`dst` 是**回程方向**的地址。
///
/// 载荷超过 [`UDP_MTU`] 时返回 [`StackError::DatagramTooLarge`]。
pub fn build_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, StackError> {
    build_udp_with_mtu(src, dst, payload, UDP_MTU)
}

pub fn build_udp_with_mtu(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>, StackError> {
    check_len_with(payload.len(), mtu)?;
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            Ok(build_v4(src_ip, dst_ip, src.port(), dst.port(), payload))
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            Ok(build_v6(src_ip, dst_ip, src.port(), dst.port(), payload))
        }
        // 跨版本（v4 客户端 → v6 目标）需要地址转换，不在这一层做。
        _ => Err(StackError::Malformed(
            "cross-version udp reply is not supported".into(),
        )),
    }
}

fn build_v4(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_repr = UdpRepr { src_port, dst_port };
    let ip_repr = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + ip_repr.payload_len];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip_repr.emit(&mut ip, &Default::default());
        let header_len = ip_repr.buffer_len();
        let mut udp = UdpPacket::new_unchecked(&mut buf[header_len..]);
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv4(src),
            &IpAddress::Ipv4(dst),
            payload.len(),
            |target| target.copy_from_slice(payload),
            &Default::default(),
        );
    }
    buf
}

fn build_v6(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_repr = UdpRepr { src_port, dst_port };
    let ip_repr = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + ip_repr.payload_len];
    {
        let mut ip = Ipv6Packet::new_unchecked(&mut buf[..]);
        ip_repr.emit(&mut ip);
        let header_len = ip_repr.buffer_len();
        let mut udp = UdpPacket::new_unchecked(&mut buf[header_len..]);
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv6(src),
            &IpAddress::Ipv6(dst),
            payload.len(),
            |target| target.copy_from_slice(payload),
            &Default::default(),
        );
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        build_udp(src.parse().unwrap(), dst.parse().unwrap(), payload).unwrap()
    }

    #[test]
    fn v4_round_trip() {
        let packet = v4("10.0.0.2:53000", "8.8.8.8:53", b"\x12\x34dns");
        let datagram = parse_udp(&packet).unwrap();
        assert_eq!(datagram.src, "10.0.0.2:53000".parse().unwrap());
        assert_eq!(datagram.dst, "8.8.8.8:53".parse().unwrap());
        assert_eq!(datagram.payload, b"\x12\x34dns");
    }

    #[test]
    fn v6_round_trip() {
        let packet = build_udp(
            "[fd00::2]:53000".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            b"hello quic",
        )
        .unwrap();
        let datagram = parse_udp(&packet).unwrap();
        assert_eq!(datagram.src.port(), 53000);
        assert_eq!(datagram.dst.port(), 443);
        assert_eq!(datagram.payload, b"hello quic");
    }

    #[test]
    fn checksums_are_valid_for_both_versions() {
        let packet = v4("10.0.0.2:1", "1.1.1.1:53", b"x");
        let ip = Ipv4Packet::new_checked(&packet).expect("ipv4 checksum");
        let udp = UdpPacket::new_checked(ip.payload()).expect("udp header");
        assert!(udp.verify_checksum(&IpAddress::v4(10, 0, 0, 2), &IpAddress::v4(1, 1, 1, 1)));

        let packet = build_udp(
            "[fd00::1]:1".parse().unwrap(),
            "[fd00::2]:2".parse().unwrap(),
            b"y",
        )
        .unwrap();
        let ip = Ipv6Packet::new_checked(&packet).expect("ipv6 header");
        let udp = UdpPacket::new_checked(ip.payload()).expect("udp header");
        assert!(udp.verify_checksum(
            &IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            &IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 2)
        ));
    }

    #[test]
    fn exactly_1200_bytes_is_accepted() {
        let payload = vec![0x5au8; UDP_MTU];
        let packet = v4("10.0.0.2:1", "1.1.1.1:2", &payload);
        let datagram = parse_udp(&packet).unwrap();
        assert_eq!(datagram.payload.len(), UDP_MTU);
        datagram.check_mtu().unwrap();
    }

    #[test]
    fn oversized_payload_is_explicit_error() {
        let payload = vec![0u8; UDP_MTU + 1];
        let err = build_udp(
            "10.0.0.2:1".parse().unwrap(),
            "1.1.1.1:2".parse().unwrap(),
            &payload,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            StackError::DatagramTooLarge {
                len,
                mtu
            } if len == UDP_MTU + 1 && mtu == UDP_MTU
        ));
    }

    #[test]
    fn custom_mtu_is_enforced() {
        let src = "10.0.0.2:1".parse().unwrap();
        let dst = "1.1.1.1:2".parse().unwrap();
        assert!(build_udp_with_mtu(src, dst, &[0; 1280], 1280).is_ok());
        assert!(matches!(
            build_udp_with_mtu(src, dst, &[0; 1281], 1280),
            Err(StackError::DatagramTooLarge { mtu: 1280, .. })
        ));
    }

    #[test]
    fn tcp_packet_is_rejected() {
        let mut packet = v4("10.0.0.2:1", "1.1.1.1:2", b"x");
        packet[9] = 6; // TCP
        assert!(matches!(parse_udp(&packet), Err(StackError::Malformed(_))));
    }

    #[test]
    fn truncated_packet_is_rejected() {
        let packet = v4("10.0.0.2:1", "1.1.1.1:2", b"payload");
        assert!(matches!(
            parse_udp(&packet[..packet.len() - 3]).map(|d| d.payload),
            // 截断后 UDP 头声明长度大于实际；smoltcp 会拒绝。
            Err(StackError::Malformed(_))
        ));
    }

    #[test]
    fn cross_version_reply_is_explicit_error() {
        let err = build_udp(
            "10.0.0.2:1".parse().unwrap(),
            "[fd00::1]:2".parse().unwrap(),
            b"x",
        )
        .unwrap_err();
        assert!(matches!(err, StackError::Malformed(_)));
    }

    #[test]
    fn empty_packet_is_rejected() {
        assert!(matches!(parse_udp(&[]), Err(StackError::Malformed(_))));
    }
}
