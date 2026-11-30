//! 从 IP 报文里读目的地址（单 TUN 分流的第一跳）。
//!
//! TUN 交上来的是裸 IP 报文，分流只看目的 IP：虚拟网 / 家庭子网走 EasyTier，
//! 其余交给 `znet-stack` 做四元组终结（`ARCHITECTURE.md` §2.2）。
//!
//! 这里只解析**固定偏移的头部字段**，不做校验和、不分片重组——那是 `znet-stack`
//! 的职责；分层错了会让这里悄悄吞掉本应报错的畸形包。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use znet_platform::IpFamily;

/// IPv4 头部最小长度。
pub const IPV4_MIN_HEADER: usize = 20;
/// IPv6 固定头部长度（扩展头不在此展开）。
pub const IPV6_MIN_HEADER: usize = 40;

/// 取目的 IP。
///
/// 返回 `None` 表示报文不可解析（长度不足、版本与声明地址族不符），
/// 调用方应当**丢包并计数**，而不是中断整个收发循环。
pub fn dst_ip(family: IpFamily, packet: &[u8]) -> Option<IpAddr> {
    match family {
        IpFamily::V4 => {
            if packet.len() < IPV4_MIN_HEADER {
                return None;
            }
            if packet[0] >> 4 != 4 {
                return None;
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&packet[16..20]);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        IpFamily::V6 => {
            if packet.len() < IPV6_MIN_HEADER {
                return None;
            }
            if packet[0] >> 4 != 6 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
    }
}

/// 取源 IP（出口回包路径与日志用）。
pub fn src_ip(family: IpFamily, packet: &[u8]) -> Option<IpAddr> {
    match family {
        IpFamily::V4 => {
            if packet.len() < IPV4_MIN_HEADER || packet[0] >> 4 != 4 {
                return None;
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&packet[12..16]);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        IpFamily::V6 => {
            if packet.len() < IPV6_MIN_HEADER || packet[0] >> 4 != 6 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个最短 IPv4 报文：src 10.0.0.1 -> dst 192.168.1.20。
    fn ipv4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; IPV4_MIN_HEADER];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    /// 构造一个最短 IPv6 报文。
    fn ipv6(src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let mut packet = vec![0u8; IPV6_MIN_HEADER];
        packet[0] = 0x60;
        packet[8..24].copy_from_slice(&src);
        packet[24..40].copy_from_slice(&dst);
        packet
    }

    #[test]
    fn reads_ipv4_dst_and_src() {
        let packet = ipv4([10, 0, 0, 1], [192, 168, 1, 20]);
        assert_eq!(
            dst_ip(IpFamily::V4, &packet),
            Some("192.168.1.20".parse().unwrap())
        );
        assert_eq!(
            src_ip(IpFamily::V4, &packet),
            Some("10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn reads_ipv6_dst_and_src() {
        let mut src = [0u8; 16];
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0x20;
        dst[1] = 0x01;
        let packet = ipv6(src, dst);
        assert_eq!(
            dst_ip(IpFamily::V6, &packet),
            Some("2001::".parse().unwrap())
        );
        assert_eq!(src_ip(IpFamily::V6, &packet), Some("::1".parse().unwrap()));
    }

    #[test]
    fn short_packets_are_rejected() {
        assert!(dst_ip(IpFamily::V4, &[0x45; 19]).is_none());
        assert!(dst_ip(IpFamily::V6, &[0x60; 39]).is_none());
        assert!(dst_ip(IpFamily::V4, &[]).is_none());
    }

    #[test]
    fn version_mismatch_is_rejected() {
        let v4 = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
        assert!(dst_ip(IpFamily::V6, &v4).is_none());
        let v6 = ipv6([0u8; 16], [0u8; 16]);
        assert!(dst_ip(IpFamily::V4, &v6).is_none());
    }

    #[test]
    fn longer_packets_are_fine() {
        let mut packet = ipv4([10, 0, 0, 1], [8, 8, 8, 8]);
        packet.extend_from_slice(&[0xAB; 128]);
        assert_eq!(
            dst_ip(IpFamily::V4, &packet),
            Some("8.8.8.8".parse().unwrap())
        );
    }
}
