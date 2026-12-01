//! macOS `utun` 帧编解码。
//!
//! `utun` 与普通 TUN 不同：**每一帧前面带 4 字节大端地址族头**，
//! 而不是 Linux 那种 `packet_information`。头只有两种合法取值：
//!
//! ```text
//! [0, 0, 0,  2]  ->  IPv4（大端 AF_INET  = 2）
//! [0, 0, 0, 30]  ->  IPv6（大端 AF_INET6 = 30）
//! ```
//!
//! 本模块是**纯函数**，不碰文件描述符，因此可以完整单测（参考
//! `surge/surge-rs/crates/rea-tun` 的帧处理，并把「坏帧」判定收紧）。

/// 帧头长度。
pub const FRAME_HEADER_LEN: usize = 4;

/// 单包上限（`utun` 单次读写可承载的 IP 报文上限）。
pub const MAX_PACKET_LEN: usize = 0xffff;

/// IPv4 帧头。
pub const HEADER_IPV4: [u8; FRAME_HEADER_LEN] = [0, 0, 0, 2];
/// IPv6 帧头。
pub const HEADER_IPV6: [u8; FRAME_HEADER_LEN] = [0, 0, 0, 30];

/// IP 报文版本 / 地址族。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    /// 对应的帧头。
    pub fn frame_header(self) -> [u8; FRAME_HEADER_LEN] {
        match self {
            IpFamily::V4 => HEADER_IPV4,
            IpFamily::V6 => HEADER_IPV6,
        }
    }

    /// 由 IP 报文首字节的高 4 位推断版本。
    ///
    /// `utun` 的写侧必须自己给出地址族，这里统一从报文自身推断，
    /// 避免调用方各写一份判断逻辑而写错。
    pub fn from_packet(packet: &[u8]) -> Result<Self, FrameError> {
        let first = *packet.first().ok_or(FrameError::EmptyPacket)?;
        match first >> 4 {
            4 => Ok(IpFamily::V4),
            6 => Ok(IpFamily::V6),
            version => Err(FrameError::UnknownVersion(version)),
        }
    }
}

/// 帧解析错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// 不足 4 字节帧头。
    TooShort(usize),
    /// 地址族不是 2 / 30。
    UnknownFamily([u8; FRAME_HEADER_LEN]),
    /// IP 报文超过单包上限。
    TooLarge(usize),
    /// 空 IP 报文。
    EmptyPacket,
    /// IP 版本不是 4 / 6。
    UnknownVersion(u8),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::TooShort(n) => {
                write!(
                    f,
                    "utun frame too short: {n} bytes (need {FRAME_HEADER_LEN})"
                )
            }
            FrameError::UnknownFamily(header) => write!(
                f,
                "utun frame has unknown address family {header:02x?} (only 2 / 30)"
            ),
            FrameError::TooLarge(n) => {
                write!(f, "packet exceeds utun limit {MAX_PACKET_LEN}: {n}")
            }
            FrameError::EmptyPacket => f.write_str("empty IP packet"),
            FrameError::UnknownVersion(v) => write!(f, "unknown IP version nibble: {v}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// 解析一帧：返回 `(地址族, IP 报文)`。
///
/// `buf` 是**一次 `read()` 的完整结果**（`buf[..n]`），不是预分配缓冲区。
pub fn decode_frame(buf: &[u8]) -> Result<(IpFamily, &[u8]), FrameError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(FrameError::TooShort(buf.len()));
    }
    let mut header = [0u8; FRAME_HEADER_LEN];
    header.copy_from_slice(&buf[..FRAME_HEADER_LEN]);

    let family = match header {
        HEADER_IPV4 => IpFamily::V4,
        HEADER_IPV6 => IpFamily::V6,
        other => return Err(FrameError::UnknownFamily(other)),
    };

    let payload = &buf[FRAME_HEADER_LEN..];
    if payload.len() > MAX_PACKET_LEN {
        return Err(FrameError::TooLarge(payload.len()));
    }
    Ok((family, payload))
}

/// 把 IP 报文封装成一帧（写侧用）。
///
/// 空报文与超长报文都显式报错——静默写出 0 字节会让内核层面的行为难以排查。
pub fn encode_frame(packet: &[u8]) -> Result<Vec<u8>, FrameError> {
    if packet.is_empty() {
        return Err(FrameError::EmptyPacket);
    }
    if packet.len() > MAX_PACKET_LEN {
        return Err(FrameError::TooLarge(packet.len()));
    }
    let family = IpFamily::from_packet(packet)?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + packet.len());
    frame.extend_from_slice(&family.frame_header());
    frame.extend_from_slice(packet);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小 IPv4 头（版本 4、IHL 5）。
    const IPV4_PACKET: [u8; 20] = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    /// 最小 IPv6 头（版本 6）。
    const IPV6_PACKET: [u8; 40] = {
        let mut p = [0u8; 40];
        p[0] = 0x60;
        p
    };

    #[test]
    fn ipv4_header_is_big_endian_af_inet() {
        let frame = [0, 0, 0, 2, 0x45, 0x00];
        let (family, payload) = decode_frame(&frame).unwrap();
        assert_eq!(family, IpFamily::V4);
        assert_eq!(payload, &[0x45, 0x00]);
    }

    #[test]
    fn ipv6_header_is_big_endian_af_inet6() {
        let frame = [0, 0, 0, 30, 0x60, 0x00];
        let (family, payload) = decode_frame(&frame).unwrap();
        assert_eq!(family, IpFamily::V6);
        assert_eq!(payload, &[0x60, 0x00]);
    }

    #[test]
    fn unknown_family_is_rejected() {
        for header in [[0, 0, 0, 0], [0, 0, 0, 1], [0x02, 0, 0, 0], [0, 0, 0, 31]] {
            let mut frame = header.to_vec();
            frame.push(0x45);
            let err = decode_frame(&frame).unwrap_err();
            assert!(matches!(err, FrameError::UnknownFamily(_)), "{err}");
        }
    }

    #[test]
    fn short_frame_is_rejected() {
        for len in 0..FRAME_HEADER_LEN {
            let err = decode_frame(&vec![0u8; len]).unwrap_err();
            assert_eq!(err, FrameError::TooShort(len));
        }
    }

    #[test]
    fn encode_then_decode_roundtrips() {
        for packet in [&IPV4_PACKET[..], &IPV6_PACKET[..]] {
            let frame = encode_frame(packet).unwrap();
            assert_eq!(frame.len(), FRAME_HEADER_LEN + packet.len());
            let (family, payload) = decode_frame(&frame).unwrap();
            assert_eq!(payload, packet);
            assert_eq!(family, IpFamily::from_packet(packet).unwrap());
        }
    }

    #[test]
    fn encode_rejects_bad_packets() {
        assert_eq!(encode_frame(&[]).unwrap_err(), FrameError::EmptyPacket);
        assert_eq!(
            encode_frame(&vec![0x50u8; 21]).unwrap_err(),
            FrameError::UnknownVersion(5)
        );
        let huge = vec![0x45u8; MAX_PACKET_LEN + 1];
        assert!(matches!(
            encode_frame(&huge).unwrap_err(),
            FrameError::TooLarge(_)
        ));
    }

    #[test]
    fn decode_rejects_oversized_payload() {
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + MAX_PACKET_LEN + 1);
        frame.extend_from_slice(&HEADER_IPV4);
        frame.extend(std::iter::repeat_n(0x45u8, MAX_PACKET_LEN + 1));
        assert!(matches!(
            decode_frame(&frame).unwrap_err(),
            FrameError::TooLarge(_)
        ));
    }

    #[test]
    fn max_size_packet_is_accepted() {
        let packet = vec![0x45u8; MAX_PACKET_LEN];
        let frame = encode_frame(&packet).unwrap();
        let (family, payload) = decode_frame(&frame).unwrap();
        assert_eq!(family, IpFamily::V4);
        assert_eq!(payload.len(), MAX_PACKET_LEN);
    }
}
