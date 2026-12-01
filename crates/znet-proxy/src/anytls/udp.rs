//! AnyTLS UDP：UoT v2（UDP-over-TCP）Connect 模式。
//!
//! AnyTLS 本身没有 UDP 命令，社区通行做法（sing-box / anytls-rs）是把 UDP
//! 包塞进一条普通的 AnyTLS 流：目标地址写魔法域名
//! `sp.v2.udp-over-tcp.arpa`，流内再说 UoT v2。
//!
//! UoT v2 请求（流开头一次）：
//!
//! ```text
//! | isConnect | ATYP | address | port |
//! | u8 (=1)   | u8   | variable| u16be|
//! ```
//!
//! Connect 模式的数据包（双向相同）：
//!
//! ```text
//! | length(u16be) | data |
//! ```
//!
//! 非 Connect 模式的包还会带每包目标地址，本模块提供编解码以便与
//! 服务端协商或测试，但客户端默认使用 Connect 模式（一条会话一个目标）。

use std::io;
use std::net::SocketAddr;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamConn, Datagram, StreamConn};

use super::client::{encode_target, AnyTlsClient};

/// UoT v2 魔法域名。
pub const UOT_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
/// 魔法域名使用的端口（服务端不关心）。
pub const UOT_MAGIC_PORT: u16 = 0;
/// Connect 模式单包上限（长度字段是 u16）。
pub const UOT_MAX_PAYLOAD: usize = u16::MAX as usize;

/// UoT 非 Connect 包的地址类型（注意与 SOCKS5 的 ATYP 不同）。
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

/// 编码 UoT v2 请求头。
pub fn encode_uot_request(is_connect: bool, target: &Target) -> NetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + 32);
    out.push(u8::from(is_connect));
    out.extend_from_slice(&encode_target(target)?);
    Ok(out)
}

/// 编码 Connect 模式数据包：`u16be length + payload`。
pub fn encode_connect_packet(payload: &[u8]) -> NetResult<Vec<u8>> {
    if payload.len() > UOT_MAX_PAYLOAD {
        return Err(NetError::Protocol(format!(
            "uot payload of {} bytes exceeds the u16 frame limit",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 编码非 Connect 模式数据包：`UoT 地址 + u16be length + payload`。
pub fn encode_non_connect_packet(target: &Target, payload: &[u8]) -> NetResult<Vec<u8>> {
    if payload.len() > UOT_MAX_PAYLOAD {
        return Err(NetError::Protocol(format!(
            "uot payload of {} bytes exceeds the u16 frame limit",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(32 + payload.len());
    encode_uot_address(&mut out, target)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 解码非 Connect 模式数据包，返回 `(目标, 载荷, 消耗字节数)`。
pub fn decode_non_connect_packet(buf: &[u8]) -> NetResult<(Target, &[u8], usize)> {
    let (target, mut pos) = decode_uot_address(buf)?;
    if pos + 2 > buf.len() {
        return Err(NetError::Protocol(
            "uot packet is missing its length field".into(),
        ));
    }
    let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if pos + len > buf.len() {
        return Err(NetError::Protocol(format!(
            "uot packet claims {len} bytes but only {} remain",
            buf.len() - pos
        )));
    }
    Ok((target, &buf[pos..pos + len], pos + len))
}

fn encode_uot_address(out: &mut Vec<u8>, target: &Target) -> NetResult<()> {
    match target {
        Target::Ip(SocketAddr::V4(addr)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(SocketAddr::V6(addr)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(NetError::InvalidTarget(format!(
                    "uot domain length {} is out of range",
                    bytes.len()
                )));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn decode_uot_address(buf: &[u8]) -> NetResult<(Target, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(NetError::Protocol("empty uot address".into()));
    };
    match atyp {
        UOT_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(NetError::Protocol("truncated uot ipv4 address".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Target::Ip(SocketAddr::from((ip, port))), 7))
        }
        UOT_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(NetError::Protocol("truncated uot ipv6 address".into()));
            }
            let octets: [u8; 16] = buf[1..17].try_into().expect("16 bytes");
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Target::Ip(SocketAddr::from((ip, port))), 19))
        }
        UOT_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(NetError::Protocol("truncated uot domain address".into()));
            }
            let len = buf[1] as usize;
            if len == 0 {
                return Err(NetError::Protocol("uot domain has zero length".into()));
            }
            if buf.len() < 2 + len + 2 {
                return Err(NetError::Protocol("truncated uot domain address".into()));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| NetError::Protocol("uot domain is not valid utf-8".into()))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Target::domain(host, port)?, 4 + len))
        }
        other => Err(NetError::Protocol(format!(
            "unknown uot address type {other:#x}"
        ))),
    }
}

/// 一条 UoT v2（Connect 模式）UDP 通道。
pub struct AnyTlsUdpSocket {
    read: BoxStreamConn,
    write: BoxStreamConn,
    dest: SocketAddr,
}

impl AnyTlsUdpSocket {
    pub fn new(read: BoxStreamConn, write: BoxStreamConn, dest: SocketAddr) -> Self {
        Self { read, write, dest }
    }

    /// 会话固定的对端地址。
    pub fn dest(&self) -> SocketAddr {
        self.dest
    }
}

impl Datagram for AnyTlsUdpSocket {
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        dst: Endpoint,
    ) -> znet_transport::BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let target = match dst {
                Endpoint::Direct { addr } => addr,
                Endpoint::Overlay { ip, port } => SocketAddr::new(ip, port),
            };
            if target != self.dest {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "uot connect session is bound to {} but got {target}",
                        self.dest
                    ),
                ));
            }
            let packet = encode_connect_packet(buf)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            self.write.write_all(&packet).await?;
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> znet_transport::BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let mut len_bytes = [0u8; 2];
            read_exact(&mut self.read, &mut len_bytes).await?;
            let len = u16::from_be_bytes(len_bytes) as usize;
            if len > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "uot packet of {len} bytes exceeds caller buffer {}",
                        buf.len()
                    ),
                ));
            }
            read_exact(&mut self.read, &mut buf[..len]).await?;
            Ok((len, Endpoint::direct(self.dest)))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::direct(self.dest))
    }
}

async fn read_exact(conn: &mut BoxStreamConn, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = conn.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "uot stream closed mid-packet",
            ));
        }
        filled += n;
    }
    Ok(())
}

impl AnyTlsClient {
    /// 为固定 UDP 目标建立 UoT v2（Connect 模式）会话。
    pub async fn connect_udp(&self, dest: SocketAddr) -> NetResult<AnyTlsUdpSocket> {
        let magic = Target::Domain {
            host: UOT_MAGIC_HOST.to_string(),
            port: UOT_MAGIC_PORT,
        };
        let mut stream = self.connect(&magic).await?;
        let request = encode_uot_request(true, &Target::Ip(dest))?;
        stream.write_all(&request).await.map_err(NetError::Io)?;

        let (read, write) = stream.split_conn().ok_or_else(|| {
            NetError::Unsupported("anytls stream does not support split_conn".into())
        })?;
        Ok(AnyTlsUdpSocket::new(read, write, dest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn request_starts_with_is_connect_and_socks_address() {
        let request = encode_uot_request(
            true,
            &Target::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))),
        )
        .unwrap();
        assert_eq!(request[0], 1);
        assert_eq!(request[1], 0x01);
        assert_eq!(&request[2..6], &[127, 0, 0, 1]);
        assert_eq!(&request[6..8], &53u16.to_be_bytes());

        let request =
            encode_uot_request(false, &Target::domain("dns.example", 53).unwrap()).unwrap();
        assert_eq!(request[0], 0);
        assert_eq!(request[1], 0x03);
    }

    #[test]
    fn connect_packet_round_trips_through_length_prefix() {
        let packet = encode_connect_packet(b"hello").unwrap();
        assert_eq!(&packet[..2], &5u16.to_be_bytes());
        assert_eq!(&packet[2..], b"hello");
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let too_big = vec![0u8; UOT_MAX_PAYLOAD + 1];
        assert!(encode_connect_packet(&too_big).is_err());
    }

    #[test]
    fn non_connect_codec_round_trips_ipv4_and_ipv6() {
        let v4 = Target::Ip(SocketAddr::from((Ipv4Addr::new(1, 2, 3, 4), 5353)));
        let packet = encode_non_connect_packet(&v4, b"dns").unwrap();
        assert_eq!(packet[0], UOT_ATYP_IPV4);
        let (target, payload, consumed) = decode_non_connect_packet(&packet).unwrap();
        assert_eq!(target, v4);
        assert_eq!(payload, b"dns");
        assert_eq!(consumed, packet.len());

        let v6 = Target::Ip(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443));
        let packet = encode_non_connect_packet(&v6, b"quic").unwrap();
        assert_eq!(packet[0], UOT_ATYP_IPV6);
        let (target, payload, _) = decode_non_connect_packet(&packet).unwrap();
        assert_eq!(target, v6);
        assert_eq!(payload, b"quic");
    }

    #[test]
    fn non_connect_domain_uses_uot_atyp_two() {
        let target = Target::domain("dns.example", 53).unwrap();
        let packet = encode_non_connect_packet(&target, b"x").unwrap();
        assert_eq!(packet[0], UOT_ATYP_DOMAIN);
        let (decoded, payload, consumed) = decode_non_connect_packet(&packet).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"x");
        assert_eq!(consumed, packet.len());
    }

    #[test]
    fn malformed_non_connect_packets_are_rejected() {
        assert!(decode_non_connect_packet(&[]).is_err());
        assert!(decode_non_connect_packet(&[UOT_ATYP_IPV4, 1, 2]).is_err());
        assert!(decode_non_connect_packet(&[UOT_ATYP_IPV4, 1, 2, 3, 4, 0, 53]).is_err());
        assert!(decode_non_connect_packet(&[0x09, 1, 2]).is_err());
        // 长度字段声明 5 字节但只有 1 字节载荷。
        let mut packet = vec![UOT_ATYP_IPV4, 1, 2, 3, 4, 0, 53];
        packet.extend_from_slice(&5u16.to_be_bytes());
        packet.push(b'x');
        assert!(decode_non_connect_packet(&packet).is_err());
    }

    #[test]
    fn zero_length_domain_is_rejected() {
        let packet = [UOT_ATYP_DOMAIN, 0u8, 0, 53, 0, 0];
        assert!(decode_non_connect_packet(&packet).is_err());
    }
}
