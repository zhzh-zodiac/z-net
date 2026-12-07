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
    frame: Vec<u8>,
}

impl AnyTlsUdpSocket {
    pub fn new(read: BoxStreamConn, write: BoxStreamConn, dest: SocketAddr) -> Self {
        Self {
            read,
            write,
            dest,
            frame: Vec::new(),
        }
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
            // The routed UDP worker can interrupt a receive to send an uplink packet.
            // Keep consumed stream bytes on the socket so the next receive resumes the frame.
            self.read_frame_to(2).await?;
            let len = u16::from_be_bytes([self.frame[0], self.frame[1]]) as usize;
            self.read_frame_to(2 + len).await?;
            if len > buf.len() {
                self.frame.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "uot packet of {len} bytes exceeds caller buffer {}",
                        buf.len()
                    ),
                ));
            }
            buf[..len].copy_from_slice(&self.frame[2..]);
            self.frame.clear();
            Ok((len, Endpoint::direct(self.dest)))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        Some(Endpoint::direct(self.dest))
    }
}

impl AnyTlsUdpSocket {
    async fn read_frame_to(&mut self, end: usize) -> io::Result<()> {
        let mut chunk = [0; 2048];
        while self.frame.len() < end {
            let limit = (end - self.frame.len()).min(chunk.len());
            let n = self.read.read(&mut chunk[..limit]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "uot stream closed mid-packet",
                ));
            }
            self.frame.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }
}

impl AnyTlsClient {
    /// 为固定 UDP 目标建立 UoT v2（Connect 模式）会话。
    pub async fn connect_udp(&self, dest: SocketAddr) -> NetResult<AnyTlsUdpSocket> {
        self.connect_udp_target(&Target::Ip(dest), dest).await
    }

    /// 建立固定目标会话，保留域名并对外使用逻辑地址。
    pub async fn connect_udp_target(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<AnyTlsUdpSocket> {
        let request = encode_uot_request(true, target)?;
        let magic = Target::Domain {
            host: UOT_MAGIC_HOST.to_string(),
            port: UOT_MAGIC_PORT,
        };
        let mut stream = self.connect(&magic).await?;
        stream.write_all(&request).await.map_err(NetError::Io)?;

        let (read, write) = stream.split_conn().ok_or_else(|| {
            NetError::Unsupported("anytls stream does not support split_conn".into())
        })?;
        Ok(AnyTlsUdpSocket::new(read, write, logical_dest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn oversized_frame_is_consumed_even_if_receive_is_interrupted() {
        let transport = znet_transport::MockTransport::new();
        let dest = "127.0.0.1:9000".parse().unwrap();
        let mut listener = transport.listen_addr(dest).await.unwrap();
        let read = transport.dial_addr(dest).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let write = transport.dial_addr(dest).await.unwrap();
        let mut socket = AnyTlsUdpSocket::new(read, write, dest);
        let mut buf = [0; 3];

        peer.write_all(b"\0\x05ab").await.unwrap();
        tokio::select! {
            biased;
            _ = socket.recv_from(&mut buf) => panic!("oversized frame is still incomplete"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(socket.frame, b"\0\x05ab");

        peer.write_all(b"cde\0\x03dns").await.unwrap();
        peer.shutdown().await.unwrap();
        let err = socket.recv_from(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            socket.recv_from(&mut buf).await.unwrap(),
            (3, Endpoint::direct(dest)),
        );
        assert_eq!(&buf, b"dns");
    }

    #[tokio::test]
    async fn connect_udp_target_encodes_domain_and_round_trips() {
        use std::sync::Arc;
        use std::time::Duration;

        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;
        use znet_transport::OsTransport;

        use crate::anytls::session::{Frame, FrameReader, CMD_PSH};

        tokio::time::timeout(Duration::from_secs(5), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (partial_tx, partial_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut auth = [0; 34];
                tls.read_exact(&mut auth).await.unwrap();
                let pad_len = u16::from_be_bytes([auth[32], auth[33]]);
                tls.read_exact(&mut vec![0; usize::from(pad_len)])
                    .await
                    .unwrap();
                let (reader, mut writer) = tokio::io::split(tls);
                let mut reader = FrameReader::new(reader);
                let target = next_psh(&mut reader).await;
                assert_eq!(
                    target.data,
                    encode_target(&Target::Domain {
                        host: UOT_MAGIC_HOST.to_owned(),
                        port: UOT_MAGIC_PORT,
                    })
                    .unwrap()
                );
                let request = next_psh(&mut reader).await;
                assert_eq!(request.data, b"\x01\x03\x0bdns.example\x01\xbb");

                let uplink = next_psh(&mut reader).await;
                assert_eq!(uplink.data, b"\0\x04quic");
                let partial = Frame::new(CMD_PSH, target.sid, vec![0]).encode();
                writer.write_all(&partial).await.unwrap();
                partial_tx.send(()).unwrap();

                // Complete the reply after an interrupted receive and a second uplink.
                assert_eq!(next_psh(&mut reader).await.data, b"\0\x05retry");
                let remaining = Frame::new(CMD_PSH, target.sid, b"\x05reply".to_vec()).encode();
                writer.write_all(&remaining).await.unwrap();
                writer.shutdown().await.unwrap();
            });

            async fn next_psh<R: tokio::io::AsyncRead + Unpin + Send>(
                reader: &mut FrameReader<R>,
            ) -> Frame {
                loop {
                    let frame = reader.next().await.unwrap().unwrap();
                    if frame.cmd == CMD_PSH {
                        return frame;
                    }
                }
            }

            let client = AnyTlsClient::new(
                Arc::new(OsTransport::new()),
                Endpoint::direct(addr),
                "secret",
            )
            .with_sni("localhost")
            .with_skip_cert_verify(true);
            let dest: SocketAddr = "198.18.0.7:443".parse().unwrap();
            let mut udp = client
                .connect_udp_target(&Target::domain("dns.example", 443).unwrap(), dest)
                .await
                .unwrap();
            udp.send_to(b"quic", Endpoint::direct(dest)).await.unwrap();
            partial_rx.await.unwrap();
            let mut buf = [0; 32];
            while udp.frame.is_empty() {
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), udp.recv_from(&mut buf))
                        .await
                        .is_err()
                );
            }
            assert_eq!(udp.frame, [0]);
            udp.send_to(b"retry", Endpoint::direct(dest)).await.unwrap();
            let (len, source) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(source, Endpoint::direct(dest));
            assert_eq!(&buf[..len], b"reply");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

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
