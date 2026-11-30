//! SOCKS5（RFC 1928 / 1929）。
//!
//! 与参考实现 `surge/surge-rs/crates/rea-proto-socks5` 的关键区别：**没有一处写死
//! `TokioTcp` / `TcpListener`**。所有握手都在 [`StreamConn`](znet_transport::StreamConn)
//! 上完成，所有拨号都走 [`Transport`](znet_transport::Transport)，因此同一份代码
//! 既能跑在物理网卡（`OsTransport`）上，也能跑在 EasyTier 虚拟 Socket
//! （`OverlayTransport`）与内存虚拟网（`MockTransport`）上。
//!
//! 地址类型（ATYP）支持 1 / 3 / 4：
//! - `ATYP=1` IPv4；
//! - `ATYP=3` 域名——**必须保留域名本身**，公司内网域名要靠它透传给远端解析；
//! - `ATYP=4` IPv6。

pub mod client;
pub mod server;
pub mod udp;

pub use client::Socks5Client;
pub use server::{Socks5Server, Socks5Request};
pub use udp::Socks5UdpAssociation;

use znet_core::{NetError, NetResult, Target};
use znet_transport::BoxStreamConn;

use crate::util::{read_exact, write_all};

/// 协议版本。
pub const VER: u8 = 0x05;

/// 方法协商：无认证。
pub const METHOD_NO_AUTH: u8 = 0x00;
/// 方法协商：用户名 / 密码。
pub const METHOD_USER_PASS: u8 = 0x02;
/// 方法协商：没有可接受的方法。
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xff;

/// 命令：TCP CONNECT。
pub const CMD_CONNECT: u8 = 0x01;
/// 命令：UDP ASSOCIATE。
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// 地址类型：IPv4。
pub const ATYP_IPV4: u8 = 0x01;
/// 地址类型：域名。
pub const ATYP_DOMAIN: u8 = 0x03;
/// 地址类型：IPv6。
pub const ATYP_IPV6: u8 = 0x04;

/// 用户名密码子协商版本。
const USER_PASS_VERSION: u8 = 0x01;

/// SOCKS5 响应码（RFC 1928 §6）。
pub mod reply {
    pub const SUCCEEDED: u8 = 0x00;
    pub const GENERAL_FAILURE: u8 = 0x01;
    pub const CONNECTION_NOT_ALLOWED: u8 = 0x02;
    pub const NETWORK_UNREACHABLE: u8 = 0x03;
    pub const HOST_UNREACHABLE: u8 = 0x04;
    pub const CONNECTION_REFUSED: u8 = 0x05;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    pub const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

/// 认证方式。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Auth {
    /// 无认证（RFC 1928 `0x00`）。
    #[default]
    None,
    /// 用户名 / 密码（RFC 1929 `0x02`）。
    UsernamePassword { username: String, password: String },
}

impl Auth {
    /// 本端希望使用的方法号。
    fn method(&self) -> u8 {
        match self {
            Auth::None => METHOD_NO_AUTH,
            Auth::UsernamePassword { .. } => METHOD_USER_PASS,
        }
    }
}

/// 把 [`Target`] 编码成 ATYP + 地址 + 端口（域名带长度前缀）。
pub fn encode_address(out: &mut Vec<u8>, target: &Target) -> NetResult<()> {
    match target {
        Target::Ip(std::net::SocketAddr::V4(addr)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(std::net::SocketAddr::V6(addr)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.len() > 255 {
                return Err(NetError::InvalidTarget(format!(
                    "domain longer than 255 bytes: {host}"
                )));
            }
            out.push(ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// 从字节切片解码地址，返回 `(目标, 消耗字节数)`；`buf[0]` 必须是 ATYP。
pub fn decode_address(buf: &[u8]) -> NetResult<(Target, usize)> {
    let Some((&atyp, rest)) = buf.split_first() else {
        return Err(NetError::Protocol("empty address".into()));
    };
    match atyp {
        ATYP_IPV4 => {
            if rest.len() < 6 {
                return Err(NetError::Protocol("truncated ipv4 address".into()));
            }
            let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((Target::Ip(std::net::SocketAddr::new(ip.into(), port)), 7))
        }
        ATYP_IPV6 => {
            if rest.len() < 18 {
                return Err(NetError::Protocol("truncated ipv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((
                Target::Ip(std::net::SocketAddr::new(
                    std::net::Ipv6Addr::from(octets).into(),
                    port,
                )),
                19,
            ))
        }
        ATYP_DOMAIN => {
            let Some(&len) = rest.first() else {
                return Err(NetError::Protocol("missing domain length".into()));
            };
            let len = len as usize;
            if rest.len() < 1 + len + 2 {
                return Err(NetError::Protocol("truncated domain address".into()));
            }
            let host = std::str::from_utf8(&rest[1..1 + len])
                .map_err(|_| NetError::Protocol("domain is not valid utf-8".into()))?;
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            let target = Target::domain(host, port)?;
            Ok((target, 1 + len + 2 + 1))
        }
        other => Err(NetError::Protocol(format!(
            "unsupported address type {other:#x}"
        ))),
    }
}

/// 从连接读出一个地址（ATYP 已单独读出）。
pub(crate) async fn read_address(conn: &mut BoxStreamConn, atyp: u8) -> NetResult<Target> {
    match atyp {
        ATYP_IPV4 => {
            let mut raw = [0u8; 6];
            read_exact(conn, &mut raw).await?;
            let ip = std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            Ok(Target::Ip(std::net::SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([raw[4], raw[5]]),
            )))
        }
        ATYP_IPV6 => {
            let mut raw = [0u8; 18];
            read_exact(conn, &mut raw).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            Ok(Target::Ip(std::net::SocketAddr::new(
                std::net::Ipv6Addr::from(octets).into(),
                u16::from_be_bytes([raw[16], raw[17]]),
            )))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(conn, &mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            read_exact(conn, &mut host).await?;
            let host = String::from_utf8(host)
                .map_err(|_| NetError::Protocol("domain is not valid utf-8".into()))?;
            let mut port = [0u8; 2];
            read_exact(conn, &mut port).await?;
            Target::domain(host, u16::from_be_bytes(port))
        }
        other => Err(NetError::Protocol(format!(
            "unsupported address type {other:#x}"
        ))),
    }
}

/// 读取服务端响应，返回 `(REP, BND.ADDR)`。
///
/// 无论成功失败都把 `BND.ADDR` 读完：残留字节会污染后续数据流。
pub(crate) async fn read_reply(conn: &mut BoxStreamConn) -> NetResult<(u8, Target)> {
    let mut head = [0u8; 4];
    read_exact(conn, &mut head).await?;
    if head[0] != VER {
        return Err(NetError::Protocol(format!(
            "unexpected socks5 version {:#x} in reply",
            head[0]
        )));
    }
    let rep = head[1];
    let bind = read_address(conn, head[3]).await?;
    Ok((rep, bind))
}

/// 发送响应。
pub(crate) async fn send_reply(
    conn: &mut BoxStreamConn,
    rep: u8,
    bind: Option<Target>,
) -> NetResult<()> {
    let bind = bind.unwrap_or_else(|| {
        Target::Ip(std::net::SocketAddr::new(
            std::net::Ipv4Addr::UNSPECIFIED.into(),
            0,
        ))
    });
    let mut out = Vec::with_capacity(22);
    out.push(VER);
    out.push(rep);
    out.push(0x00); // RSV
    encode_address(&mut out, &bind)?;
    write_all(conn, &out).await
}

/// 把 `NetError` 映射成 SOCKS5 响应码，让客户端得到可区分的失败原因。
pub(crate) fn reply_for_error(err: &NetError) -> u8 {
    match err {
        NetError::InvalidTarget(_) | NetError::InvalidEndpoint(_) => reply::HOST_UNREACHABLE,
        NetError::Unsupported(_) => reply::COMMAND_NOT_SUPPORTED,
        NetError::Auth(_) => reply::CONNECTION_NOT_ALLOWED,
        NetError::Timeout(_) => reply::NETWORK_UNREACHABLE,
        _ => reply::GENERAL_FAILURE,
    }
}

/// 用户名密码字节长度必须能塞进一字节长度前缀。
pub(crate) fn check_credentials(auth: &Auth) -> NetResult<()> {
    if let Auth::UsernamePassword {
        username,
        password,
    } = auth
    {
        if username.len() > 255 || password.len() > 255 {
            return Err(NetError::Config(
                "socks5 username/password must be at most 255 bytes".into(),
            ));
        }
    }
    Ok(())
}

/// 方法协商阶段，作为客户端发送 greeting 并处理选择结果。
pub(crate) async fn client_negotiate(conn: &mut BoxStreamConn, auth: &Auth) -> NetResult<()> {
    check_credentials(auth)?;
    let want = auth.method();
    write_all(conn, &[VER, 0x01, want]).await?;

    let mut choice = [0u8; 2];
    read_exact(conn, &mut choice).await?;
    if choice[0] != VER {
        return Err(NetError::Protocol(format!(
            "unexpected socks5 version {:#x} in method reply",
            choice[0]
        )));
    }
    if choice[1] == METHOD_NONE_ACCEPTABLE {
        return Err(NetError::Auth(
            "socks5 server accepted none of the offered methods".into(),
        ));
    }
    if choice[1] != want {
        return Err(NetError::Protocol(format!(
            "socks5 server chose method {:#x}, client offered {want:#x}",
            choice[1]
        )));
    }

    if let Auth::UsernamePassword {
        username,
        password,
    } = auth
    {
        let mut msg = Vec::with_capacity(3 + username.len() + password.len());
        msg.push(USER_PASS_VERSION);
        msg.push(username.len() as u8);
        msg.extend_from_slice(username.as_bytes());
        msg.push(password.len() as u8);
        msg.extend_from_slice(password.as_bytes());
        write_all(conn, &msg).await?;

        let mut status = [0u8; 2];
        read_exact(conn, &mut status).await?;
        if status[1] != 0x00 {
            return Err(NetError::Auth(
                "socks5 username/password authentication rejected".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn round_trip(target: Target) {
        let mut buf = Vec::new();
        encode_address(&mut buf, &target).unwrap();
        let (decoded, used) = decode_address(&buf).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(used, buf.len());
    }

    #[test]
    fn atyp_ipv4_round_trip() {
        round_trip(Target::Ip("1.2.3.4:8080".parse::<SocketAddr>().unwrap()));
    }

    #[test]
    fn atyp_ipv6_round_trip() {
        round_trip(Target::Ip("[2001:db8::1]:443".parse::<SocketAddr>().unwrap()));
    }

    #[test]
    fn atyp_domain_round_trip() {
        round_trip(Target::domain("internal.corp.example", 8443).unwrap());
    }

    #[test]
    fn domain_encoding_keeps_name_not_ip() {
        let target = Target::domain("company.internal", 443).unwrap();
        let mut buf = Vec::new();
        encode_address(&mut buf, &target).unwrap();
        assert_eq!(buf[0], ATYP_DOMAIN);
        assert_eq!(buf[1] as usize, "company.internal".len());
        assert_eq!(&buf[2..2 + 16], b"company.internal");
    }

    #[test]
    fn oversize_domain_is_rejected() {
        let target = Target::domain("a".repeat(256), 80).unwrap();
        let mut buf = Vec::new();
        assert!(matches!(
            encode_address(&mut buf, &target),
            Err(NetError::InvalidTarget(_))
        ));
    }

    #[test]
    fn unknown_atyp_is_rejected() {
        assert!(matches!(
            decode_address(&[0x02, 0, 0]),
            Err(NetError::Protocol(_))
        ));
    }

    #[test]
    fn truncated_addresses_are_rejected() {
        assert!(decode_address(&[ATYP_IPV4, 1, 2]).is_err());
        assert!(decode_address(&[ATYP_IPV6, 1]).is_err());
        assert!(decode_address(&[ATYP_DOMAIN, 5, b'a']).is_err());
        assert!(decode_address(&[]).is_err());
    }

    #[test]
    fn error_mapping_is_stable() {
        assert_eq!(
            reply_for_error(&NetError::Unsupported("x".into())),
            reply::COMMAND_NOT_SUPPORTED
        );
        assert_eq!(
            reply_for_error(&NetError::Auth("x".into())),
            reply::CONNECTION_NOT_ALLOWED
        );
        assert_eq!(
            reply_for_error(&NetError::Timeout("x".into())),
            reply::NETWORK_UNREACHABLE
        );
        assert_eq!(
            reply_for_error(&NetError::Other("x".into())),
            reply::GENERAL_FAILURE
        );
    }

    #[test]
    fn credentials_are_length_checked() {
        let auth = Auth::UsernamePassword {
            username: "u".repeat(256),
            password: "p".into(),
        };
        assert!(check_credentials(&auth).is_err());
        let ok = Auth::UsernamePassword {
            username: "u".into(),
            password: "p".into(),
        };
        assert!(check_credentials(&ok).is_ok());
    }

    #[test]
    fn auth_method_numbers_are_rfc_values() {
        assert_eq!(Auth::None.method(), METHOD_NO_AUTH);
        assert_eq!(
            Auth::UsernamePassword {
                username: "u".into(),
                password: "p".into()
            }
            .method(),
            METHOD_USER_PASS
        );
    }
}