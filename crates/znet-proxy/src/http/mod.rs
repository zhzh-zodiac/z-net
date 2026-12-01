//! HTTP CONNECT 代理（客户端与服务端共用编解码）。
//!
//! 两个容易漏的细节，这里显式处理：
//!
//! 1. **响应头之后可能紧跟上游数据**。CONNECT 一旦回 `200`，对端可能立刻推数据；
//!    读头时必须把残余字节留下交给上层，不能丢（客户端用 `PrefixedConn`，
//!    服务端把残余字节当作隧道首批上行数据）。
//! 2. **407 是「需要代理认证」**，与普通 4xx/5xx 区分：前者补凭据可重试，
//!    后者不能。

pub mod client;
pub mod server;

pub use client::{HttpConnectClient, ProxyAuth};
pub use server::HttpConnectServer;

/// 响应头读取上限，避免恶意端无限发头。
pub(crate) const MAX_HEADER_BYTES: usize = 32 * 1024;

use znet_core::{NetError, NetResult};
use znet_transport::BoxStreamConn;

use crate::util::read_some;

/// 读取直到 `\r\n\r\n`，返回（头部文本，头部之后的残余字节）。
pub(crate) async fn read_header(conn: &mut BoxStreamConn) -> NetResult<(String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end) = find_header_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let leftover = buf[end..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(NetError::Protocol(format!(
                "http header exceeded {MAX_HEADER_BYTES} bytes"
            )));
        }
        let n = read_some(conn, &mut chunk).await?;
        if n == 0 {
            return Err(NetError::Protocol(
                "connection closed before http header completed".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// 找出 `\r\n\r\n` 并返回其后的位置。
pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// 标准 base64（含 padding）。只为 `Proxy-Authorization` 一处需求，不引入依赖。
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 0x3f] as char);
        out.push(TABLE[(n >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// 从请求行中取出 `CONNECT` 的 authority。
pub(crate) fn parse_connect_authority(head: &str) -> NetResult<&str> {
    let status_line = head.lines().next().unwrap_or_default().trim_end();
    let mut parts = status_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| NetError::Protocol("missing http request method".into()))?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err(NetError::Protocol(format!(
            "unsupported http method {method:?}, only CONNECT is proxied"
        )));
    }
    let authority = parts
        .next()
        .ok_or_else(|| NetError::Protocol("missing CONNECT authority".into()))?;
    let version = parts
        .next()
        .ok_or_else(|| NetError::Protocol("missing http version".into()))?;
    if !version.starts_with("HTTP/") {
        return Err(NetError::Protocol(format!(
            "malformed http version {version:?}"
        )));
    }
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn header_end_is_found() {
        assert_eq!(find_header_end(b"HTTP/1.1 200 OK\r\n\r\nrest"), Some(19));
        assert_eq!(find_header_end(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn connect_authority_is_parsed() {
        assert_eq!(
            parse_connect_authority("CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: x").unwrap(),
            "1.2.3.4:443"
        );
        assert_eq!(
            parse_connect_authority("CONNECT example.com:8443 HTTP/1.0").unwrap(),
            "example.com:8443"
        );
        assert_eq!(
            parse_connect_authority("CONNECT [::1]:443 HTTP/1.1").unwrap(),
            "[::1]:443"
        );
    }

    #[test]
    fn non_connect_methods_are_rejected() {
        assert!(parse_connect_authority("GET / HTTP/1.1").is_err());
        assert!(parse_connect_authority("CONNECT").is_err());
        assert!(parse_connect_authority("CONNECT 1.2.3.4:443").is_err());
        assert!(parse_connect_authority("CONNECT 1.2.3.4:443 SPDY/1").is_err());
    }
}
