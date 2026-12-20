//! HTTP CONNECT 服务端。
//!
//! 只代理 `CONNECT`：z-net 的出口是隧道，不做普通 HTTP 正向代理（那会把
//! 请求正文与规则分流耦合进来，超出传输层职责）。

use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, PrefixedConn, Transport};

use super::{base64_encode, parse_connect_authority, read_header, ProxyAuth};
use crate::relay::relay_bidirectional;
use crate::util::write_all;

const RESPONSE_200: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESPONSE_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
const RESPONSE_407: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"znet\"\r\nConnection: close\r\n\r\n";
const RESPONSE_501: &[u8] = b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n";
const RESPONSE_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";

/// HTTP CONNECT 服务端。
pub struct HttpConnectServer {
    transport: Arc<dyn Transport>,
    auth: Option<ProxyAuth>,
}

impl HttpConnectServer {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            auth: None,
        }
    }

    /// 要求客户端提供 `Proxy-Authorization: Basic ...`。
    pub fn with_auth(mut self, auth: Option<ProxyAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// 处理一条已完成传输层接受的连接。
    pub async fn serve_conn(&self, conn: BoxStreamConn) -> NetResult<()> {
        let mut conn = conn;
        let (head, leftover) = read_header(&mut conn).await?;

        if let Some(auth) = &self.auth {
            if let Err(err) = check_proxy_authorization(&head, auth) {
                let _ = write_all(&mut conn, RESPONSE_407).await;
                return Err(err);
            }
        }

        let authority = match parse_connect_authority(&head) {
            Ok(authority) => authority,
            Err(err) => {
                let _ = write_all(&mut conn, RESPONSE_400).await;
                return Err(err);
            }
        };
        let target = match Target::parse_authority(authority) {
            Ok(target) => target,
            Err(err) => {
                let _ = write_all(&mut conn, RESPONSE_400).await;
                return Err(err);
            }
        };

        let Some(addr) = target.as_socket_addr() else {
            let _ = write_all(&mut conn, RESPONSE_501).await;
            return Err(NetError::Unsupported(
                "http CONNECT exit cannot resolve domain targets yet; dial an IP target".into(),
            ));
        };

        let upstream = match self.transport.dial(Endpoint::direct(addr)).await {
            Ok(upstream) => upstream,
            Err(err) => {
                let _ = write_all(&mut conn, RESPONSE_502).await;
                return Err(err);
            }
        };
        write_all(&mut conn, RESPONSE_200).await?;

        // CONNECT 之后客户端可能已经把首包（TLS ClientHello）发过来，
        // 必须先把残余字节交给上游，否则表现为「隧道建好但对端一直等」。
        let client: BoxStreamConn = if leftover.is_empty() {
            conn
        } else {
            Box::new(PrefixedConn::new(leftover, conn))
        };
        relay_bidirectional(client, upstream).await
    }

    /// 接受循环：每条连接一个任务。
    pub async fn serve(self: Arc<Self>, mut acceptor: BoxStreamAcceptor) -> NetResult<()> {
        loop {
            let (conn, _peer) = acceptor.accept().await.map_err(NetError::Io)?;
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = server.serve_conn(conn).await;
            });
        }
    }
}

/// 校验 `Proxy-Authorization: Basic <base64(user:pass)>`。
///
/// 直接比较编码后的期望值，省掉一份 base64 解码实现——这里只需要
/// 「是否等于预期凭据」，不需要真正还原用户名密码。
pub(crate) fn check_proxy_authorization(head: &str, auth: &ProxyAuth) -> NetResult<()> {
    let expected = base64_encode(format!("{}:{}", auth.username, auth.password).as_bytes());
    let presented = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("proxy-authorization") {
            Some(value.trim())
        } else {
            None
        }
    });

    match presented {
        Some(value)
            if value.split_once(' ').is_some_and(|(scheme, token)| {
                scheme.eq_ignore_ascii_case("Basic")
                    && constant_time_eq::constant_time_eq(token.as_bytes(), expected.as_bytes())
            }) =>
        {
            Ok(())
        }
        Some(_) => Err(NetError::Auth(
            "http proxy credentials were rejected".into(),
        )),
        None => Err(NetError::Auth(
            "http proxy requires Proxy-Authorization".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> ProxyAuth {
        ProxyAuth::new("peer", "s3cret")
    }

    #[test]
    fn correct_basic_credentials_are_accepted() {
        let head = format!(
            "CONNECT 1.2.3.4:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            base64_encode(b"peer:s3cret")
        );
        assert!(check_proxy_authorization(&head, &auth()).is_ok());
        assert!(check_proxy_authorization(&head.replace("Basic ", "bAsIc "), &auth()).is_ok());
        assert!(check_proxy_authorization(&head.replace("Basic c", "Basic C"), &auth()).is_err());
        // 头部名大小写不敏感。
        let head = head.replace("Proxy-Authorization", "proxy-authorization");
        assert!(check_proxy_authorization(&head, &auth()).is_ok());
    }

    #[test]
    fn missing_or_wrong_credentials_are_rejected() {
        let missing = "CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(matches!(
            check_proxy_authorization(missing, &auth()),
            Err(NetError::Auth(_))
        ));

        let wrong = format!(
            "CONNECT 1.2.3.4:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            base64_encode(b"peer:wrong")
        );
        assert!(matches!(
            check_proxy_authorization(&wrong, &auth()),
            Err(NetError::Auth(_))
        ));
    }
}
