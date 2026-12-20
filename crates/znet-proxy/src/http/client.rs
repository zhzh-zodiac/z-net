//! HTTP CONNECT 客户端。

use std::sync::Arc;

use znet_core::{NetError, NetResult, ServerAddr, Target};
use znet_transport::{resolve_server, BoxStreamConn, HostResolver, PrefixedConn, Transport};

use super::{base64_encode, read_header};
use crate::util::write_all;

/// 代理认证凭据（`Proxy-Authorization: Basic`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl ProxyAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// HTTP CONNECT 客户端。
#[derive(Clone)]
pub struct HttpConnectClient {
    transport: Arc<dyn Transport>,
    proxy: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    auth: Option<ProxyAuth>,
    tls: bool,
}

impl HttpConnectClient {
    pub fn new(
        transport: Arc<dyn Transport>,
        proxy: impl Into<ServerAddr>,
        auth: Option<ProxyAuth>,
    ) -> Self {
        Self {
            transport,
            proxy: proxy.into(),
            resolver: None,
            auth,
            tls: false,
        }
    }

    pub fn from_outbound_with_resolver(
        transport: Arc<dyn Transport>,
        outbound: &znet_core::HttpOutbound,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self::new(
            transport,
            outbound.server.clone(),
            outbound.username.as_ref().map(|username| {
                ProxyAuth::new(username, outbound.password.clone().unwrap_or_default())
            }),
        )
        .with_resolver(resolver)
        .with_tls(outbound.tls)
    }

    pub fn with_tls(mut self, enabled: bool) -> Self {
        self.tls = enabled;
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// 建连并完成 CONNECT 握手。
    ///
    /// 返回的连接**已带上响应头之后的残余数据**（若代理紧跟响应推了数据）。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        let mut conn = if self.tls {
            crate::tls::boxed(
                crate::tls::open_tls(
                    Arc::clone(&self.transport),
                    &self.proxy,
                    self.resolver.clone(),
                    &self.proxy.host_string(),
                    false,
                    &[],
                )
                .await?,
            )
        } else {
            self.transport
                .dial(resolve_server(&self.proxy, self.resolver.as_deref()).await?)
                .await?
        };
        let leftover = self.handshake(&mut conn, target).await?;
        Ok(Box::new(PrefixedConn::new(leftover, conn)))
    }

    async fn handshake(&self, conn: &mut BoxStreamConn, target: &Target) -> NetResult<Vec<u8>> {
        let authority = authority_of(target);
        if authority
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
        {
            return Err(NetError::InvalidTarget("invalid CONNECT authority".into()));
        }
        let mut request = String::with_capacity(160);
        request.push_str(&format!("CONNECT {authority} HTTP/1.1\r\n"));
        request.push_str(&format!("Host: {authority}\r\n"));
        request.push_str("Proxy-Connection: keep-alive\r\n");
        if let Some(auth) = &self.auth {
            let token = base64_encode(format!("{}:{}", auth.username, auth.password).as_bytes());
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str("\r\n");
        write_all(conn, request.as_bytes()).await?;

        let (head, leftover) = read_header(conn).await?;
        check_status(&head)?;
        Ok(leftover)
    }
}

/// 目标的 `host:port`；IPv6 需要方括号。
pub(crate) fn authority_of(target: &Target) -> String {
    match target {
        Target::Domain { host, port } => format!("{host}:{port}"),
        Target::Ip(std::net::SocketAddr::V4(addr)) => format!("{}:{}", addr.ip(), addr.port()),
        Target::Ip(std::net::SocketAddr::V6(addr)) => format!("[{}]:{}", addr.ip(), addr.port()),
    }
}

fn check_status(head: &str) -> NetResult<()> {
    let status_line = head.lines().next().unwrap_or_default().trim_end();
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| NetError::Protocol("missing http status line".into()))?;
    if !version.starts_with("HTTP/") {
        return Err(NetError::Protocol(format!(
            "malformed http status line: {status_line:?}"
        )));
    }
    let code: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| NetError::Protocol(format!("malformed status code: {status_line:?}")))?;

    match code {
        200..=299 => Ok(()),
        407 => Err(NetError::Auth(
            "http proxy requires authentication (407)".into(),
        )),
        other => Err(NetError::Protocol(format!(
            "http CONNECT rejected with status {other}"
        ))),
    }
}
