use crate::{
    parse_subscription, validate_server_host, FetchPolicy, SubscriptionCache, SubscriptionConfig,
    SubscriptionUserInfo, MAX_BODY,
};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxFuture, BoxStreamConn, HostResolver, Transport};

/// Inject a named proxy route without coupling subscription parsing to proxy protocols.
pub trait ProxyDialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        name: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, NetResult<BoxStreamConn>>;
}
trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
// Bridge the common StreamConn split interface, including AnyTLS streams and
// HTTP CONNECT streams with a prefetched prefix. Abort both pumps on timeout/drop.
struct StreamIo {
    inner: tokio::io::DuplexStream,
    pumps: [tokio::task::JoinHandle<()>; 2],
}
impl Drop for StreamIo {
    fn drop(&mut self) {
        for pump in &self.pumps {
            pump.abort();
        }
    }
}
impl AsyncRead for StreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
fn stream_io(conn: BoxStreamConn) -> NetResult<StreamIo> {
    let (mut read, mut write) = conn
        .split_conn()
        .ok_or_else(|| NetError::Unsupported("HTTP requires split_conn".into()))?;
    let (inner, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rx, mut tx) = tokio::io::split(bridge);
    let download = tokio::spawn(async move {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            match read.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tx.shutdown().await;
    });
    let upload = tokio::spawn(async move {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            match rx.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = write.shutdown().await;
    });
    Ok(StreamIo {
        inner,
        pumps: [download, upload],
    })
}
#[derive(Debug)]
pub struct FetchResponse {
    pub body: String,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u64>,
}
impl FetchResponse {
    pub fn parse(self, config: &SubscriptionConfig) -> NetResult<SubscriptionCache> {
        let mut cache = parse_subscription(config, &self.body)?;
        cache.userinfo = self.userinfo;
        cache.profile_title = self.profile_title;
        cache.update_interval_hours = self.update_interval_hours;
        Ok(cache)
    }
}
pub struct SubscriptionFetcher {
    transport: Arc<dyn Transport>,
    resolver: Arc<dyn HostResolver>,
    proxy: Option<Arc<dyn ProxyDialer>>,
    fallback: Option<String>,
}
impl SubscriptionFetcher {
    pub fn new(transport: Arc<dyn Transport>, resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            transport,
            resolver,
            proxy: None,
            fallback: None,
        }
    }
    pub fn with_proxy(mut self, proxy: Arc<dyn ProxyDialer>, fallback: Option<String>) -> Self {
        self.proxy = Some(proxy);
        self.fallback = fallback;
        self
    }
    pub async fn fetch(&self, config: &SubscriptionConfig) -> NetResult<FetchResponse> {
        config.validate()?;
        tokio::time::timeout(Duration::from_secs(15), async {
            match &config.fetch_policy {
                FetchPolicy::Direct => self.fetch_route(config, None).await,
                FetchPolicy::Proxy(name) => self.fetch_route(config, Some(name)).await,
                FetchPolicy::Auto => match tokio::time::timeout(
                    Duration::from_secs(if self.fallback.is_some() { 7 } else { 15 }),
                    self.fetch_route(config, None),
                )
                .await
                .unwrap_or_else(|_| {
                    Err(NetError::Timeout(
                        "direct subscription fetch timed out".into(),
                    ))
                }) {
                    Err(e)
                        if matches!(
                            e,
                            NetError::Io(_) | NetError::Dns(_) | NetError::Timeout(_)
                        ) && self.fallback.is_some() =>
                    {
                        self.fetch_route(config, self.fallback.as_deref()).await
                    }
                    result => result,
                },
            }
        })
        .await
        .map_err(|_| NetError::Timeout("subscription fetch timed out".into()))?
    }
    async fn fetch_route(
        &self,
        config: &SubscriptionConfig,
        proxy: Option<&str>,
    ) -> NetResult<FetchResponse> {
        let mut url = url::Url::parse(&config.url).map_err(|_| bad("invalid subscription URL"))?;
        for redirect in 0..=5 {
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(bad("unsupported subscription URL"));
            }
            let host = url
                .host_str()
                .ok_or_else(|| bad("subscription URL missing host"))?
                .trim_matches(['[', ']'])
                .to_owned();
            validate_server_host(&host)?;
            let port = url
                .port_or_known_default()
                .ok_or_else(|| bad("missing HTTP port"))?;
            // 字面量 IP（含 IPv6）必须走 `Target::Ip`：`Target::domain` 会把
            // `::1` / `2001:db8::1` 当作域名标签写入 ATYP=3，代理侧无法解析。
            let target = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => Target::Ip(std::net::SocketAddr::new(ip, port)),
                Err(_) => Target::domain(&host, port)?,
            };
            let conn = if let Some(name) = proxy {
                self.proxy
                    .as_ref()
                    .ok_or_else(|| bad("proxy fetch requires a proxy dialer"))?
                    .dial(name, &target)
                    .await?
            } else {
                let ip = match host.parse() {
                    Ok(ip) => ip,
                    Err(_) => self.resolver.resolve(&host).await?,
                };
                validate_server_host(&ip.to_string())?;
                self.transport
                    .dial(Endpoint::direct(std::net::SocketAddr::new(ip, port)))
                    .await?
            };
            let io = stream_io(conn)?;
            let mut stream: Box<dyn Io> = if url.scheme() == "https" {
                let roots = znet_proxy::tls::native_roots().await?;
                let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|_| bad("invalid TLS configuration"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
                tls.alpn_protocols = vec![b"http/1.1".to_vec()];
                let name = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|_| bad("invalid TLS host"))?;
                Box::new(
                    tokio_rustls::TlsConnector::from(Arc::new(tls))
                        .connect(name, io)
                        .await?,
                )
            } else {
                Box::new(io)
            };
            let authority = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let path = match url.query() {
                Some(q) => format!("{}?{q}", url.path()),
                None => url.path().to_owned(),
            };
            validate_request(&authority, &path, &config.user_agent)?;
            stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",config.user_agent).as_bytes()).await?;
            let header = read_until(&mut stream, b"\r\n\r\n", 64 * 1024).await?;
            let header = std::str::from_utf8(&header).map_err(|_| bad("invalid HTTP header"))?;
            let mut lines = header.split("\r\n");
            let status = lines
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u16>().ok())
                .ok_or_else(|| bad("invalid HTTP status"))?;
            let mut headers = HashMap::new();
            for line in lines.filter(|l| !l.is_empty()) {
                let (k, v) = line
                    .split_once(':')
                    .ok_or_else(|| bad("invalid HTTP header"))?;
                let key = k.to_ascii_lowercase();
                if headers.insert(key.clone(), v.trim().to_owned()).is_some()
                    && matches!(key.as_str(), "content-length" | "transfer-encoding")
                {
                    return Err(bad("ambiguous HTTP framing"));
                }
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if redirect == 5 {
                    return Err(bad("too many subscription redirects"));
                }
                url = url
                    .join(
                        headers
                            .get("location")
                            .ok_or_else(|| bad("redirect missing Location"))?,
                    )
                    .map_err(|_| bad("invalid redirect URL"))?;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(bad(format!("subscription HTTP status {status}")));
            }
            if headers
                .get("content-encoding")
                .is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
            {
                return Err(bad("compressed subscriptions are unsupported"));
            }
            let body = read_body(&mut stream, &headers).await?;
            let body = String::from_utf8(body).map_err(|_| bad("subscription is not UTF-8"))?;
            if headers
                .get("content-type")
                .is_some_and(|s| s.to_ascii_lowercase().contains("text/html"))
            {
                let lower = body
                    .trim_start_matches('\u{feff}')
                    .trim_start()
                    .to_ascii_lowercase();
                if lower.contains("<!doctype") || lower.contains("<html") {
                    return Err(bad("HTML is not a subscription"));
                }
            }
            return Ok(FetchResponse {
                body,
                userinfo: headers
                    .get("subscription-userinfo")
                    .map(|v| SubscriptionUserInfo::parse(v)),
                profile_title: headers
                    .get("content-disposition")
                    .and_then(|s| parse_content_disposition_filename(s)),
                update_interval_hours: headers
                    .get("profile-update-interval")
                    .and_then(|s| s.parse().ok()),
            });
        }
        unreachable!()
    }
}
fn parse_content_disposition_filename(header: &str) -> Option<String> {
    let mut plain = None;
    for part in header.split(';').map(str::trim) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("filename*") {
            if let Some((_, encoded)) = val.split_once("''") {
                let decoded = url::form_urlencoded::parse(
                    format!("x={}", encoded.replace('+', "%2B")).as_bytes(),
                )
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
                if !decoded.is_empty() {
                    return Some(decoded);
                }
            }
        } else if key.eq_ignore_ascii_case("filename") && !val.is_empty() {
            plain = Some(val.to_owned());
        }
    }
    plain
}
fn bad(s: impl Into<String>) -> NetError {
    NetError::Config(s.into())
}
async fn read_until(stream: &mut Box<dyn Io>, end: &[u8], limit: usize) -> NetResult<Vec<u8>> {
    let mut out = Vec::new();
    while !out.ends_with(end) {
        if out.len() >= limit {
            return Err(bad("HTTP header or chunk line too large"));
        }
        out.push(stream.read_u8().await?);
    }
    Ok(out)
}
async fn read_body(
    stream: &mut Box<dyn Io>,
    headers: &HashMap<String, String>,
) -> NetResult<Vec<u8>> {
    let mut body = Vec::new();
    if let Some(te) = headers.get("transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") || headers.contains_key("content-length") {
            return Err(bad("unsupported or ambiguous HTTP framing"));
        }
        loop {
            let line = read_until(stream, b"\r\n", 1024).await?;
            let line = std::str::from_utf8(&line).map_err(|_| bad("invalid chunk size"))?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| bad("invalid chunk size"))?;
            if size == 0 {
                let mut total = 0;
                loop {
                    let trailer = read_until(stream, b"\r\n", 8192).await?;
                    total += trailer.len();
                    if total > 65536 {
                        return Err(bad("HTTP trailers too large"));
                    }
                    if trailer == b"\r\n" {
                        break;
                    }
                }
                break;
            }
            if size > MAX_BODY - body.len() {
                return Err(bad("subscription exceeds 4 MiB"));
            }
            let start = body.len();
            body.resize(start + size, 0);
            stream.read_exact(&mut body[start..]).await?;
            let mut crlf = [0; 2];
            stream.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                return Err(bad("invalid chunk delimiter"));
            }
        }
    } else if let Some(length) = headers.get("content-length") {
        let n: usize = length.parse().map_err(|_| bad("invalid Content-Length"))?;
        if n > MAX_BODY {
            return Err(bad("subscription exceeds 4 MiB"));
        }
        body.resize(n, 0);
        stream.read_exact(&mut body).await?;
    } else {
        stream
            .take((MAX_BODY + 1) as u64)
            .read_to_end(&mut body)
            .await?;
        if body.len() > MAX_BODY {
            return Err(bad("subscription exceeds 4 MiB"));
        }
    }
    Ok(body)
}

/// End-to-end HTTP 204 check over an already established direct or proxy tunnel.
pub async fn probe_http_204(
    conn: BoxStreamConn,
    host: &str,
    path: &str,
    tls: bool,
) -> NetResult<()> {
    validate_request(host, path, "")?;
    let io = stream_io(conn)?;
    let mut stream: Box<dyn Io> = if tls {
        let roots = znet_proxy::tls::native_roots().await?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| bad("invalid TLS configuration"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| bad("invalid probe hostname"))?;
        Box::new(
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, io)
                .await?,
        )
    } else {
        Box::new(io)
    };
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
    let status = read_until(&mut stream, b"\r\n", 8192).await?;
    let status = std::str::from_utf8(&status).map_err(|_| bad("invalid HTTP probe response"))?;
    if status.split_whitespace().nth(1) != Some("204") {
        return Err(NetError::Protocol("HTTP probe expected 204".into()));
    }
    Ok(())
}

fn validate_request(host: &str, path: &str, user_agent: &str) -> NetResult<()> {
    if [host, path]
        .iter()
        .any(|s| s.chars().any(|c| c.is_ascii_control() || c.is_whitespace()))
        || user_agent.contains(['\r', '\n', '\0'])
    {
        return Err(bad("invalid HTTP request fields"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_request_injection() {
        for c in ['\r', '\n', '\0'] {
            let field = format!("test{c}X: 1");
            assert!(validate_request(&field, "/", "").is_err());
            assert!(validate_request("host", &field, "").is_err());
            assert!(validate_request("host", "/", &field).is_err());
        }
        validate_request("host", "/probe", "test agent").unwrap();
    }
}
