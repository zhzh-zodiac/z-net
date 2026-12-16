//! Small bounded HTTP/1.1 HTTPS streaming client. Every redirect is revalidated.
use crate::{verify, Result};
use base64::Engine;
use std::{
    collections::HashSet,
    future::Future,
    io::Write,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use url::Url;

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DIRECT_CONNECT_WITH_FALLBACK_TIMEOUT: Duration = Duration::from_secs(10);

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

/// 回退拨号器的结构化结果：区分「无可用代理」与「尝试拨号但失败」。
pub enum DialOutcome {
    Connected(BoxStream),
    Unavailable,
    Failed(String),
}

/// Optional fallback dialer (for example, the daemon's active proxy router).
pub trait Dialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>>;
}

type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// 建立传输流阶段的错误分类：只有网络 I/O / 超时才允许尝试回退拨号器。
#[derive(Debug)]
enum StageError {
    Network(String),
    Fatal(String),
}

#[derive(Clone)]
pub struct Client {
    tls: Arc<rustls::ClientConfig>,
    fallback_dialer: Option<Arc<dyn Dialer>>,
    env: EnvLookup,
}
impl Default for Client {
    fn default() -> Self {
        static CLIENT: std::sync::OnceLock<Client> = std::sync::OnceLock::new();
        CLIENT.get_or_init(Self::native).clone()
    }
}
impl Client {
    fn native() -> Self {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls: Arc::new(tls),
            fallback_dialer: None,
            env: Arc::new(|key| std::env::var(key).ok()),
        }
    }
}
impl Client {
    pub fn with_tls(tls: rustls::ClientConfig) -> Self {
        Self {
            tls: Arc::new(tls),
            fallback_dialer: None,
            env: Arc::new(|key| std::env::var(key).ok()),
        }
    }
    #[cfg(test)]
    fn with_env(
        mut self,
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.env = Arc::new(env);
        self
    }
    pub fn with_fallback_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.fallback_dialer = Some(dialer);
        self
    }
    pub async fn bytes(&self, raw: &str, feed: &Url, limit: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.get(raw, feed, limit, &mut bytes, |_| Ok(())).await?;
        Ok(bytes)
    }
    pub async fn get(
        &self,
        raw: &str,
        feed: &Url,
        limit: u64,
        out: &mut impl Write,
        mut progress: impl FnMut(u64) -> Result<()>,
    ) -> Result<u64> {
        tokio::time::timeout(
            Duration::from_secs(1800),
            self.transfer(raw, feed, limit, out, &mut progress),
        )
        .await
        .map_err(|_| "update transfer timed out".to_owned())?
    }
    async fn connect_tls(
        &self,
        host: &str,
        port: u16,
    ) -> Result<tokio_rustls::client::TlsStream<BoxStream>> {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|e| format!("invalid TLS server name for {host}: {e}"))?;
        let direct_timeout = if self.fallback_dialer.is_some() {
            DIRECT_CONNECT_WITH_FALLBACK_TIMEOUT
        } else {
            CONNECT_TIMEOUT
        };
        // NO_PROXY 命中的主机既跳过环境代理，也禁止回退到 fallback_dialer。
        let no_proxy = no_proxy_applies(host, &self.env);
        let stream: BoxStream = match self.open_transport(host, port, direct_timeout).await {
            Ok(stream) => stream,
            Err(StageError::Fatal(err)) => return Err(err),
            Err(StageError::Network(primary_err)) => {
                if no_proxy {
                    return Err(primary_err);
                }
                return self.dial_fallback(host, port, name, primary_err).await;
            }
        };
        // 传输流已建立：目标站点 TLS 握手失败一律 fail-closed，禁止回退代理。
        tls_handshake(self.tls.clone(), name, stream)
            .await
            .map_err(|err| format!("TLS handshake with {host}:{port} failed: {err}"))
    }
    async fn open_transport(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> std::result::Result<BoxStream, StageError> {
        match env_proxy_for_host(host, &self.env) {
            Ok(None) => Ok(Box::new(connect_direct(host, port, timeout).await?)),
            Ok(Some(proxy)) => Ok(Box::new(
                connect_via_http_proxy(&proxy, host, port, timeout).await?,
            )),
            Err(err) => Err(StageError::Fatal(err)),
        }
    }
    async fn dial_fallback(
        &self,
        host: &str,
        port: u16,
        name: rustls::pki_types::ServerName<'static>,
        primary_err: String,
    ) -> Result<tokio_rustls::client::TlsStream<BoxStream>> {
        let Some(dialer) = &self.fallback_dialer else {
            return Err(primary_err);
        };
        let outcome = tokio::time::timeout(CONNECT_TIMEOUT, dialer.dial(host, port)).await;
        let stream = match outcome {
            Err(_) => {
                return Err(format!(
                    "{primary_err}; fallback proxy dial timed out after {}s",
                    CONNECT_TIMEOUT.as_secs()
                ))
            }
            Ok(DialOutcome::Unavailable) => return Err(primary_err),
            Ok(DialOutcome::Failed(reason)) => {
                return Err(format!("{primary_err}; fallback proxy failed: {reason}"))
            }
            Ok(DialOutcome::Connected(stream)) => stream,
        };
        tls_handshake(self.tls.clone(), name, stream)
            .await
            .map_err(|err| format!("{primary_err}; fallback proxy TLS handshake failed: {err}"))
    }
    async fn transfer(
        &self,
        raw: &str,
        feed: &Url,
        limit: u64,
        out: &mut impl Write,
        progress: &mut impl FnMut(u64) -> Result<()>,
    ) -> Result<u64> {
        let mut url = verify::url(raw, feed)?;
        for _ in 0..=5 {
            progress(0)?;
            let host = url.host_str().ok_or("missing host")?.to_owned();
            let port = url.port_or_known_default().unwrap_or(443);
            let mut stream = self.connect_tls(&host, port).await?;
            let path = format!(
                "{}{}",
                url.path(),
                url.query().map(|q| format!("?{q}")).unwrap_or_default()
            );
            let authority = if let Some(port) = url.port() {
                format!("{host}:{port}")
            } else {
                host
            };
            let request=format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: z-net-updater\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
            tokio::time::timeout(
                Duration::from_secs(30),
                stream.write_all(request.as_bytes()),
            )
            .await
            .map_err(|_| "request timeout")?
            .map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(stream);
            let mut headers = Vec::new();
            loop {
                let byte = tokio::time::timeout(Duration::from_secs(30), reader.read_u8())
                    .await
                    .map_err(|_| "header timeout")?
                    .map_err(|e| e.to_string())?;
                headers.push(byte);
                if headers.ends_with(b"\r\n\r\n") {
                    break;
                }
                if headers.len() > 32768 {
                    return Err("headers too large".into());
                }
            }
            let headers = std::str::from_utf8(&headers).map_err(|e| e.to_string())?;
            let mut lines = headers.split("\r\n");
            let status = lines
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or("invalid HTTP status")?;
            let mut location = None;
            let mut length = None;
            let mut chunked = false;
            for line in lines.filter(|s| !s.is_empty()) {
                let (key, value) = line.split_once(':').ok_or("invalid HTTP header")?;
                match key.to_ascii_lowercase().as_str() {
                    "location" => location = Some(value.trim()),
                    "content-length" => {
                        if length.is_some() {
                            return Err("duplicate content length".into());
                        }
                        length = Some(
                            value
                                .trim()
                                .parse::<u64>()
                                .map_err(|_| "bad content length")?,
                        );
                    }
                    "transfer-encoding" => {
                        if value.trim().eq_ignore_ascii_case("chunked") {
                            chunked = true;
                        } else {
                            return Err("unsupported transfer encoding".into());
                        }
                    }
                    "content-encoding" if !value.trim().eq_ignore_ascii_case("identity") => {
                        return Err("unsupported content encoding".into())
                    }
                    _ => {}
                }
            }
            if [301, 302, 303, 307, 308].contains(&status) {
                url = verify::url(
                    url.join(location.ok_or("redirect missing location")?)
                        .map_err(|e| e.to_string())?
                        .as_str(),
                    feed,
                )?;
                continue;
            }
            if status != 200 {
                return Err(format!("HTTP {status}"));
            }
            if length.is_some_and(|n| n > limit) || (chunked && length.is_some()) {
                return Err("invalid/oversized response".into());
            }
            let mut total = 0u64;
            let mut buf = vec![0u8; 65536];
            loop {
                let count = if chunked {
                    let mut line = Vec::new();
                    loop {
                        let b = read_timeout(&mut reader, &mut buf[..1]).await?;
                        if b == 0 {
                            return Err("truncated chunk header".into());
                        }
                        line.push(buf[0]);
                        if line.ends_with(b"\r\n") {
                            break;
                        }
                        if line.len() > 128 {
                            return Err("chunk header too long".into());
                        }
                    }
                    let line = std::str::from_utf8(&line).map_err(|e| e.to_string())?;
                    let n = u64::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                        .map_err(|_| "bad chunk size")?;
                    if n == 0 {
                        break;
                    }
                    n
                } else {
                    length
                        .map(|n| n - total)
                        .unwrap_or(limit.saturating_sub(total).saturating_add(1))
                };
                if count == 0 {
                    break;
                }
                if count > limit.saturating_sub(total) && chunked {
                    return Err("body exceeds limit".into());
                }
                let mut left = count;
                while left > 0 {
                    let max = buf.len().min(left as usize);
                    let n = read_timeout(&mut reader, &mut buf[..max]).await?;
                    if n == 0 {
                        if chunked || length.is_some() {
                            return Err("truncated body".into());
                        }
                        return Ok(total);
                    }
                    total += n as u64;
                    left -= n as u64;
                    if total > limit {
                        return Err("body exceeds limit".into());
                    }
                    out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                    progress(total)?;
                }
                if chunked {
                    let mut end = [0; 2];
                    for byte in &mut end {
                        if read_timeout(&mut reader, std::slice::from_mut(byte)).await? != 1 {
                            return Err("truncated chunk".into());
                        }
                    }
                    if end != *b"\r\n" {
                        return Err("invalid chunk terminator".into());
                    }
                } else if length.is_some() {
                    break;
                }
            }
            return Ok(total);
        }
        Err("too many redirects".into())
    }
}
async fn tls_handshake(
    tls: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    stream: BoxStream,
) -> Result<tokio_rustls::client::TlsStream<BoxStream>> {
    tokio::time::timeout(
        Duration::from_secs(30),
        tokio_rustls::TlsConnector::from(tls).connect(name, stream),
    )
    .await
    .map_err(|_| "TLS timeout".to_owned())?
    .map_err(|e| e.to_string())
}

fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut first_is_v6 = None;
    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        if first_is_v6.is_none() {
            first_is_v6 = Some(addr.is_ipv6());
        }
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let (mut primary, mut secondary) = if first_is_v6 == Some(true) {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    let mut out = Vec::with_capacity(seen.len());
    loop {
        match (primary.next(), secondary.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

async fn connect_addrs(
    addrs: Vec<SocketAddr>,
    timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, StageError> {
    let ordered = interleave_addrs(addrs);
    if ordered.is_empty() {
        return Err(StageError::Network("no addresses resolved".into()));
    }
    tokio::time::timeout(timeout, async move {
        let mut iter = ordered.into_iter();
        let mut pending = tokio::task::JoinSet::new();
        let mut last_err = None;
        if let Some(addr) = iter.next() {
            pending.spawn(tokio::net::TcpStream::connect(addr));
        }
        loop {
            if iter.len() > 0 {
                tokio::select! {
                    res = pending.join_next() => {
                        match res {
                            Some(Ok(Ok(stream))) => return Ok(stream),
                            Some(Ok(Err(e))) => {
                                last_err = Some(e.to_string());
                                if let Some(addr) = iter.next() {
                                    pending.spawn(tokio::net::TcpStream::connect(addr));
                                }
                            }
                            Some(Err(e)) => {
                                last_err = Some(e.to_string());
                                if let Some(addr) = iter.next() {
                                    pending.spawn(tokio::net::TcpStream::connect(addr));
                                }
                            }
                            None => {
                                if let Some(addr) = iter.next() {
                                    pending.spawn(tokio::net::TcpStream::connect(addr));
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep(HAPPY_EYEBALLS_DELAY) => {
                        if let Some(addr) = iter.next() {
                            pending.spawn(tokio::net::TcpStream::connect(addr));
                        }
                    }
                }
            } else {
                match pending.join_next().await {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(e))) => last_err = Some(e.to_string()),
                    Some(Err(e)) => last_err = Some(e.to_string()),
                    None => {
                        return Err(StageError::Network(
                            last_err.unwrap_or_else(|| "connect failed".into()),
                        ));
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| StageError::Network("connect timeout".into()))?
}

async fn connect_direct(
    host: &str,
    port: u16,
    timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, StageError> {
    let start = tokio::time::Instant::now();
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| StageError::Network("connect timeout".into()))?
            .map_err(|e| StageError::Network(format!("resolve {host}: {e}")))?
            .collect();
    let remaining = timeout
        .checked_sub(start.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| StageError::Network("connect timeout".into()))?;
    connect_addrs(addrs, remaining).await
}

fn strip_no_proxy_port(entry: &str) -> &str {
    if let Some(rest) = entry.strip_prefix('[') {
        return rest.split_once(']').map(|(ip, _)| ip).unwrap_or(rest);
    }
    if entry.matches(':').count() > 1 {
        return entry;
    }
    entry.split_once(':').map(|(h, _)| h).unwrap_or(entry)
}

fn no_proxy_matches(host: &str, no_proxy: &str) -> bool {
    let host = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let entry = entry.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let pattern = strip_no_proxy_port(&entry);
        if pattern.is_empty() {
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix('.') {
            if host == suffix || host.ends_with(pattern) {
                return true;
            }
        } else if host == pattern || host.ends_with(&format!(".{pattern}")) {
            return true;
        }
    }
    false
}

fn parse_http_proxy_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?
    } else {
        Url::parse(&format!("http://{trimmed}")).ok()?
    };
    if url.scheme() != "http" || url.host_str().is_none() {
        return None;
    }
    Some(url)
}

fn no_proxy_applies(host: &str, env: &EnvLookup) -> bool {
    env("NO_PROXY")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env("no_proxy"))
        .is_some_and(|no_proxy| no_proxy_matches(host, &no_proxy))
}

fn env_proxy_for_host(
    host: &str,
    env: &EnvLookup,
) -> std::result::Result<Option<Url>, String> {
    if no_proxy_applies(host, env) {
        return Ok(None);
    }
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Some(val) = env(key).filter(|s| !s.trim().is_empty()) {
            // 不把代理 URL（可能含用户名/密码）写进错误文本。
            return parse_http_proxy_url(&val)
                .map(Some)
                .ok_or_else(|| format!("invalid HTTP proxy configuration in {key}"));
        }
    }
    Ok(None)
}

async fn connect_via_http_proxy(
    proxy: &Url,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, StageError> {
    let proxy_host = proxy
        .host_str()
        .ok_or_else(|| StageError::Fatal("proxy missing host".into()))?;
    let proxy_port = proxy.port_or_known_default().unwrap_or(80);
    let mut stream = connect_direct(proxy_host, proxy_port, timeout).await?;
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !proxy.username().is_empty() || proxy.password().is_some() {
        let creds = format!("{}:{}", proxy.username(), proxy.password().unwrap_or(""));
        let encoded = base64::engine::general_purpose::STANDARD.encode(creds);
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| StageError::Network("proxy request timeout".into()))?
        .map_err(|e| StageError::Network(format!("proxy request: {e}")))?;
    let mut headers = Vec::new();
    loop {
        let byte = tokio::time::timeout(timeout, stream.read_u8())
            .await
            .map_err(|_| StageError::Network("proxy header timeout".into()))?
            .map_err(|e| StageError::Network(format!("proxy header: {e}")))?;
        headers.push(byte);
        if headers.ends_with(b"\r\n\r\n") {
            break;
        }
        if headers.len() > 16384 {
            return Err(StageError::Fatal("proxy headers too large".into()));
        }
    }
    let text = std::str::from_utf8(&headers)
        .map_err(|e| StageError::Fatal(format!("invalid proxy response encoding: {e}")))?;
    let status = text
        .split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| StageError::Fatal("invalid proxy response".into()))?;
    if !(200..300).contains(&status) {
        // 代理明确拒绝（如 407 认证失败）不是网络故障，不触发回退。
        return Err(StageError::Fatal(format!(
            "proxy CONNECT rejected with HTTP {status}"
        )));
    }
    Ok(stream)
}

async fn read_timeout(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut [u8],
) -> Result<usize> {
    tokio::time::timeout(Duration::from_secs(30), reader.read(buf))
        .await
        .map_err(|_| "body timeout".to_owned())?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    pub async fn server(
        routes: BTreeMap<String, Vec<u8>>,
    ) -> (Client, Url, tokio::task::JoinHandle<()>) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                .unwrap();
        let certificate = cert.cert.der().clone();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "https://localhost:{}/latest.json",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        let handle = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let routes = routes.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    while !buf.ends_with(b"\r\n\r\n") {
                        let Ok(b) = stream.read_u8().await else {
                            return;
                        };
                        buf.push(b);
                    }
                    let path = std::str::from_utf8(&buf)
                        .unwrap()
                        .split_whitespace()
                        .nth(1)
                        .unwrap();
                    if path == "/slow" {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    let response = routes.get(path).cloned().unwrap_or_else(|| {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                    });
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (Client::with_tls(client), url, handle)
    }
    pub fn response(body: &[u8]) -> Vec<u8> {
        let mut bytes =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }
    #[tokio::test]
    async fn redirects_chunks_limits_and_progress() {
        let routes=BTreeMap::from([
            ("/latest.json".into(),b"HTTP/1.1 302 Found\r\nLocation: /asset\r\nContent-Length: 0\r\n\r\n".to_vec()),
            ("/asset".into(),b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".to_vec()),
            ("/bad".into(),b"HTTP/1.1 302 Found\r\nLocation: https://evil.test/asset\r\n\r\n".to_vec()),
            ("/truncated".into(),b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc".to_vec()),
        ]);
        let (client, feed, handle) = server(routes).await;
        let mut output = Vec::new();
        let mut progress = Vec::new();
        assert_eq!(
            client
                .get(feed.as_str(), &feed, 5, &mut output, |n| {
                    progress.push(n);
                    Ok(())
                })
                .await
                .unwrap(),
            5
        );
        assert_eq!(output, b"abcde");
        assert_eq!(progress.last(), Some(&5));
        for (path, limit) in [("/asset", 4), ("/bad", 20), ("/truncated", 20)] {
            assert!(client
                .bytes(feed.join(path).unwrap().as_str(), &feed, limit)
                .await
                .is_err());
        }
        let mut output = Vec::new();
        assert!(client
            .get(
                feed.join("/asset").unwrap().as_str(),
                &feed,
                5,
                &mut output,
                |n| if n > 0 {
                    Err("cancelled".into())
                } else {
                    Ok(())
                }
            )
            .await
            .is_err());
        handle.abort();
    }

    #[test]
    fn interleave_dedups_and_alternates_families() {
        let a1: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let a2: SocketAddr = "2.2.2.2:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(
            interleave_addrs(vec![a1, a1, a2, v6]),
            vec![a1, v6, a2]
        );
        assert_eq!(
            interleave_addrs(vec![v6, a1, a2]),
            vec![v6, a1, a2]
        );
    }

    #[test]
    fn proxy_env_helpers_parse_and_match() {
        assert_eq!(
            parse_http_proxy_url("127.0.0.1:7890").unwrap().as_str(),
            "http://127.0.0.1:7890/"
        );
        assert_eq!(
            parse_http_proxy_url("http://u:p@127.0.0.1:7890")
                .unwrap()
                .username(),
            "u"
        );
        assert!(parse_http_proxy_url("socks5://127.0.0.1:1080").is_none());
        assert!(no_proxy_matches("github.com", "localhost,.github.com"));
        assert!(no_proxy_matches("api.github.com", "github.com"));
        assert!(no_proxy_matches("anything.test", "*"));
        assert!(!no_proxy_matches("notgithub.com", "github.com"));
        assert!(no_proxy_matches("::1", "[::1]:443"));
        assert!(no_proxy_matches("[::1]", "[::1]:443"));
        assert!(no_proxy_matches("2001:db8::1", "[2001:db8::1]"));
        assert!(no_proxy_matches("2001:db8::1", "2001:db8::1"));
        assert!(!no_proxy_matches("2001:db8::2", "[2001:db8::1]:443"));
    }

    #[tokio::test]
    async fn connect_addrs_fails_over_past_unreachable_first_addr() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad = closed.local_addr().unwrap();
        drop(closed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let start = tokio::time::Instant::now();
        let stream = connect_addrs(vec![bad, good], Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
        assert!(start.elapsed() < Duration::from_secs(3));
        accept.abort();
    }

    #[tokio::test]
    async fn http_connect_proxy_tunnels_tls() {
        let routes = BTreeMap::from([("/latest.json".into(), response(b"via-proxy"))]);
        let (_client, feed, server_handle) = server(routes).await;
        let target_port = feed.port().unwrap();
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = tokio::spawn(async move {
            let (mut client_stream, _) = proxy_listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(client_stream.read_u8().await.unwrap());
            }
            let text = std::str::from_utf8(&req).unwrap();
            assert!(text.starts_with(&format!("CONNECT localhost:{target_port} HTTP/1.1\r\n")));
            let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();
            client_stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
        });
        let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
        let tunneled =
            connect_via_http_proxy(&proxy_url, "localhost", target_port, Duration::from_secs(5))
                .await
                .unwrap();
        assert_eq!(tunneled.peer_addr().unwrap(), proxy_addr);
        proxy_handle.abort();
        server_handle.abort();
    }

    #[tokio::test]
    async fn fallback_dialer_recovers_when_direct_fails() {
        struct RedirectDialer(u16);
        impl Dialer for RedirectDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
                let port = self.0;
                Box::pin(async move {
                    match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                        Ok(stream) => DialOutcome::Connected(Box::new(stream) as BoxStream),
                        Err(err) => DialOutcome::Failed(err.to_string()),
                    }
                })
            }
        }
        let routes = BTreeMap::from([("/latest.json".into(), response(b"via-fallback"))]);
        let (client, real_feed, server_handle) = server(routes).await;
        // Allocate and immediately drop a listener so direct TCP connect to this port fails.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let broken_feed =
            Url::parse(&format!("https://localhost:{closed_port}/latest.json")).unwrap();
        let client =
            client.with_fallback_dialer(Arc::new(RedirectDialer(real_feed.port().unwrap())));
        let body = client
            .bytes(broken_feed.as_str(), &broken_feed, 1024)
            .await
            .unwrap();
        assert_eq!(body, b"via-fallback");
        server_handle.abort();
    }

    fn no_env(_key: &str) -> Option<String> {
        None
    }

    struct CountingDialer {
        port: u16,
        calls: Arc<AtomicUsize>,
        fail_after_first: bool,
    }

    impl Dialer for CountingDialer {
        fn dial<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
            let port = self.port;
            let calls = Arc::clone(&self.calls);
            let fail_after_first = self.fail_after_first;
            Box::pin(async move {
                let index = calls.fetch_add(1, Ordering::SeqCst);
                if fail_after_first && index > 0 {
                    return DialOutcome::Failed("unexpected repeated fallback".into());
                }
                match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(stream) => DialOutcome::Connected(Box::new(stream) as BoxStream),
                    Err(err) => DialOutcome::Failed(err.to_string()),
                }
            })
        }
    }

    struct UnavailableDialer;

    impl Dialer for UnavailableDialer {
        fn dial<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
            Box::pin(async { DialOutcome::Unavailable })
        }
    }

    struct FailingDialer;

    impl Dialer for FailingDialer {
        fn dial<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
            Box::pin(async { DialOutcome::Failed("fallback-marker-failed".into()) })
        }
    }

    async fn closed_loopback_port() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn no_proxy_match_skips_env_proxy_and_fallback() {
        let closed_port = closed_loopback_port().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let feed = Url::parse(&format!("https://localhost:{closed_port}/latest.json")).unwrap();
        let client = Client::default()
            .with_env(|key| match key {
                "NO_PROXY" => Some("localhost".to_owned()),
                "HTTPS_PROXY" => Some("http://127.0.0.1:1".to_owned()),
                _ => None,
            })
            .with_fallback_dialer(Arc::new(CountingDialer {
                port: 1,
                calls: Arc::clone(&calls),
                fail_after_first: false,
            }));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "NO_PROXY 命中时禁止回退代理: {err}"
        );
    }

    #[tokio::test]
    async fn tls_certificate_failure_does_not_fall_back() {
        let routes = BTreeMap::from([("/latest.json".into(), response(b"ok"))]);
        let (_good_client, feed, handle) = server(routes).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let client = Client::with_tls(tls)
            .with_env(no_env)
            .with_fallback_dialer(Arc::new(CountingDialer {
                port: feed.port().unwrap(),
                calls: Arc::clone(&calls),
                fail_after_first: false,
            }));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "TLS 握手失败必须 fail-closed，不得回退: {err}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn fallback_failure_reports_both_primary_and_fallback_reasons() {
        let closed_port = closed_loopback_port().await;
        let feed = Url::parse(&format!("https://localhost:{closed_port}/latest.json")).unwrap();
        let client = Client::default()
            .with_env(no_env)
            .with_fallback_dialer(Arc::new(FailingDialer));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        let (primary, fallback) = err
            .split_once("; fallback proxy failed: ")
            .unwrap_or_else(|| panic!("missing dual-path error: {err}"));
        assert!(!primary.is_empty(), "主路径原因缺失: {err}");
        assert!(primary.contains("os error"), "主路径 I/O 原因缺失: {err}");
        assert_eq!(fallback, "fallback-marker-failed");
    }

    #[tokio::test]
    async fn unavailable_fallback_returns_only_primary_error() {
        let closed_port = closed_loopback_port().await;
        let feed = Url::parse(&format!("https://localhost:{closed_port}/latest.json")).unwrap();
        let client = Client::default()
            .with_env(no_env)
            .with_fallback_dialer(Arc::new(UnavailableDialer));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert!(!err.contains("fallback"), "Unavailable 时应省略回退错误: {err}");
        assert!(err.contains("os error"), "主路径原因缺失: {err}");
    }

    #[tokio::test]
    async fn proxy_auth_rejection_does_not_fall_back() {
        let routes = BTreeMap::from([("/latest.json".into(), response(b"ok"))]);
        let (client, feed, handle) = server(routes).await;
        let target_port = feed.port().unwrap();
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_handle = tokio::spawn(async move {
            let (mut stream, _) = proxy_listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(stream.read_u8().await.unwrap());
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let client = client
            .with_env(move |key| {
                (key == "HTTPS_PROXY").then(|| proxy_url.clone())
            })
            .with_fallback_dialer(Arc::new(CountingDialer {
                port: target_port,
                calls: Arc::clone(&calls),
                fail_after_first: false,
            }));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert!(err.contains("407"), "{err}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "代理非 2xx 拒绝不得触发回退: {err}"
        );
        proxy_handle.abort();
        handle.abort();
    }

    #[tokio::test]
    async fn connect_tls_reevaluates_no_proxy_and_proxy_policy_per_host() {
        let routes = BTreeMap::from([("/latest.json".into(), response(b"ok"))]);
        let (client, feed, handle) = server(routes).await;
        let port = feed.port().unwrap();
        let dead_proxy_port = closed_loopback_port().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let client = client
            .with_env(move |key| match key {
                "NO_PROXY" => Some("localhost".to_owned()),
                "HTTPS_PROXY" => Some(format!("http://127.0.0.1:{dead_proxy_port}")),
                _ => None,
            })
            .with_fallback_dialer(Arc::new(CountingDialer {
                port,
                calls: Arc::clone(&calls),
                fail_after_first: true,
            }));
        // transfer 每次重定向都会用新主机重新调用 connect_tls：
        // 第一跳 127.0.0.1 不命中 NO_PROXY，环境代理失败后转入回退拨号器。
        let first = client.connect_tls("127.0.0.1", port).await.unwrap();
        drop(first);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // 新主机 localhost 命中 NO_PROXY：跳过环境代理且禁止回退，直连成功。
        let second = client.connect_tls("localhost", port).await.unwrap();
        drop(second);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "新主机命中 NO_PROXY 后不得再次回退"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn real_302_redirect_reevaluates_no_proxy_for_target_host() {
        struct RecordingDialer {
            seen_hosts: Arc<std::sync::Mutex<Vec<String>>>,
        }
        impl Dialer for RecordingDialer {
            fn dial<'a>(
                &'a self,
                host: &'a str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
                self.seen_hosts.lock().unwrap().push(host.to_owned());
                Box::pin(async move { DialOutcome::Failed("fallback invoked".into()) })
            }
        }
        let routes = BTreeMap::from([(
            "/latest.json".into(),
            b"HTTP/1.1 302 Found\r\nLocation: https://github.com/asset\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )]);
        let (client, feed, handle) = server(routes).await;
        let dead_proxy_port = closed_loopback_port().await;
        let seen_hosts = Arc::new(std::sync::Mutex::new(Vec::new()));
        // 第一跳 localhost 命中 NO_PROXY -> 直连本地测试服务器并收到 302 -> github.com；
        // 第二跳 github.com 不命中 NO_PROXY -> 走环境代理失败后触发 fallback_dialer。
        let client = client
            .with_env(move |key| match key {
                "NO_PROXY" => Some("localhost".to_owned()),
                "HTTPS_PROXY" => Some(format!("http://127.0.0.1:{dead_proxy_port}")),
                _ => None,
            })
            .with_fallback_dialer(Arc::new(RecordingDialer {
                seen_hosts: Arc::clone(&seen_hosts),
            }));
        let err = client.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert!(err.contains("fallback invoked"), "{err}");
        assert_eq!(*seen_hosts.lock().unwrap(), vec!["github.com".to_owned()]);
        handle.abort();
    }

    #[tokio::test]
    async fn proxy_credentials_are_never_leaked_in_errors() {
        let routes = BTreeMap::from([("/latest.json".into(), response(b"ok"))]);
        let (client, feed, handle) = server(routes).await;
        // 1) 环境代理拒绝 (407)
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_handle = tokio::spawn(async move {
            let (mut s, _) = proxy_listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                if let Ok(b) = s.read_u8().await {
                    req.push(b);
                } else {
                    return;
                }
            }
            let _ = s
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let c1 = client.clone().with_env(move |key| {
            (key == "HTTPS_PROXY")
                .then(|| format!("http://secretuser:secretpass@127.0.0.1:{proxy_port}"))
        });
        let err1 = c1.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert!(err1.contains("407"), "{err1}");
        assert!(!err1.contains("secretuser") && !err1.contains("secretpass"), "{err1}");
        proxy_handle.abort();

        // 2) 环境代理不可达 + fallback 也失败
        struct FailingDialer;
        impl Dialer for FailingDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
            ) -> Pin<Box<dyn Future<Output = DialOutcome> + Send + 'a>> {
                Box::pin(async { DialOutcome::Failed("proxy exit down".into()) })
            }
        }
        let dead_port = closed_loopback_port().await;
        let c2 = client
            .with_env(move |key| {
                (key == "HTTPS_PROXY")
                    .then(|| format!("http://secretuser:secretpass@127.0.0.1:{dead_port}"))
            })
            .with_fallback_dialer(Arc::new(FailingDialer));
        let err2 = c2.bytes(feed.as_str(), &feed, 1024).await.unwrap_err();
        assert!(err2.contains("proxy exit down"), "{err2}");
        assert!(!err2.contains("secretuser") && !err2.contains("secretpass"), "{err2}");
        handle.abort();
    }
}
