//! Small bounded HTTP/1.1 HTTPS streaming client. Every redirect is revalidated.
use crate::{verify, Result};
use std::{io::Write, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use url::Url;
#[derive(Clone)]
pub struct Client {
    tls: Arc<rustls::ClientConfig>,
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
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self { tls: Arc::new(tls) }
    }
}
impl Client {
    pub fn with_tls(tls: rustls::ClientConfig) -> Self {
        Self { tls: Arc::new(tls) }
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
            let stream = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::net::TcpStream::connect((
                    host.as_str(),
                    url.port_or_known_default().unwrap_or(443),
                )),
            )
            .await
            .map_err(|_| "connect timeout")?
            .map_err(|e| e.to_string())?;
            let name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
            let mut stream = tokio::time::timeout(
                Duration::from_secs(30),
                tokio_rustls::TlsConnector::from(self.tls.clone()).connect(name, stream),
            )
            .await
            .map_err(|_| "TLS timeout")?
            .map_err(|e| e.to_string())?;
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
    pub async fn server(
        routes: BTreeMap<String, Vec<u8>>,
    ) -> (Client, Url, tokio::task::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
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
}
