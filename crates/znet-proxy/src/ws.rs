//! WebSocket 传输层（RFC 6455）：把 Trojan / VMess 的字节流跑在 `ws://` 上。
//!
//! 移植自 `surge/surge-rs/crates/rea-proto-ws`，但直接基于 [`StreamConn`]：
//! `StreamConn` 的读写是 `&mut self` 的 boxed future，套不进 `AsyncRead + AsyncWrite`，
//! 因此这里按帧协议处理，而不是引入泛型 IO 适配器。
//!
//! 三件事：
//!
//! 1. 发 `GET … Upgrade: websocket` 握手并校验 `Sec-WebSocket-Accept`；
//! 2. 写出的字节封成**带掩码的 binary 帧**（客户端到服务端必须掩码）；
//! 3. 读入时解帧、跳过 ping/pong、把分片拼回字节流。

use std::io;

use base64::Engine;
use sha1::{Digest, Sha1};
use znet_core::{NetError, NetResult};
use znet_transport::{BoxFuture, BoxStreamConn, StreamConn};

/// RFC 6455 规定的握手 GUID。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

/// 响应头最大长度（防止对端发一个没有 `\r\n\r\n` 的无限流）。
const MAX_HEAD: usize = 16 * 1024;

/// WebSocket 握手参数。
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// `Host:` 头的值（含端口时也要带上）。
    pub host: String,
    /// 请求路径，必须带前导斜杠。
    pub path: String,
    /// 额外请求头（例如 CDN 需要的 `User-Agent`）。
    pub headers: Vec<(String, String)>,
}

impl WsConfig {
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        let mut path = path.into();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        Self {
            host: host.into(),
            path,
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// 跑在任意 [`StreamConn`] 之上的 WebSocket 连接。
pub struct WsConn<I> {
    inner: I,
    /// 已解出、尚未交给调用方的字节
    plain: Vec<u8>,
    pos: usize,
    /// 当前正在拼接的分片帧
    fragment: Vec<u8>,
    /// 已读入、尚未按帧切分的原始字节
    pending_raw: Vec<u8>,
    handshaked: bool,
    eof: bool,
}

/// 读半部：只解析帧、只吐明文。
///
/// 因为底层连接已被真正切开，读半部手里没有写方向，收到 `PING` 时无法回
/// `PONG`；这与 `ReadHalfConn` / `Hysteria2ReadHalf` 的单向语义保持一致。
pub struct WsReadHalf<I> {
    inner: I,
    plain: Vec<u8>,
    pos: usize,
    fragment: Vec<u8>,
    pending_raw: Vec<u8>,
    eof: bool,
}

/// 写半部：只把明文封成二进制帧。
pub struct WsWriteHalf<I> {
    inner: I,
}

impl<I: std::fmt::Debug> std::fmt::Debug for WsReadHalf<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsReadHalf").finish_non_exhaustive()
    }
}

impl<I: std::fmt::Debug> std::fmt::Debug for WsWriteHalf<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsWriteHalf").finish_non_exhaustive()
    }
}

impl<I: std::fmt::Debug> std::fmt::Debug for WsConn<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsConn")
            .field("handshaked", &self.handshaked)
            .finish_non_exhaustive()
    }
}

impl<I: StreamConn> WsConn<I> {
    /// 在已建立的流上完成 HTTP Upgrade 握手。
    pub async fn connect(mut inner: I, cfg: &WsConfig) -> NetResult<Self> {
        if [&cfg.path, &cfg.host]
            .iter()
            .any(|s| s.chars().any(|c| c.is_ascii_control() || c.is_whitespace()))
            || cfg.headers.iter().any(|(name, value)| {
                http::HeaderName::from_bytes(name.as_bytes()).is_err()
                    || http::HeaderValue::from_bytes(value.as_bytes()).is_err()
            })
        {
            return Err(NetError::Protocol(
                "invalid WebSocket request fields".into(),
            ));
        }
        let key = ws_key();
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
            cfg.path, cfg.host, key
        );
        for (name, value) in &cfg.headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        inner
            .write_all(request.as_bytes())
            .await
            .map_err(NetError::Io)?;

        // 读到空行为止；响应头很小。
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = inner.read(&mut byte).await.map_err(NetError::Io)?;
            if n == 0 {
                break;
            }
            head.push(byte[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                break;
            }
            if head.len() > MAX_HEAD {
                return Err(NetError::Protocol(
                    "WebSocket response head too large".into(),
                ));
            }
        }

        let text = String::from_utf8_lossy(&head).to_string();
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        if !status_line.contains(" 101") {
            return Err(NetError::Unsupported(format!(
                "WebSocket upgrade rejected: {status_line}"
            )));
        }
        let expected = ws_accept(&key);
        let mut got_accept = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("sec-websocket-accept") {
                    got_accept = Some(value.trim().to_string());
                }
            }
        }
        match got_accept {
            Some(v) if v == expected => {}
            Some(v) => {
                return Err(NetError::Protocol(format!(
                    "Sec-WebSocket-Accept mismatch: expected {expected}, got {v}"
                )))
            }
            None => {
                return Err(NetError::Protocol(
                    "WebSocket response missing Sec-WebSocket-Accept".into(),
                ))
            }
        }

        Ok(Self {
            inner,
            plain: Vec::new(),
            pos: 0,
            fragment: Vec::new(),
            pending_raw: Vec::new(),
            handshaked: true,
            eof: false,
        })
    }

    /// 直接从底层读一段进缓冲；返回 `false` 表示 EOF。
    async fn fill(&mut self) -> io::Result<bool> {
        fill_into(&mut self.inner, &mut self.pending_raw).await
    }

    /// 从原始缓冲里解析出一帧，返回 (opcode, fin, payload)。
    fn parse_frame(&mut self) -> io::Result<Option<DecodedFrame>> {
        parse_frame_from(&mut self.pending_raw)
    }
}

/// 从底层读一段原始字节追加到 `pending_raw`；返回 `false` 表示 EOF。
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_BYTES: usize = MAX_FRAME_BYTES + 14;
type DecodedFrame = (u8, bool, Vec<u8>);

fn invalid_frame(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

async fn fill_into<I: StreamConn>(inner: &mut I, pending_raw: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0u8; 16 * 1024];
    let remaining = MAX_PENDING_BYTES.saturating_sub(pending_raw.len());
    if remaining == 0 {
        return Err(invalid_frame("websocket receive buffer limit"));
    }
    let capacity = remaining.min(chunk.len());
    let n = inner.read(&mut chunk[..capacity]).await?;
    pending_raw.extend_from_slice(&chunk[..n]);
    Ok(n != 0)
}

fn parse_frame_from(buf: &mut Vec<u8>) -> io::Result<Option<DecodedFrame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let (mut idx, length) = match buf[1] & 0x7f {
        126 if buf.len() >= 4 => (4usize, u64::from(u16::from_be_bytes([buf[2], buf[3]]))),
        127 if buf.len() >= 10 => (10, u64::from_be_bytes(buf[2..10].try_into().unwrap())),
        126 | 127 => return Ok(None),
        length => (2, u64::from(length)),
    };
    if length > MAX_FRAME_BYTES as u64
        || (idx == 4 && length < 126)
        || (idx == 10 && length <= u16::MAX.into())
        || (opcode & 8 != 0 && (!fin || length > 125))
    {
        return Err(invalid_frame("invalid websocket frame length"));
    }
    let mask = if masked {
        let Some(bytes) = buf.get(idx..idx + 4) else {
            return Ok(None);
        };
        idx += 4;
        Some(<[u8; 4]>::try_from(bytes).unwrap())
    } else {
        None
    };
    let end = idx
        .checked_add(length as usize)
        .ok_or_else(|| invalid_frame("websocket frame length overflow"))?;
    let Some(bytes) = buf.get(idx..end) else {
        return Ok(None);
    };
    let mut payload = bytes.to_vec();
    if let Some(mask) = mask {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    buf.drain(..end);
    Ok(Some((opcode, fin, payload)))
}

fn append_fragment(fragment: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_MESSAGE_BYTES.saturating_sub(fragment.len()) {
        return Err(invalid_frame("websocket message limit"));
    }
    fragment.extend_from_slice(payload);
    Ok(())
}

impl<I: StreamConn> WsReadHalf<I> {
    /// 解出下一段明文。读半部没有写方向，因此不对 `PING` 回 `PONG`。
    async fn read_into(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.plain.len() {
                let n = std::cmp::min(buf.len(), self.plain.len() - self.pos);
                buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.plain.len() {
                    self.plain.clear();
                    self.pos = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            while let Some((opcode, fin, payload)) = parse_frame_from(&mut self.pending_raw)? {
                match opcode {
                    OP_BINARY | OP_TEXT | OP_CONTINUATION => {
                        append_fragment(&mut self.fragment, &payload)?;
                        if !fin {
                            continue;
                        }
                        let complete = std::mem::take(&mut self.fragment);
                        if !complete.is_empty() {
                            self.plain = complete;
                            self.pos = 0;
                            break;
                        }
                    }
                    OP_CLOSE => {
                        self.eof = true;
                        return Ok(0);
                    }
                    _ => {}
                }
            }
            if self.pos < self.plain.len() {
                continue;
            }
            if !fill_into(&mut self.inner, &mut self.pending_raw).await? {
                self.eof = true;
                return Ok(0);
            }
        }
    }
}

impl<I: StreamConn> StreamConn for WsReadHalf<I> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.read_into(buf).await })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "websocket read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }
}

impl<I: StreamConn> StreamConn for WsWriteHalf<I> {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async { Ok(0) })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let frame = encode_frame(OP_BINARY, buf);
            self.inner.write_all(&frame).await
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let frame = encode_frame(OP_CLOSE, &[]);
            let _ = self.inner.write_all(&frame).await;
            self.inner.shutdown().await
        })
    }
}

impl<I: StreamConn> StreamConn for WsConn<I> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            loop {
                if self.pos < self.plain.len() {
                    let n = std::cmp::min(buf.len(), self.plain.len() - self.pos);
                    buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
                    self.pos += n;
                    if self.pos >= self.plain.len() {
                        self.plain.clear();
                        self.pos = 0;
                    }
                    return Ok(n);
                }
                if self.eof {
                    return Ok(0);
                }
                // 解尽可能多的帧
                while let Some((opcode, fin, payload)) = self.parse_frame()? {
                    match opcode {
                        OP_BINARY | OP_TEXT | OP_CONTINUATION => {
                            append_fragment(&mut self.fragment, &payload)?;
                            if !fin {
                                continue;
                            }
                            let complete = std::mem::take(&mut self.fragment);
                            if !complete.is_empty() {
                                self.plain = complete;
                                self.pos = 0;
                                break;
                            }
                        }
                        OP_PING => {
                            // 回 pong，内容原样带回
                            let frame = encode_frame(OP_PONG, &payload);
                            self.inner.write_all(&frame).await?;
                        }
                        OP_PONG => {}
                        OP_CLOSE => {
                            self.eof = true;
                            return Ok(0);
                        }
                        _ => {}
                    }
                }
                if self.pos < self.plain.len() {
                    continue;
                }
                if !self.fill().await? {
                    self.eof = true;
                    return Ok(0);
                }
            }
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let frame = encode_frame(OP_BINARY, buf);
            self.inner.write_all(&frame).await
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            // 先发 close 帧，再关底层
            let frame = encode_frame(OP_CLOSE, &[]);
            let _ = self.inner.write_all(&frame).await;
            self.inner.shutdown().await
        })
    }

    /// 拆成读 / 写半部：帧解析状态留在读侧，写侧只保留封帧能力。
    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let Self {
            inner,
            plain,
            pos,
            fragment,
            pending_raw,
            handshaked: _,
            eof,
        } = *self;
        let (read_inner, write_inner) = Box::new(inner).split_conn()?;
        Some((
            Box::new(WsReadHalf {
                inner: read_inner,
                plain,
                pos,
                fragment,
                pending_raw,
                eof,
            }),
            Box::new(WsWriteHalf { inner: write_inner }),
        ))
    }
}

/// 在一条 [`BoxStreamConn`] 上完成 WebSocket 升级。
pub async fn upgrade(conn: BoxStreamConn, cfg: &WsConfig) -> NetResult<BoxStreamConn> {
    Ok(Box::new(WsConn::connect(conn, cfg).await?))
}

/// 生成 16 字节随机数并 base64，作为 `Sec-WebSocket-Key`。
fn ws_key() -> String {
    use rand::RngCore;
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    base64_encode(&raw)
}

/// `Sec-WebSocket-Accept = base64(sha1(key ‖ GUID))`。
fn ws_accept(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(WS_GUID.as_bytes());
    base64_encode(&h.finalize())
}

/// 把一段字节封成客户端帧（必须掩码）。
fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    use rand::RngCore;
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut mask);
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

/// 标准 base64（带 `=` 填充）。
fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn accept_matches_rfc6455_example() {
        // RFC 6455 §1.3 的示例 key 与期望值。
        assert_eq!(
            ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn masked_frames_round_trip_payload() {
        let frame = encode_frame(OP_BINARY, b"hello");
        assert_eq!(frame[0], 0x80 | OP_BINARY);
        assert_eq!(frame[1] & 0x80, 0x80, "client frames must be masked");
        let mask = [frame[2], frame[3], frame[4], frame[5]];
        let decoded: Vec<u8> = frame[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(decoded, b"hello");
    }

    #[test]
    fn long_frames_use_16_bit_length() {
        let frame = encode_frame(OP_BINARY, &[0u8; 300]);
        assert_eq!(frame[1] & 0x7f, 126);
        assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 300);
    }

    /// 服务端方向的帧（不掩码），用于模拟对端。
    fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        let len = payload.len();
        if len < 126 {
            out.push(len as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn split_conn_relays_frames_bidirectionally() {
        use znet_core::Endpoint;
        use znet_transport::{MockTransport, StreamAcceptor, Transport};

        let transport = Arc::new(MockTransport::new());
        let addr: std::net::SocketAddr = "127.0.0.1:24321".parse().unwrap();
        let mut acceptor = transport.listen(Endpoint::direct(addr)).await.unwrap();

        let server = tokio::spawn(async move {
            let mut conn: BoxStreamConn = acceptor.accept().await.unwrap().0;
            // 读完 Upgrade 握手请求头
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                let n = conn.read(&mut byte).await.unwrap();
                assert_ne!(n, 0);
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).to_string();
            let key = text
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim().to_owned())
                })
                .expect("client sent Sec-WebSocket-Key");
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                ws_accept(&key)
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
            conn.write_all(&server_frame(OP_BINARY, b"pong"))
                .await
                .unwrap();

            // 客户端写半部发来的二进制帧必须能被服务端解出来。
            let mut frame = Vec::new();
            let mut buf = [0u8; 64];
            loop {
                let n = conn.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                frame.extend_from_slice(&buf[..n]);
                if let Some((opcode, _, payload)) = parse_frame_from(&mut frame).unwrap() {
                    assert_eq!(opcode, OP_BINARY);
                    assert_eq!(payload, b"ping");
                    break;
                }
            }
        });

        let client = transport.dial(Endpoint::direct(addr)).await.unwrap();
        let ws = WsConn::connect(client, &WsConfig::new("example.com", "/ws"))
            .await
            .expect("ws handshake");
        let (mut read, mut write) = Box::new(ws).split_conn().expect("ws supports split_conn");

        write.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = read.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn split_conn_halves_are_one_directional() {
        use znet_core::Endpoint;
        use znet_transport::{MockTransport, StreamAcceptor, Transport};

        let transport = Arc::new(MockTransport::new());
        let addr: std::net::SocketAddr = "127.0.0.1:24322".parse().unwrap();
        let mut acceptor = transport.listen(Endpoint::direct(addr)).await.unwrap();
        tokio::spawn(async move {
            let mut conn: BoxStreamConn = acceptor.accept().await.unwrap().0;
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if conn.read(&mut byte).await.unwrap() == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).to_string();
            let key = text
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim().to_owned())
                })
                .unwrap();
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                ws_accept(&key)
            );
            let _ = conn.write_all(resp.as_bytes()).await;
        });

        let client = transport.dial(Endpoint::direct(addr)).await.unwrap();
        let ws = WsConn::connect(client, &WsConfig::new("example.com", "/ws"))
            .await
            .unwrap();
        let (mut read, mut write) = Box::new(ws).split_conn().expect("ws supports split_conn");
        assert!(read.write_all(b"nope").await.is_err());
        let mut buf = [0u8; 4];
        assert_eq!(write.read(&mut buf).await.unwrap(), 0);
    }
}

#[cfg(test)]
mod receive_limit_tests {
    use super::*;

    #[test]
    fn rejects_huge_lengths_from_header_alone() {
        for length in [u64::MAX, 1 << 63, (MAX_FRAME_BYTES + 1) as u64] {
            let mut frame = vec![0x82, 127];
            frame.extend_from_slice(&length.to_be_bytes());
            assert_eq!(
                parse_frame_from(&mut frame).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn rejects_oversized_fragmented_message() {
        let mut fragment = vec![0; MAX_MESSAGE_BYTES];
        assert!(append_fragment(&mut fragment, &[1]).is_err());
        assert_eq!(fragment.len(), MAX_MESSAGE_BYTES);
    }
}
