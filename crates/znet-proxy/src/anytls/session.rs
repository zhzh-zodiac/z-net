//! AnyTLS 帧层与单流会话。
//!
//! 线上格式（`PROTOCOLS.md §25`）：`TLS` 之上是「7 字节帧头 + 载荷」：
//!
//! ```text
//! | cmd(u8) | sid(u32 BE) | length(u16 BE) | data |
//! ```
//!
//! 本 crate 的用法是「一条 TLS 连接承载一条逻辑流」（与参考实现
//! `rea-proto-anytls` 的 `connect` 一致）：SYN 之后只使用一个 sid，
//! 因此读循环无需完整的多路复用流表，只把该 sid 的数据交给上层。
//! 这样每个 TUN 连接各占一条 TLS 连接，语义简单、排障直观；
//! 真正的多流复用可在后续版本替换本模块而不影响上层 `StreamConn` 契约。

use std::sync::{Arc, RwLock};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::padding::{PaddingScheme, Step};
use znet_transport::{BoxStreamConn, StreamConn};

/// 帧头长度。
pub const HEADER_LEN: usize = 7;

/// 纯填充帧。
pub const CMD_WASTE: u8 = 0;
/// 开流。
pub const CMD_SYN: u8 = 1;
/// 流数据。
pub const CMD_PSH: u8 = 2;
/// 关流。
pub const CMD_FIN: u8 = 3;
/// 客户端设置。
pub const CMD_SETTINGS: u8 = 4;
/// 告警。
pub const CMD_ALERT: u8 = 5;
/// 服务端更新填充方案。
pub const CMD_UPDATE_PADDING: u8 = 6;
/// 开流应答。
pub const CMD_SYNACK: u8 = 7;
/// 服务端设置。
pub const CMD_SERVER_SETTINGS: u8 = 10;

/// 单帧载荷上限（长度字段是 u16）。
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

/// 一帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub sid: u32,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn new(cmd: u8, sid: u32, data: Vec<u8>) -> Self {
        Self { cmd, sid, data }
    }

    /// 编码为线上字节。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.data.len());
        out.push(self.cmd);
        out.extend_from_slice(&self.sid.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }
}

/// 纯填充帧。
pub fn waste_frame(padding_len: usize) -> Vec<u8> {
    Frame::new(CMD_WASTE, 0, vec![0u8; padding_len]).encode()
}

/// 客户端 SETTINGS（键值文本，与服务端逐行比对）。
pub fn client_settings(padding_md5: &str) -> String {
    format!("v=2\nclient=znet\npadding-md5={padding_md5}")
}

/// 输出侧：串行写入 + 按方案整形。
pub struct SessionWriter<W> {
    w: W,
    bridge_done: Option<tokio::sync::oneshot::Receiver<std::io::Result<()>>>,
    scheme: Arc<RwLock<Arc<PaddingScheme>>>,
    buffer: Vec<u8>,
    buffering: bool,
    send_padding: bool,
    pkt: u32,
}

impl<W: AsyncWrite + Unpin + Send> SessionWriter<W> {
    pub fn new(w: W, scheme: Arc<RwLock<Arc<PaddingScheme>>>) -> Self {
        Self {
            w,
            bridge_done: None,
            scheme,
            buffer: Vec::new(),
            buffering: true,
            send_padding: true,
            pkt: 0,
        }
    }

    pub(super) fn with_bridge_shutdown(
        mut self,
        bridge_done: tokio::sync::oneshot::Receiver<std::io::Result<()>>,
    ) -> Self {
        self.bridge_done = Some(bridge_done);
        self
    }

    /// 写入一段字节；缓冲期内只入队（SETTINGS / SYN / 首个地址要合并成一个包）。
    pub async fn queue(&mut self, bytes: Vec<u8>) -> std::io::Result<()> {
        if self.buffering {
            self.buffer.extend_from_slice(&bytes);
            Ok(())
        } else {
            self.write_bytes(bytes).await
        }
    }

    /// 结束缓冲，把已排队字节作为第一个包整形后写出。
    pub async fn release(&mut self) -> std::io::Result<()> {
        self.buffering = false;
        let buffered = std::mem::take(&mut self.buffer);
        self.write_bytes(buffered).await
    }

    /// 发一帧。
    pub async fn send_frame(&mut self, frame: Frame) -> std::io::Result<()> {
        self.write_bytes(frame.encode()).await
    }

    /// 写一段字节，并按填充方案整形。
    ///
    /// 与参考实现的差异：**填充只发生在完整帧的边界上**。一个帧如果大于
    /// 当前段的目标长度，就换取下一段更大的目标；所有段都放不下时原样发送。
    /// 参考实现会把帧拆成多段并在中间插入 WASTE 帧，接收端按帧头顺序解析
    /// 时必然错位——这是按字节切分与按帧解析之间不能混用的边界。
    pub async fn write_bytes(&mut self, bytes: Vec<u8>) -> std::io::Result<()> {
        if self.buffering {
            self.buffer.extend_from_slice(&bytes);
            return Ok(());
        }

        let mut payload = if self.buffer.is_empty() {
            bytes
        } else {
            let mut merged = std::mem::take(&mut self.buffer);
            merged.extend_from_slice(&bytes);
            merged
        };

        if !self.send_padding {
            return self.write_and_flush(&payload).await;
        }

        self.pkt += 1;
        let pkt = self.pkt;
        let scheme = Arc::clone(&self.scheme.read().expect("padding scheme lock poisoned"));
        if pkt >= scheme.stop() {
            self.send_padding = false;
            return self.write_and_flush(&payload).await;
        }

        for step in scheme.steps_for(pkt).iter().copied() {
            let Step::Target(target) = step else {
                // 检查点：仍有 payload，继续看后面的段。
                continue;
            };
            let target = target as usize;
            if payload.is_empty() {
                // 没有数据了：这一段全部作为填充。
                self.write_and_flush(&waste_frame(target)).await?;
                continue;
            }
            if payload.len() > target {
                // 当前段装不下这个帧，尝试后面的段。
                continue;
            }
            let pad = target.saturating_sub(payload.len() + HEADER_LEN);
            if pad > 0 {
                let mut framed = waste_frame(pad);
                framed.extend_from_slice(&payload);
                self.write_and_flush(&framed).await?;
            } else {
                self.write_and_flush(&payload).await?;
            }
            payload.clear();
            break;
        }

        if payload.is_empty() {
            return Ok(());
        }
        self.write_and_flush(&payload).await
    }

    async fn write_and_flush(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.w.write_all(bytes).await?;
        self.w.flush().await
    }

    /// 关闭底层写侧。
    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        self.w.shutdown().await?;
        if let Some(bridge_done) = &mut self.bridge_done {
            let result = bridge_done
                .await
                .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            self.bridge_done = None;
            return result;
        }
        Ok(())
    }
}

/// 帧读取器。
pub struct FrameReader<R> {
    r: R,
}

impl<R: AsyncRead + Unpin + Send> FrameReader<R> {
    pub fn new(r: R) -> Self {
        Self { r }
    }

    /// 读下一帧；对端干净关闭返回 `None`。
    pub async fn next(&mut self) -> std::io::Result<Option<Frame>> {
        let mut header = [0u8; HEADER_LEN];
        match self.r.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }
        let cmd = header[0];
        let sid = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0u8; len];
        if len > 0 {
            self.r.read_exact(&mut data).await?;
        }
        Ok(Some(Frame { cmd, sid, data }))
    }
}

/// 读循环：把属于 `sid` 的数据交给上层，并处理填充方案更新。
pub async fn read_loop<R>(
    reader: R,
    tx: mpsc::Sender<Vec<u8>>,
    scheme: Arc<RwLock<Arc<PaddingScheme>>>,
    sid: u32,
) where
    R: AsyncRead + Unpin + Send,
{
    let mut reader = FrameReader::new(reader);
    loop {
        let frame = match reader.next().await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) => break,
        };
        match frame.cmd {
            CMD_PSH if frame.sid == sid => {
                if tx.send(frame.data).await.is_err() {
                    break;
                }
            }
            CMD_FIN if frame.sid == sid || frame.sid == 0 => break,
            CMD_UPDATE_PADDING => {
                if let Some(next) = PaddingScheme::parse(&frame.data) {
                    *scheme.write().expect("padding scheme lock poisoned") = Arc::new(next);
                }
            }
            // SYN / WASTE / SETTINGS / ALERT / SYNACK / SERVER_SETTINGS：客户端无需处理。
            _ => {}
        }
    }
    // tx 随函数结束被丢弃，上层读侧看到 EOF。
}

// Each queued frame is at most MAX_FRAME_PAYLOAD bytes on the wire.
pub(super) const INBOUND_FRAMES: usize = 16;

#[derive(Default)]
pub(super) struct SessionTasks(Vec<tokio::task::AbortHandle>);

impl SessionTasks {
    pub(super) fn spawn(&mut self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.0.push(tokio::spawn(task).abort_handle());
    }
}

impl Drop for SessionTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// 单条复用流的 `StreamConn` 实现。
pub struct AnyTlsStream<W> {
    tasks: Arc<SessionTasks>,
    sid: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    pending_pos: usize,
    writer: Arc<tokio::sync::Mutex<SessionWriter<W>>>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> AnyTlsStream<W> {
    pub(super) fn new(
        sid: u32,
        rx: mpsc::Receiver<Vec<u8>>,
        writer: Arc<tokio::sync::Mutex<SessionWriter<W>>>,
        tasks: SessionTasks,
    ) -> Self {
        Self {
            tasks: Arc::new(tasks),
            sid,
            rx,
            pending: Vec::new(),
            pending_pos: 0,
            writer,
        }
    }

    pub fn sid(&self) -> u32 {
        self.sid
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> StreamConn for AnyTlsStream<W> {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            loop {
                if self.pending_pos < self.pending.len() {
                    let remain = &self.pending[self.pending_pos..];
                    let n = remain.len().min(buf.len());
                    buf[..n].copy_from_slice(&remain[..n]);
                    self.pending_pos += n;
                    return Ok(n);
                }
                match self.rx.recv().await {
                    Some(data) => {
                        self.pending = data;
                        self.pending_pos = 0;
                        if self.pending.is_empty() {
                            continue;
                        }
                    }
                    None => return Ok(0),
                }
            }
        })
    }

    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let mut writer = self.writer.lock().await;
            for chunk in buf.chunks(MAX_FRAME_PAYLOAD) {
                writer
                    .send_frame(Frame::new(CMD_PSH, self.sid, chunk.to_vec()))
                    .await?;
            }
            Ok(())
        })
    }

    fn shutdown(&mut self) -> znet_transport::BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move {
            let mut writer = self.writer.lock().await;
            writer
                .send_frame(Frame::new(CMD_FIN, self.sid, Vec::new()))
                .await?;
            writer.shutdown().await
        })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let Self {
            tasks,
            sid,
            rx,
            pending,
            pending_pos,
            writer,
        } = *self;
        Some((
            Box::new(AnyTlsReadHalf {
                _tasks: Arc::clone(&tasks),
                rx,
                pending,
                pending_pos,
            }),
            Box::new(AnyTlsWriteHalf {
                sid,
                writer,
                _tasks: tasks,
            }),
        ))
    }
}

/// 读半部。
struct AnyTlsReadHalf {
    _tasks: Arc<SessionTasks>,
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl StreamConn for AnyTlsReadHalf {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            loop {
                if self.pending_pos < self.pending.len() {
                    let remain = &self.pending[self.pending_pos..];
                    let n = remain.len().min(buf.len());
                    buf[..n].copy_from_slice(&remain[..n]);
                    self.pending_pos += n;
                    return Ok(n);
                }
                match self.rx.recv().await {
                    Some(data) => {
                        self.pending = data;
                        self.pending_pos = 0;
                        if self.pending.is_empty() {
                            continue;
                        }
                    }
                    None => return Ok(0),
                }
            }
        })
    }

    fn write_all<'a>(
        &'a mut self,
        _buf: &'a [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "anytls read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> znet_transport::BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// 写半部。
struct AnyTlsWriteHalf<W> {
    _tasks: Arc<SessionTasks>,
    sid: u32,
    writer: Arc<tokio::sync::Mutex<SessionWriter<W>>>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> StreamConn for AnyTlsWriteHalf<W> {
    fn read<'a>(
        &'a mut self,
        _buf: &'a mut [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "anytls write half cannot read",
            ))
        })
    }

    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> znet_transport::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let mut writer = self.writer.lock().await;
            for chunk in buf.chunks(MAX_FRAME_PAYLOAD) {
                writer
                    .send_frame(Frame::new(CMD_PSH, self.sid, chunk.to_vec()))
                    .await?;
            }
            Ok(())
        })
    }

    fn shutdown(&mut self) -> znet_transport::BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async move {
            let mut writer = self.writer.lock().await;
            writer
                .send_frame(Frame::new(CMD_FIN, self.sid, Vec::new()))
                .await?;
            writer.shutdown().await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_last_split_half_cancels_idle_reader() {
        let (wire, mut peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(wire);
        let scheme = Arc::new(RwLock::new(Arc::new(PaddingScheme::default_scheme())));
        let writer = Arc::new(tokio::sync::Mutex::new(SessionWriter::new(
            writer,
            scheme.clone(),
        )));
        let (tx, rx) = mpsc::channel(INBOUND_FRAMES);
        let mut tasks = SessionTasks::default();
        tasks.spawn(read_loop(reader, tx, scheme, 1));
        let task = tasks.0[0].clone();
        let stream = Box::new(AnyTlsStream::new(1, rx, writer, tasks));
        let (read, write) = stream.split_conn().unwrap();
        drop(read);
        assert!(!task.is_finished());
        drop(write);
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn full_inbound_queue_backpressures_reader() {
        let frame = Frame::new(CMD_PSH, 1, vec![0; MAX_FRAME_PAYLOAD]).encode();
        let bytes = frame.repeat(INBOUND_FRAMES + 1);
        let (tx, mut rx) = mpsc::channel(INBOUND_FRAMES);
        let scheme = Arc::new(RwLock::new(Arc::new(PaddingScheme::default_scheme())));
        let mut reader = Box::pin(read_loop(std::io::Cursor::new(bytes), tx, scheme, 1));
        tokio::select! {
            biased;
            _ = &mut reader => panic!("reader completed despite full queue"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(rx.len(), INBOUND_FRAMES);
        assert_eq!(rx.recv().await.unwrap().len(), MAX_FRAME_PAYLOAD);
        reader.await;
        assert_eq!(rx.len(), INBOUND_FRAMES);
    }

    #[test]
    fn frame_encoding_is_cmd_sid_len_data() {
        let frame = Frame::new(CMD_PSH, 0x01020304, b"abc".to_vec());
        assert_eq!(frame.encode(), vec![2, 1, 2, 3, 4, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn waste_frame_has_zero_payload() {
        let encoded = waste_frame(4);
        assert_eq!(&encoded[..HEADER_LEN], &[CMD_WASTE, 0, 0, 0, 0, 0, 4]);
        assert_eq!(&encoded[HEADER_LEN..], &[0, 0, 0, 0]);
    }

    #[test]
    fn settings_text_contains_version_and_padding_md5() {
        let text = client_settings("d41d8cd98f00b204e9800998ecf8427e");
        assert!(text.contains("v=2"));
        assert!(text.contains("padding-md5=d41d8cd98f00b204e9800998ecf8427e"));
    }

    #[tokio::test]
    async fn frame_reader_decodes_a_stream_of_frames() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&Frame::new(CMD_SYN, 1, Vec::new()).encode());
        bytes.extend_from_slice(&Frame::new(CMD_PSH, 1, b"hello".to_vec()).encode());
        let mut reader = FrameReader::new(std::io::Cursor::new(bytes));

        let first = reader.next().await.unwrap().unwrap();
        assert_eq!(first.cmd, CMD_SYN);
        assert_eq!(first.sid, 1);
        let second = reader.next().await.unwrap().unwrap();
        assert_eq!(second.data, b"hello");
        assert!(reader.next().await.unwrap().is_none());
    }
}
