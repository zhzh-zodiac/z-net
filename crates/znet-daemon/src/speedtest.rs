//! EasyTier VIP 间的 TCP 延迟与吞吐测速。
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Barrier, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at, Instant};
use znet_core::{Endpoint, Target};
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, StreamConn, Transport};

const MAGIC: &[u8; 8] = b"ZNETSPD1";
const PING: u8 = 1;
const UPLOAD: u8 = 2;
const DOWNLOAD: u8 = 3;
const OK: u8 = 0;
const BUSY: u8 = 1;
const BAD_REQUEST: u8 = 2;
const FORBIDDEN: u8 = 3;
const GO: u8 = 1;
const MAX_STREAMS: usize = 8;
const BLOCK_SIZE: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

pub type PeerValidator = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpeedtestMode {
    #[default]
    Both,
    Upload,
    Download,
    Ping,
}

#[derive(Debug, Clone, Copy)]
pub struct SpeedtestOptions {
    pub mode: SpeedtestMode,
    pub duration_secs: u8,
    pub streams: u8,
}

impl Default for SpeedtestOptions {
    fn default() -> Self {
        Self {
            mode: SpeedtestMode::Both,
            duration_secs: 3,
            streams: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RttStats {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectionStats {
    pub total_bytes: u64,
    pub elapsed_ms: f64,
    pub mbps: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub route_cost: Option<String>,
    pub next_hop: Option<String>,
    pub tunnel_proto: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedtestReport {
    pub rtt: RttStats,
    pub topology_snapshot: TopologySnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<DirectionStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<DirectionStats>,
}

pub fn deadline_for(mode: SpeedtestMode, duration_secs: u8) -> Duration {
    let seconds = u64::from(duration_secs);
    Duration::from_secs(match mode {
        SpeedtestMode::Ping => 10,
        SpeedtestMode::Upload | SpeedtestMode::Download => seconds + 12,
        SpeedtestMode::Both => seconds * 2 + 16,
    })
}

#[derive(Clone, Copy)]
struct Handshake {
    op: u8,
    duration_ms: u16,
    session_id: u32,
}

impl Handshake {
    fn encode(self) -> [u8; 16] {
        let mut frame = [0; 16];
        frame[..8].copy_from_slice(MAGIC);
        frame[8] = self.op;
        frame[10..12].copy_from_slice(&self.duration_ms.to_be_bytes());
        frame[12..].copy_from_slice(&self.session_id.to_be_bytes());
        frame
    }

    fn decode(frame: [u8; 16]) -> Option<Self> {
        let session_id = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);
        if &frame[..8] != MAGIC
            || !matches!(frame[8], PING | UPLOAD | DOWNLOAD)
            || frame[9] != 0
            || session_id == 0
        {
            return None;
        }
        Some(Self {
            op: frame[8],
            duration_ms: u16::from_be_bytes([frame[10], frame[11]]).clamp(1000, 15000),
            session_id,
        })
    }

    fn duration(self) -> Duration {
        Duration::from_millis(u64::from(self.duration_ms))
    }
}

struct ActiveSession {
    instance_id: u64,
    peer_ip: IpAddr,
    session_id: u32,
    active_streams: usize,
    expires_at: Instant,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct Sessions {
    active: Option<ActiveSession>,
    next_instance_id: u64,
}

struct StreamGuard {
    sessions: Arc<Mutex<Sessions>>,
    instance_id: u64,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(active) = sessions.active.as_mut() {
            if active.instance_id == self.instance_id {
                active.active_streams -= 1;
                if active.active_streams == 0 {
                    sessions.active = None;
                }
            }
        }
    }
}

fn admit(
    sessions: &Arc<Mutex<Sessions>>,
    peer_ip: IpAddr,
    handshake: Handshake,
) -> Option<(StreamGuard, watch::Receiver<bool>)> {
    let mut state = sessions.lock().unwrap();
    let now = Instant::now();
    let lifetime = match handshake.op {
        PING => IO_TIMEOUT,
        _ => handshake.duration() + IO_TIMEOUT * 2,
    };
    if state.active.as_ref().is_some_and(|s| s.expires_at <= now) {
        if let Some(expired) = state.active.take() {
            let _ = expired.cancel_tx.send(true);
        }
    }
    if state.active.is_none() {
        state.next_instance_id += 1;
        state.active = Some(ActiveSession {
            instance_id: state.next_instance_id,
            peer_ip,
            session_id: handshake.session_id,
            active_streams: 0,
            expires_at: now + lifetime,
            cancel_tx: watch::channel(false).0,
        });
    }
    let active = state.active.as_mut()?;
    if active.peer_ip != peer_ip
        || active.session_id != handshake.session_id
        || active.active_streams >= MAX_STREAMS
    {
        return None;
    }
    active.active_streams += 1;
    active.expires_at = active.expires_at.max(now + lifetime);
    Some((
        StreamGuard {
            sessions: Arc::clone(sessions),
            instance_id: active.instance_id,
        },
        active.cancel_tx.subscribe(),
    ))
}

/// 监听退出时，JoinSet 取消所有握手及测速流。
pub async fn serve_speedtest(
    mut listener: BoxStreamAcceptor,
    peer_validator: PeerValidator,
) -> io::Result<()> {
    let pre_handshake_sem = Arc::new(Semaphore::new(16));
    let sessions = Arc::new(Mutex::new(Sessions::default()));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (conn, peer) = accepted?;
                if let (Target::Ip(peer), Ok(permit)) =
                    (peer, Arc::clone(&pre_handshake_sem).try_acquire_owned())
                {
                    connections.spawn(serve_connection(
                        conn, peer.ip(), Arc::clone(&peer_validator),
                        Arc::clone(&sessions), permit,
                    ));
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn serve_connection(
    mut conn: BoxStreamConn,
    peer_ip: IpAddr,
    peer_validator: PeerValidator,
    sessions: Arc<Mutex<Sessions>>,
    permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    let mut frame = [0; 16];
    timeout(HANDSHAKE_TIMEOUT, read_exact(&mut *conn, &mut frame)).await??;
    let Some(handshake) = Handshake::decode(frame) else {
        return send_status(&mut *conn, BAD_REQUEST).await;
    };
    if !peer_validator(peer_ip) {
        return send_status(&mut *conn, FORBIDDEN).await;
    }
    let Some((_guard, mut cancel)) = admit(&sessions, peer_ip, handshake) else {
        return send_status(&mut *conn, BUSY).await;
    };
    tokio::select! {
        biased;
        _ = cancel.changed() => Ok(()),
        result = async {
            send_status(&mut *conn, OK).await?;
            drop(permit);
            serve_transfer(&mut *conn, handshake).await
        } => result,
    }
}

async fn send_status(conn: &mut dyn StreamConn, status: u8) -> io::Result<()> {
    timeout(HANDSHAKE_TIMEOUT, conn.write_all(&[status, 0])).await?
}

async fn serve_transfer(conn: &mut dyn StreamConn, handshake: Handshake) -> io::Result<()> {
    let duration = handshake.duration();
    match handshake.op {
        PING => {
            timeout(IO_TIMEOUT, async {
                for _ in 0..20 {
                    let mut seq = [0; 8];
                    read_exact(conn, &mut seq).await?;
                    conn.write_all(&seq).await?;
                }
                Ok(())
            })
            .await?
        }
        UPLOAD => {
            let start = Instant::now();
            let bytes = timeout(duration + Duration::from_secs(4), read_bytes(conn)).await??;
            let mut frame = [0; 16];
            frame[..8].copy_from_slice(&bytes.to_be_bytes());
            frame[8..].copy_from_slice(&(start.elapsed().as_millis() as u64).to_be_bytes());
            timeout(IO_TIMEOUT, conn.write_all(&frame)).await?
        }
        DOWNLOAD => {
            let mut go = [0];
            timeout(IO_TIMEOUT, read_exact(conn, &mut go)).await??;
            if go != [GO] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "无效的测速 GO 信号",
                ));
            }
            write_for(conn, Instant::now() + duration).await?;
            timeout(IO_TIMEOUT, conn.shutdown()).await?
        }
        _ => unreachable!("handshake op is validated"),
    }
}

async fn read_exact(conn: &mut dyn StreamConn, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let count = conn.read(buf).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "对端断开或响应帧不完整",
            ));
        }
        buf = &mut buf[count..];
    }
    Ok(())
}

async fn read_bytes(conn: &mut dyn StreamConn) -> io::Result<u64> {
    let mut buf = vec![0; BLOCK_SIZE];
    let mut bytes = 0;
    loop {
        let count = conn.read(&mut buf).await?;
        if count == 0 {
            return Ok(bytes);
        }
        bytes += count as u64;
    }
}

async fn write_for(conn: &mut dyn StreamConn, end: Instant) -> io::Result<()> {
    let buf = vec![0; BLOCK_SIZE];
    while Instant::now() < end {
        match timeout_at(end, conn.write_all(&buf)).await {
            Ok(result) => result?,
            Err(_) => break,
        }
    }
    Ok(())
}

async fn timed_io<T>(
    stage: &str,
    limit: Duration,
    io: impl Future<Output = io::Result<T>>,
) -> Result<T, String> {
    timeout(limit, io)
        .await
        .map_err(|_| format!("{stage}超时"))?
        .map_err(|err| format!("{stage}失败：{err}"))
}

async fn connect(
    transport: &dyn Transport,
    target: Endpoint,
    handshake: Handshake,
) -> Result<BoxStreamConn, String> {
    let mut conn = timeout(HANDSHAKE_TIMEOUT, transport.dial(target))
        .await
        .map_err(|_| "连接测速端口超时".to_owned())?
        .map_err(|err| format!("连接测速端口失败（请确认对端已启用测速服务）：{err}"))?;
    let [status, reserved] = timed_io("测速握手", HANDSHAKE_TIMEOUT, async {
        conn.write_all(&handshake.encode()).await?;
        let mut frame = [0; 2];
        read_exact(&mut *conn, &mut frame).await?;
        Ok(frame)
    })
    .await?;
    match (status, reserved) {
        (OK, 0) => Ok(conn),
        (BUSY, 0) => Err("对端测速服务繁忙".into()),
        (FORBIDDEN, 0) => Err("测速来源未授权：对端尚未识别本机组网 VIP".into()),
        (BAD_REQUEST, 0) => Err("对端拒绝了无效的测速请求".into()),
        _ => Err("对端返回了无效的测速握手响应".into()),
    }
}

async fn ping(conn: &mut dyn StreamConn) -> Result<RttStats, String> {
    let samples = timed_io("延迟测速", IO_TIMEOUT, async {
        let mut samples = [0.0; 10];
        for (seq, sample) in samples.iter_mut().enumerate() {
            let frame = (seq as u64).to_be_bytes();
            let start = Instant::now();
            conn.write_all(&frame).await?;
            let mut echo = [0; 8];
            read_exact(conn, &mut echo).await?;
            if echo != frame {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "延迟回显序号不匹配",
                ));
            }
            *sample = start.elapsed().as_secs_f64() * 1000.0;
        }
        conn.shutdown().await?;
        if conn.read(&mut [0; 1]).await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "延迟测速返回了额外数据",
            ));
        }
        Ok(samples)
    })
    .await?;

    Ok(RttStats {
        min_ms: samples.iter().copied().fold(f64::INFINITY, f64::min),
        avg_ms: samples.iter().sum::<f64>() / samples.len() as f64,
        max_ms: samples.iter().copied().fold(0.0, f64::max),
        jitter_ms: samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>()
            / (samples.len() - 1) as f64,
    })
}

async fn direction(
    transport: &dyn Transport,
    target: Endpoint,
    handshake: Handshake,
    streams: usize,
) -> Result<DirectionStats, String> {
    // 在当前 future 中并发握手。任一失败时，所有待完成握手和已连接流立即被 drop。
    let mut pending: Vec<_> = (0..streams)
        .map(|_| Some(Box::pin(connect(transport, target, handshake))))
        .collect();
    let mut connections = Vec::with_capacity(streams);
    std::future::poll_fn(|cx| {
        use std::task::Poll;

        for slot in &mut pending {
            if let Some(future) = slot {
                if let Poll::Ready(result) = future.as_mut().poll(cx) {
                    connections.push(result?);
                    *slot = None;
                }
            }
        }
        if connections.len() == streams {
            Poll::Ready(Ok::<_, String>(()))
        } else {
            Poll::Pending
        }
    })
    .await?;

    let barrier = Arc::new(Barrier::new(streams + 1));
    let start = Arc::new(OnceLock::new());
    let mut transfers = JoinSet::new();
    for mut conn in connections {
        let barrier = Arc::clone(&barrier);
        let start = Arc::clone(&start);
        transfers.spawn(async move {
            barrier.wait().await;
            barrier.wait().await;
            let start = *start.get().expect("start is set before the barrier");
            transfer(&mut *conn, handshake, start).await
        });
    }
    // 第一轮确认所有流就绪，第二轮在统一计时起点之后放行。
    barrier.wait().await;
    let t0 = Instant::now();
    start.set(t0).expect("start is set once");
    barrier.wait().await;
    let mut total_bytes = 0;
    while let Some(result) = transfers.join_next().await {
        total_bytes += result.map_err(|err| format!("测速流任务失败：{err}"))??;
    }
    let seconds = t0.elapsed().as_secs_f64();
    Ok(DirectionStats {
        total_bytes,
        elapsed_ms: seconds * 1000.0,
        mbps: total_bytes as f64 * 8.0 / (seconds * 1_000_000.0),
    })
}

async fn transfer(
    conn: &mut dyn StreamConn,
    handshake: Handshake,
    start: Instant,
) -> Result<u64, String> {
    let duration = handshake.duration();
    if handshake.op == UPLOAD {
        write_for(conn, start + duration)
            .await
            .map_err(|err| format!("上行测速写入失败：{err}"))?;
        timed_io("上行测速结果", IO_TIMEOUT, async {
            conn.shutdown().await?;
            let mut frame = [0; 16];
            read_exact(conn, &mut frame).await?;
            Ok(u64::from_be_bytes(frame[..8].try_into().unwrap()))
        })
        .await
    } else {
        timed_io(
            "下行测速",
            (start + duration + IO_TIMEOUT).saturating_duration_since(Instant::now()),
            async {
                conn.write_all(&[GO]).await?;
                let bytes = read_bytes(conn).await?;
                if bytes == 0 || start.elapsed() < duration {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "对端提前结束下行测速",
                    ));
                }
                Ok(bytes)
            },
        )
        .await
    }
}

/// 使用 Overlay 端点拨号。调用方可将测速开始时的拓扑快照填入报告。
pub async fn run_speedtest(
    transport: &dyn Transport,
    target_vip: IpAddr,
    port: u16,
    options: SpeedtestOptions,
) -> Result<SpeedtestReport, String> {
    let SpeedtestOptions {
        mode,
        duration_secs,
        streams,
    } = options;
    if !(1..=15).contains(&duration_secs) || !(1..=MAX_STREAMS).contains(&usize::from(streams)) {
        return Err("测速时长须为 1–15 秒，并发流数须为 1–8".into());
    }
    let mut random = [0; 4];
    getrandom::fill(&mut random).map_err(|err| format!("生成测速会话 ID 失败：{err}"))?;
    let handshake = Handshake {
        op: PING,
        duration_ms: u16::from(duration_secs) * 1000,
        session_id: u32::from_be_bytes(random).max(1),
    };
    let target = Endpoint::overlay(target_vip, port);
    timeout(deadline_for(mode, duration_secs), async {
        let mut conn = connect(transport, target, handshake).await?;
        let rtt = ping(&mut *conn).await?;
        drop(conn);
        let mut report = SpeedtestReport {
            rtt,
            topology_snapshot: TopologySnapshot::default(),
            upload: None,
            download: None,
        };
        for (op, stats) in [
            (UPLOAD, &mut report.upload),
            (DOWNLOAD, &mut report.download),
        ] {
            if matches!(
                (mode, op),
                (SpeedtestMode::Both, _)
                    | (SpeedtestMode::Upload, UPLOAD)
                    | (SpeedtestMode::Download, DOWNLOAD)
            ) {
                *stats = Some(
                    direction(
                        transport,
                        target,
                        Handshake { op, ..handshake },
                        usize::from(streams),
                    )
                    .await?,
                );
            }
        }
        Ok(report)
    })
    .await
    .map_err(|_| "测速超过总截止时间".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use znet_overlay::OverlayOsTransport;
    use znet_transport::{InterfaceBinding, OsTransport};

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    async fn listen() -> (BoxStreamAcceptor, SocketAddr) {
        let listener = OsTransport::new()
            .listen(Endpoint::direct(SocketAddr::new(LOOPBACK, 0)))
            .await
            .unwrap();
        let addr = listener.local_endpoint().unwrap().as_socket_addr().unwrap();
        (listener, addr)
    }

    fn loopback_transport() -> OverlayOsTransport {
        let transport = OverlayOsTransport::new();
        // OsTransport 的回环路径不使用网卡索引。
        transport.update_interface(Some(InterfaceBinding::Index(NonZeroU32::MIN)));
        transport
    }

    async fn run_mode(mode: SpeedtestMode) {
        let (listener, addr) = listen().await;
        let server = tokio::spawn(serve_speedtest(listener, Arc::new(|ip| ip == LOOPBACK)));
        let report = run_speedtest(
            &loopback_transport(),
            addr.ip(),
            addr.port(),
            SpeedtestOptions {
                mode,
                duration_secs: 1,
                streams: MAX_STREAMS as u8,
            },
        )
        .await
        .unwrap();
        server.abort();
        assert!(report.rtt.min_ms <= report.rtt.avg_ms);
        assert!(report.rtt.avg_ms <= report.rtt.max_ms);
        assert!(report.rtt.jitter_ms >= 0.0);
        assert_eq!(
            report.upload.is_some(),
            matches!(mode, SpeedtestMode::Both | SpeedtestMode::Upload)
        );
        assert_eq!(
            report.download.is_some(),
            matches!(mode, SpeedtestMode::Both | SpeedtestMode::Download)
        );
        for stats in report.upload.into_iter().chain(report.download) {
            assert!(stats.total_bytes > 0 && stats.mbps.is_finite() && stats.mbps > 0.0);
            assert!(stats.elapsed_ms >= 1000.0);
        }
    }

    #[tokio::test]
    async fn speedtest_ping() {
        run_mode(SpeedtestMode::Ping).await;
    }
    #[tokio::test]
    async fn speedtest_upload() {
        run_mode(SpeedtestMode::Upload).await;
    }
    #[tokio::test]
    async fn speedtest_download() {
        run_mode(SpeedtestMode::Download).await;
    }
    #[tokio::test]
    async fn speedtest_both() {
        run_mode(SpeedtestMode::Both).await;
    }

    async fn raw_handshake(addr: SocketAddr, frame: [u8; 16], status: u8) -> TcpStream {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(&frame).await.unwrap();
        let mut reply = [0; 2];
        timeout(HANDSHAKE_TIMEOUT, conn.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [status, 0]);
        conn
    }

    #[tokio::test]
    async fn speedtest_busy_stream_limit_and_download_waits_for_go() {
        let (listener, addr) = listen().await;
        let server = tokio::spawn(serve_speedtest(listener, Arc::new(|_| true)));
        let request = Handshake {
            op: DOWNLOAD,
            duration_ms: 1000,
            session_id: 1,
        };
        let mut active = Vec::new();
        for _ in 0..MAX_STREAMS {
            active.push(raw_handshake(addr, request.encode(), OK).await);
        }
        let _ = raw_handshake(addr, request.encode(), BUSY).await;
        let other = Handshake {
            session_id: 2,
            ..request
        };
        let _ = raw_handshake(addr, other.encode(), BUSY).await;
        let err = run_speedtest(
            &loopback_transport(),
            addr.ip(),
            addr.port(),
            SpeedtestOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("繁忙"));
        assert!(timeout(Duration::from_millis(25), active[0].read_u8())
            .await
            .is_err());
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn speedtest_expired_session_cancels_old_instance() {
        let sessions = Arc::new(Mutex::new(Sessions::default()));
        let request = Handshake {
            op: PING,
            duration_ms: 1000,
            session_id: 1,
        };
        let (old, mut cancel) = admit(&sessions, LOOPBACK, request).unwrap();
        assert!(admit(&sessions, IpAddr::from([127, 0, 0, 2]), request).is_none());
        tokio::time::advance(IO_TIMEOUT).await;
        let (replacement, _) = admit(&sessions, LOOPBACK, request).unwrap();
        assert_ne!(old.instance_id, replacement.instance_id);
        cancel.changed().await.unwrap();
        assert!(*cancel.borrow());
        drop(old);
        assert_eq!(
            sessions
                .lock()
                .unwrap()
                .active
                .as_ref()
                .unwrap()
                .active_streams,
            1
        );
        drop(replacement);
        assert!(sessions.lock().unwrap().active.is_none());
    }

    #[tokio::test]
    async fn speedtest_forbidden_and_invalid_magic() {
        let (listener, addr) = listen().await;
        let server = tokio::spawn(serve_speedtest(listener, Arc::new(|_| false)));
        let err = run_speedtest(
            &loopback_transport(),
            addr.ip(),
            addr.port(),
            SpeedtestOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("来源未授权"));
        let mut frame = Handshake {
            op: PING,
            duration_ms: 1000,
            session_id: 1,
        }
        .encode();
        frame[0] ^= 1;
        let _ = raw_handshake(addr, frame, BAD_REQUEST).await;
        server.abort();
    }

    #[tokio::test]
    async fn speedtest_disconnect_and_short_handshake() {
        for reply in [&[][..], &[OK][..]] {
            let (mut listener, addr) = listen().await;
            let server = tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                read_exact(&mut *conn, &mut [0; 16]).await.unwrap();
                conn.write_all(reply).await.unwrap();
            });
            let err = run_speedtest(
                &loopback_transport(),
                addr.ip(),
                addr.port(),
                SpeedtestOptions::default(),
            )
            .await
            .unwrap_err();
            assert!(err.contains("响应帧不完整"), "{err}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn speedtest_short_upload_result() {
        let (mut listener, addr) = listen().await;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            read_exact(&mut *conn, &mut [0; 16]).await.unwrap();
            send_status(&mut *conn, OK).await.unwrap();
            serve_transfer(
                &mut *conn,
                Handshake {
                    op: PING,
                    duration_ms: 0,
                    session_id: 1,
                },
            )
            .await
            .unwrap_err();

            drop(conn);

            let (mut conn, _) = listener.accept().await.unwrap();
            read_exact(&mut *conn, &mut [0; 16]).await.unwrap();
            send_status(&mut *conn, OK).await.unwrap();
            assert!(read_bytes(&mut *conn).await.unwrap() > 0);
            conn.write_all(&[0; 15]).await.unwrap();
        });
        let err = run_speedtest(
            &loopback_transport(),
            addr.ip(),
            addr.port(),
            SpeedtestOptions {
                mode: SpeedtestMode::Upload,
                streams: 1,
                duration_secs: 1,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("上行测速结果") && err.contains("响应帧不完整"),
            "{err}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn speedtest_download_rejects_early_eof_after_data() {
        let (mut listener, addr) = listen().await;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut go = [0];
            read_exact(&mut *conn, &mut go).await.unwrap();
            assert_eq!(go, [GO]);
            conn.write_all(&[0; BLOCK_SIZE]).await.unwrap();
        });
        let mut conn = loopback_transport()
            .dial(Endpoint::overlay(addr.ip(), addr.port()))
            .await
            .unwrap();
        let err = transfer(
            &mut *conn,
            Handshake {
                op: DOWNLOAD,
                duration_ms: 1000,
                session_id: 1,
            },
            Instant::now(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("提前结束下行测速"), "{err}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn speedtest_listener_abort_closes_in_flight_connections() {
        let (listener, addr) = listen().await;
        let server = tokio::spawn(serve_speedtest(listener, Arc::new(|_| true)));
        let frame = Handshake {
            op: DOWNLOAD,
            duration_ms: 15000,
            session_id: 1,
        }
        .encode();
        let mut active = raw_handshake(addr, frame, OK).await;
        let mut pending = TcpStream::connect(addr).await.unwrap();
        pending.write_all(&MAGIC[..1]).await.unwrap();
        // 同一个会话继续应答，确认监听仍在处理新连接。
        let _ = raw_handshake(addr, frame, OK).await;
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            timeout(IO_TIMEOUT, active.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let closed = timeout(IO_TIMEOUT, pending.read(&mut [0])).await.unwrap();
        assert!(matches!(closed, Ok(0)) || closed.is_err());
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
