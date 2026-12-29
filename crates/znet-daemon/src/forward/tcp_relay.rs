//! TCP 终结、会话生命周期和双向转发。

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smoltcp::iface::SocketHandle;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use znet_core::{NetResult, Target};
use znet_stack::{TcpEvent, TcpTerminator};
use znet_transport::BoxStreamConn;

use super::line::DirectDiagnostics;
use super::LineRouter;
use crate::conns::{Cancellation, ConnectionId, ConnectionRecord, ConnectionRegistry};

/// TCP 数据面计数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TcpRelayStats {
    /// 成功建立（经线路拨号成功）的连接数。
    pub established: u64,
    pub closed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// 拨号失败被直接断开的连接数。
    pub dial_failures: u64,
    pub dropped_syn_pending_limit: u64,
    pub dropped_syn_conn_limit: u64,
}

#[cfg(test)]
const TCP_QUEUE: usize = 32;
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(120);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(200);
/// Per-relay byte and queue budget.
#[derive(Debug)]
pub struct RelayBudget {
    semaphore: Arc<Semaphore>,
    pub max_bytes: usize,
    pub queue_depth: usize,
    pub reader_buf_bytes: usize,
}

impl RelayBudget {
    pub fn new(max_bytes: usize, queue_depth: usize, reader_buf_bytes: usize) -> Self {
        assert!(max_bytes > 0 && max_bytes <= Semaphore::MAX_PERMITS);
        assert!(queue_depth > 0 && reader_buf_bytes > 0 && reader_buf_bytes <= max_bytes);
        Self {
            semaphore: Arc::new(Semaphore::new(max_bytes)),
            max_bytes,
            queue_depth,
            reader_buf_bytes,
        }
    }
    pub fn desktop_default() -> Self {
        Self::new(64 * 1024 * 1024, 32, 16 * 1024)
    }
    pub fn ios_proxy_only() -> Self {
        Self::new(5 * 1024 * 1024 / 2, 4, 8 * 1024)
    }
    pub fn ios_hybrid() -> Self {
        Self::new(7 * 1024 * 1024 / 4, 4, 8 * 1024)
    }
}

#[derive(Debug)]
struct Chunk {
    data: Vec<u8>,
    // Includes partial writes and the chunk in write_all.
    _budget: OwnedSemaphorePermit,
}

#[derive(Default)]
struct WriterState {
    done: AtomicBool,
    progress: AtomicBool,
}

struct Session {
    id: ConnectionId,
    cancellation: Arc<Cancellation>,
    /// TUN -> 上游。
    upstream_tx: Option<mpsc::Sender<Chunk>>,
    client_fin: bool,
    upstream_fin: bool,
    fin_sent: bool,
    unacked: usize,
    writer: Arc<WriterState>,
    last_activity: Instant,
    /// 上游 -> TUN。
    inbound_rx: mpsc::Receiver<Chunk>,
    /// 已经取到但还没写进 smoltcp 发送窗口的下行数据：(缓冲区, 已写入字节数)。
    ///
    /// smoltcp 的发送窗口只有 64KB，`send_to` 可能只写入一部分；剩下的部分
    /// 必须留到下一次 `drain_inbound` 继续写，否则 TLS/HTTPS 流会被截断。
    pending_inbound: Option<(Chunk, usize)>,
}

impl Session {
    fn writer_done(&self) -> bool {
        self.writer.done.load(Ordering::Acquire)
    }

    fn expired(&mut self, now: Instant) -> bool {
        if !(self.client_fin || self.upstream_fin) {
            return false;
        }
        if self.writer.progress.swap(false, Ordering::Relaxed) {
            self.last_activity = now;
        }
        now.duration_since(self.last_activity) >= HALF_CLOSE_IDLE
    }
}

/// TCP 侧数据面：`TcpTerminator` + 线路拨号 + 双向转发。
pub struct TcpRelay {
    diagnostics: Option<(crate::diagnostics::Observer, Arc<str>, bool)>,
    terminator: TcpTerminator,
    budget: Arc<RelayBudget>,
    router: Arc<LineRouter>,
    registry: Arc<ConnectionRegistry>,
    scene: Option<String>,
    line: Option<String>,
    /// 可选：按「反查域名 + 目标 IP + 进程」实时选场景 / 线路。
    ///
    /// 接上它之后，每条连接独立命中场景，不再受 `with_scene` 的粗粒度设置影响。
    scene_router: Option<Arc<crate::pipeline::SceneRouter>>,
    process_lookup_timeout: Duration,
    sessions: HashMap<SocketHandle, Session>,
    // TIME-WAIT frees the handle before the last upstream write necessarily completes.
    finishing: Vec<Session>,
    scan: Vec<SocketHandle>,
    reservations: std::collections::VecDeque<OwnedSemaphorePermit>,
    stats: TcpRelayStats,
    last_syn_limit_warn: Option<(Instant, znet_stack::tcp::TerminatorStats)>,
    established: Arc<AtomicU64>,
    dial_failures: Arc<AtomicU64>,
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        for session in self.sessions.values().chain(&self.finishing) {
            session.cancellation.cancel();
            self.registry.remove(session.id);
        }
    }
}

impl TcpRelay {
    /// 构造。
    pub fn new(router: Arc<LineRouter>, registry: Arc<ConnectionRegistry>) -> Self {
        Self {
            diagnostics: None,
            terminator: TcpTerminator::new(),
            budget: Arc::new(RelayBudget::desktop_default()),
            router,
            registry,
            scene: None,
            line: None,
            scene_router: None,
            process_lookup_timeout: Duration::from_secs(10),
            sessions: HashMap::new(),
            finishing: Vec::new(),
            scan: Vec::new(),
            reservations: Default::default(),
            stats: TcpRelayStats::default(),
            last_syn_limit_warn: None,
            established: Arc::new(AtomicU64::new(0)),
            dial_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_budget(mut self, budget: Arc<RelayBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// 接上场景路由：新连接按反查域名 / 目标 IP / 进程实时命中规则组。
    pub fn with_scene_router(mut self, router: Arc<crate::pipeline::SceneRouter>) -> Self {
        self.scene_router = Some(router);
        self
    }

    /// 原地热更新选路：只换 router 与 scene_router。
    ///
    /// `reload` 时**不能**重建整个 `TcpRelay`——那会丢掉 `TcpTerminator` 的
    /// smoltcp 状态与所有存量会话，等于把已经建立的连接全部掐断。这里只替换
    /// 选路用的两个 `Arc`，进行中的会话继续用它们建立时的 `Line` 转发。
    pub fn update_routing(
        &mut self,
        router: Arc<LineRouter>,
        scene_router: Arc<crate::pipeline::SceneRouter>,
    ) {
        self.router = router;
        self.scene_router = Some(scene_router);
    }

    /// 指定终结器占位本机地址。
    ///
    /// 默认占位地址是 `198.18.0.1`（fake-ip 池首地址）；测试里若目标恰好是
    /// 该地址会被 smoltcp 当作本机地址，需显式换成一个普通私网地址。
    pub fn with_local(mut self, local: Ipv4Addr) -> Self {
        self.terminator = TcpTerminator::with_local(local);
        self.last_syn_limit_warn = None;
        self
    }

    /// 指定所有新连接命中的场景（由规则引擎在 Wave 2 后续接入）。
    pub fn with_scene(mut self, scene: impl Into<String>) -> Self {
        self.scene = Some(scene.into());
        self
    }

    /// 指定走哪条线路；`None` 走 router 的默认线路。
    pub fn with_line(mut self, line: impl Into<String>) -> Self {
        self.line = Some(line.into());
        self
    }

    /// 计数快照。
    pub fn stats(&self) -> TcpRelayStats {
        let drops = self.terminator.stats();
        TcpRelayStats {
            dropped_syn_pending_limit: drops.dropped_syn_pending_limit,
            dropped_syn_conn_limit: drops.dropped_syn_conn_limit,
            established: self.established.load(Ordering::Relaxed),
            dial_failures: self.dial_failures.load(Ordering::Relaxed),
            ..self.stats
        }
    }

    /// 当前活跃连接数。
    pub fn active(&self) -> usize {
        self.sessions.len() + self.finishing.len()
    }

    /// 正在握手的监听数（诊断用）。
    pub fn pending(&self) -> usize {
        self.terminator.pending_count()
    }

    /// 已建立的四元组（诊断）。
    pub fn established_tuples(&self) -> Vec<znet_stack::FourTuple> {
        self.terminator.established_tuples()
    }

    /// 一批 TUN 报文共用一次 pump。
    pub fn feed(&mut self, packet: Vec<u8>) {
        self.terminator.feed(packet);
    }

    /// 喂入一个 TUN 侧 IP 报文，返回需要写回 TUN 的报文。
    ///
    /// 一次调用内完成：喂包 -> 轮询终结器 -> 处理事件（建连 / 上行 / 关闭）
    /// -> 收下行的上游数据 -> 取出待回写报文。
    pub async fn on_packet(&mut self, packet: Vec<u8>, now_millis: i64) -> NetResult<Vec<Vec<u8>>> {
        self.terminator.feed(packet);
        self.pump(now_millis).await
    }

    /// 只推进时间（没有新报文时也需要，用来让握手 / 重传前进）。
    pub async fn pump(&mut self, now_millis: i64) -> NetResult<Vec<Vec<u8>>> {
        self.warn_syn_limits();
        let sessions = &self.sessions;
        let now = Instant::now();
        let reservations = &mut self.reservations;
        let budget = &self.budget;
        let events = self.terminator.poll_with_budget(now_millis, |handle, len| {
            if let Some(session) = sessions.get(&handle) {
                if session
                    .upstream_tx
                    .as_ref()
                    .is_none_or(|tx| tx.capacity() == 0 || tx.is_closed())
                {
                    return false;
                }
            }
            let Ok(permit) = budget.semaphore.clone().try_acquire_many_owned(len as u32) else {
                return false;
            };
            reservations.push_back(permit);
            true
        });
        for event in events {
            match event {
                TcpEvent::Established { handle, tuple } => {
                    self.establish(handle, tuple);
                }
                TcpEvent::Data { handle, data } => {
                    let len = data.len();
                    let chunk = Chunk {
                        data,
                        _budget: self.reservations.pop_front().expect("reserved TCP bytes"),
                    };
                    debug_assert_eq!(chunk._budget.num_permits(), len);
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        // Only one sender and one reserved chunk per handle per poll.
                        if session
                            .upstream_tx
                            .as_ref()
                            .is_some_and(|tx| tx.try_send(chunk).is_ok())
                        {
                            self.stats.bytes_up += len as u64;
                            session.last_activity = now;
                        } else {
                            self.teardown(handle);
                        }
                    }
                }
                TcpEvent::ReadClosed { handle } => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.client_fin = true;
                        session.upstream_tx.take();
                        session.last_activity = now;
                    }
                }
                TcpEvent::Closed { handle } => {
                    if let Some(session) = self.sessions.remove(&handle) {
                        if session.client_fin && session.upstream_fin && !session.writer_done() {
                            self.finishing.push(session);
                        } else {
                            self.finish(session);
                        }
                    }
                }
            }
        }
        debug_assert!(self.reservations.is_empty());
        if self.drain_inbound(now) {
            self.terminator.poll_egress();
        }
        Ok(self.terminator.take_outgoing())
    }

    fn warn_syn_limits(&mut self) {
        let drops = self.terminator.stats();
        let previous = match self.last_syn_limit_warn {
            Some((last, _)) if last.elapsed() < Duration::from_secs(5) => return,
            Some((_, previous)) => previous,
            None => Default::default(),
        };
        let pending = drops.dropped_syn_pending_limit - previous.dropped_syn_pending_limit;
        let connections = drops.dropped_syn_conn_limit - previous.dropped_syn_conn_limit;
        if pending == 0 && connections == 0 {
            return;
        }

        crate::logging::warn(
            "tcp",
            format!("TCP SYNs dropped at capacity (pending limit +{pending}, connection limit +{connections})"),
        );
        self.last_syn_limit_warn = Some((Instant::now(), drops));
    }

    pub fn set_diagnostics(
        &mut self,
        observer: crate::diagnostics::Observer,
        physical: Arc<str>,
        fake_ip_enabled: bool,
    ) {
        self.diagnostics = Some((observer, physical, fake_ip_enabled));
    }

    /// 登记连接并异步拨号，避免阻塞 TUN 报文循环。
    fn establish(&mut self, handle: SocketHandle, tuple: znet_stack::FourTuple) {
        let (upstream_tx, upstream_rx) = mpsc::channel(self.budget.queue_depth);
        let (inbound_tx, inbound_rx) = mpsc::channel(self.budget.queue_depth);
        let writer = Arc::new(WriterState::default());
        let (id, cancellation) = if self.scene_router.is_some() {
            self.registry.register_pending(tuple.server.to_string())
        } else {
            let mut rec = ConnectionRecord::new(tuple.server.to_string())
                .with_protocol("tcp")
                .with_dst_ip(tuple.server.ip().to_string());
            if let Some(sc) = self.scene.clone() {
                rec = rec.with_scene(sc);
            }
            if let Some(ob) = self
                .line
                .clone()
                .or_else(|| self.router.requested_name(None).ok())
            {
                rec = rec.with_outbound(ob);
            }
            self.registry.register(rec)
        };
        self.sessions.insert(
            handle,
            Session {
                id,
                cancellation: Arc::clone(&cancellation),
                upstream_tx: Some(upstream_tx),
                client_fin: false,
                upstream_fin: false,
                fin_sent: false,
                unacked: 0,
                writer: writer.clone(),
                last_activity: Instant::now(),
                inbound_rx,
                pending_inbound: None,
            },
        );

        let router = Arc::clone(&self.router);
        let registry = Arc::clone(&self.registry);
        let scene_router = self.scene_router.clone();
        let process_lookup_timeout = self.process_lookup_timeout;
        let diagnostics = self.diagnostics.clone();
        let mut scene = self.scene.clone();
        let mut line = self.line.clone();
        let established = Arc::clone(&self.established);
        let dial_failures = Arc::clone(&self.dial_failures);
        let budget = Arc::clone(&self.budget);
        tokio::spawn(async move {
            // No writer was started. Publish failure before waking the pump.
            let fail_dial = |upstream_rx, inbound_tx| {
                drop(upstream_rx);
                drop(inbound_tx);
                writer.done.store(true, Ordering::Release);
                dial_failures.fetch_add(1, Ordering::Relaxed);
            };
            let mut route_target = Target::Ip(tuple.server);
            if let Some(scene_router) = scene_router {
                if znet_stack::dns::is_allocatable_fake_ip(tuple.server.ip()) {
                    let observer = diagnostics
                        .as_ref()
                        .and_then(|(observer, _, enabled)| enabled.then_some(observer));
                    // 进程查询期间映射可能被淘汰，选路和拨号必须使用同一个域名。
                    let Some(target) = scene_router
                        .lookup_tcp_fake_ip(tuple.client, tuple.server, observer)
                        .and_then(|host| Target::domain(host, tuple.server.port()).ok())
                    else {
                        crate::logging::debug(
                            "tcp",
                            format!("missing or invalid Fake-IP mapping for {}", tuple.server),
                        );
                        fail_dial(upstream_rx, inbound_tx);
                        return;
                    };
                    route_target = target;
                }
                let route = match scene_router.decide_without_process(&route_target, tuple.server) {
                    Some(route) => route,
                    None => tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return,
                        route = scene_router.decide_with_process_timeout(
                            &route_target,
                            tuple.client,
                            tuple.server,
                            znet_platform::SocketProto::Tcp,
                            Some(process_lookup_timeout),
                        ) => route,
                    },
                };
                let mut record = ConnectionRecord::new(route_target.to_string())
                    .with_protocol("tcp")
                    .with_dst_ip(tuple.server.ip().to_string());
                if let Target::Domain { host, .. } = &route_target {
                    record = record.with_domain(host);
                }
                if let Some(route) = route {
                    scene = route.scene.or(scene);
                    if let Some(proc_name) = route.process {
                        record = record.with_process(proc_name);
                    }
                    if let Some(rule) = route.rule {
                        record = record.with_rule(rule);
                    }
                    line = Some(route.outbound);
                }
                if let Some(sc) = scene {
                    record = record.with_scene(sc);
                }
                if let Some(ob) = line.clone().or_else(|| router.requested_name(None).ok()) {
                    record = record.with_outbound(ob);
                }
                if !registry.finish_routing(id, record) {
                    return;
                }
            }

            let dial_started = Instant::now();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let diagnostics = diagnostics.map(|(observer, physical, _)| DirectDiagnostics {
                observer,
                physical,
                deadline,
            });
            let dial = tokio::time::timeout_at(
                deadline,
                router.dial_observed(line.as_deref(), &route_target, diagnostics.as_ref()),
            );
            let requested_line = line.clone();
            let target_display = route_target.to_string();
            let result = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return,
                result = dial => result,
            };
            match result {
                Ok(Ok((line_name, member, conn))) => {
                    let interface = router.path_description(
                        &member,
                        diagnostics.as_ref().map(|d| d.physical.as_ref()),
                    );
                    registry.record_path(id, member, interface);
                    let dial_ms = dial_started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    registry.set_dial_latency(id, dial_ms);
                    if let Some(metrics) = registry.metrics() {
                        metrics.record_dial_result(
                            &line_name,
                            true,
                            Some(dial_ms),
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    let metric_handle = registry.metric_handle(id);
                    crate::logging::debug(
                        "tcp",
                        format!("connected {target_display} via {line_name}"),
                    );
                    if let Some((read_half, write_half)) = split(conn) {
                        if cancellation.is_cancelled() {
                            return;
                        }
                        spawn_writer(
                            write_half,
                            upstream_rx,
                            writer,
                            Arc::clone(&cancellation),
                            metric_handle.clone(),
                        );
                        spawn_reader(read_half, inbound_tx, cancellation, metric_handle, budget);
                        established.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    crate::logging::warn(
                        "tcp",
                        format!("split stream failed for {target_display} via {line_name}"),
                    );
                }
                Ok(Err(err)) => {
                    if let Some(metrics) = registry.metrics() {
                        let ob_name = requested_line
                            .as_deref()
                            .or_else(|| router.requested_name(None).ok().as_deref().map(|_| ""))
                            .unwrap_or("default");
                        let fallback = router.requested_name(None).ok();
                        let name = requested_line
                            .as_deref()
                            .or(fallback.as_deref())
                            .unwrap_or(ob_name);
                        metrics.record_dial_result(
                            name,
                            false,
                            None,
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    crate::logging::warn(
                        "tcp",
                        format!(
                            "dial {target_display} via {} failed: {err}",
                            requested_line.as_deref().unwrap_or("default")
                        ),
                    );
                }
                Err(_) => {
                    if let Some(metrics) = registry.metrics() {
                        let fallback = router.requested_name(None).ok();
                        let name = requested_line
                            .as_deref()
                            .or(fallback.as_deref())
                            .unwrap_or("default");
                        metrics.record_dial_result(
                            name,
                            false,
                            None,
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    crate::logging::warn(
                        "tcp",
                        format!(
                            "dial {target_display} via {} timed out (10s)",
                            requested_line.as_deref().unwrap_or("default")
                        ),
                    );
                }
            }
            fail_dial(upstream_rx, inbound_tx);
        });
    }

    /// 回收一条连接。
    fn teardown(&mut self, handle: SocketHandle) {
        self.terminator.abort(handle);
        self.remove_session(handle);
    }

    fn remove_session(&mut self, handle: SocketHandle) {
        if let Some(session) = self.sessions.remove(&handle) {
            self.finish(session);
        }
    }

    fn finish(&mut self, session: Session) {
        session.cancellation.cancel();
        self.registry.remove(session.id);
        self.stats.closed += 1;
    }

    /// 返回是否需要在本轮发送下行数据或 FIN。
    fn drain_inbound(&mut self, now: Instant) -> bool {
        let mut dirty = false;
        for i in (0..self.finishing.len()).rev() {
            let session = &mut self.finishing[i];
            if session.cancellation.is_cancelled() || session.writer_done() || session.expired(now)
            {
                let session = self.finishing.swap_remove(i);
                self.finish(session);
            }
        }
        self.scan.clear();
        self.scan.extend(self.sessions.keys().copied());
        while let Some(handle) = self.scan.pop() {
            let Some(session) = self.sessions.get_mut(&handle) else {
                continue;
            };
            if session.cancellation.is_cancelled() {
                self.teardown(handle);
                continue;
            }
            if session
                .upstream_tx
                .as_ref()
                .is_some_and(mpsc::Sender::is_closed)
            {
                // A failed dial never started a writer. Signal failure to the client.
                if session.inbound_rx.is_closed() {
                    self.terminator.close(handle);
                    self.terminator.poll_egress();
                }
                self.teardown(handle);
                continue;
            }
            // EOF can arrive with queued data and a zero client window. Start
            // the idle timer immediately but defer FIN until every byte is queued.
            if !session.upstream_fin && session.inbound_rx.is_closed() {
                session.upstream_fin = true;
                session.last_activity = now;
            }
            while !session.fin_sent {
                let (chunk, offset) = match session.pending_inbound.take() {
                    Some(pending) => pending,
                    None => match session.inbound_rx.try_recv() {
                        Ok(chunk) => (chunk, 0),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            session.upstream_fin = true;
                            session.fin_sent = true;
                            session.last_activity = now;
                            self.terminator.close(handle);
                            dirty = true;
                            break;
                        }
                    },
                };
                let n = self.terminator.send_to(handle, &chunk.data[offset..]);
                if n > 0 {
                    self.stats.bytes_down += n as u64;
                    session.last_activity = now;
                    dirty = true;
                }
                if offset + n < chunk.data.len() {
                    session.pending_inbound = Some((chunk, offset + n));
                    break;
                }
            }
            if session.client_fin || session.upstream_fin {
                // ACKs are progress too, especially after the last downstream write.
                let queued = self.terminator.send_queue(handle);
                if queued < session.unacked {
                    session.last_activity = now;
                }
                session.unacked = queued;
            }
            if session.expired(now) {
                self.teardown(handle);
            }
        }
        dirty
    }
}

/// 把一条连接拆成读 / 写两半。
///
/// 只接受 `split_conn`：TCP 隧道必须双向并发，`read` / `write_all` 都借
/// `&mut self`，没有拆分就无法同时流动。`split_conn` 会消耗连接，因此不能
/// 「先试一个再试另一个」；`OsTransport` / `OverlayTransport` / `MockTransport`
/// 都实现了它，缺失时按拨号失败处理并如实计数。
fn split(conn: BoxStreamConn) -> Option<(BoxStreamConn, BoxStreamConn)> {
    conn.split_conn()
}

fn spawn_writer(
    mut write_half: BoxStreamConn,
    mut rx: mpsc::Receiver<Chunk>,
    writer: Arc<WriterState>,
    cancellation: Arc<Cancellation>,
    metric_handle: Option<crate::metrics::MetricHandle>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                chunk = rx.recv() => match chunk {
                    Some(chunk) => chunk,
                    None => break,
                },
            };
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                result = tokio::time::timeout(WRITE_TIMEOUT, write_half.write_all(&chunk.data)) => {
                    if !matches!(result, Ok(Ok(()))) {
                        cancellation.cancel();
                        break;
                    }
                }
            }
            writer.progress.store(true, Ordering::Relaxed);
            if let Some(handle) = &metric_handle {
                handle.add_up(chunk.data.len() as u64);
            }
        }
        drop(rx);
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, write_half.shutdown()).await;
        writer.done.store(true, Ordering::Release);
    })
}

fn spawn_reader(
    mut read_half: BoxStreamConn,
    tx: mpsc::Sender<Chunk>,
    cancellation: Arc<Cancellation>,
    metric_handle: Option<crate::metrics::MetricHandle>,
    budget: Arc<RelayBudget>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _reader_budget = tokio::select! {
            _ = cancellation.cancelled() => return,
            permit = budget.semaphore.clone().acquire_many_owned(budget.reader_buf_bytes as u32) => permit.expect("TCP budget closed"),
        };
        let mut buf = vec![0u8; budget.reader_buf_bytes];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                read = read_half.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            if let Some(handle) = &metric_handle {
                handle.add_down(n as u64);
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                sent = async {
                    let permit = budget.semaphore.clone().acquire_many_owned(n as u32).await.expect("TCP budget closed");
                    tx.send(Chunk { data: buf[..n].to_vec(), _budget: permit }).await
                } => if sent.is_err() { break; }
            }
        }
        drop(tx);
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, read_half.shutdown()).await;
    })
}

#[cfg(test)]
mod tests;
