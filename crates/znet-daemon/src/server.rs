//! 本地控制 API 服务端。
//!
//! Unix 使用 Unix Domain Socket；Windows 使用回环 TCP。TCP 地址只允许回环接口，
//! 避免控制命令暴露到网络上。
//!
//! 协议是一问一答的 JSON Lines：客户端写一行请求、服务端回一行响应，
//! 同一连接可连续发多条（`znet-cli bench` 就靠这个测 RTT）。
//!
//! 连接处理**逐条容错**：单条畸形请求只回一个 `ok=false`，不影响后续请求，
//! 也不会让 daemon 退出——控制面可用性优先于严格性。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinSet;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;

use crate::api::{self, Response};
use crate::state::DaemonState;

const MAX_CONNECTIONS: usize = 16;
const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
static COMMANDS: Semaphore = Semaphore::const_new(4);
const BUFFER_BLOCK: usize = 64 * 1024;
static TCP_BUFFER_BUDGET: Semaphore = Semaphore::const_new(64 * 1024 * 1024 / BUFFER_BLOCK);

/// 额度与请求缓冲同寿命，读取超时、解析失败、取消和正常返回都会释放。
#[derive(Debug)]
struct RequestLine<'a> {
    text: String,
    _permit: Option<SemaphorePermit<'a>>,
}

impl std::ops::Deref for RequestLine<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

async fn read_request<'a>(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    max_bytes: usize,
    budget: Option<&'a Semaphore>,
) -> std::io::Result<Option<RequestLine<'a>>> {
    let mut line = Vec::new();
    let mut permit: Option<SemaphorePermit<'a>> = None;
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(std::io::ErrorKind::UnexpectedEof.into())
            };
        }
        let newline = bytes.iter().position(|&byte| byte == b'\n');
        let take = newline.map_or(bytes.len(), |index| index + 1);
        if take > max_bytes - line.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control request too large",
            ));
        }
        if let Some(pool) = budget {
            let needed = line.len() + take;
            if needed > line.capacity() {
                // 先申请容量再分配。额度用尽时拒绝本次读取，避免多个半包互相等待。
                let capacity = needed.next_power_of_two().max(BUFFER_BLOCK).min(max_bytes);
                let blocks = capacity.div_ceil(BUFFER_BLOCK);
                let held = permit.as_ref().map_or(0, SemaphorePermit::num_permits);
                let extra = pool
                    .try_acquire_many((blocks - held) as u32)
                    .map_err(|_| std::io::Error::other("TCP control buffer budget exhausted"))?;
                if let Some(permit) = &mut permit {
                    permit.merge(extra);
                } else {
                    permit = Some(extra);
                }
                line.reserve_exact(capacity - line.len());
            }
        }
        line.extend_from_slice(&bytes[..take]);
        reader.consume(take);
        if newline.is_some() {
            let text = String::from_utf8(line).map_err(|err| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, err.utf8_error())
            })?;
            return Ok(Some(RequestLine {
                text,
                _permit: permit,
            }));
        }
    }
}

async fn write_line(writer: &mut (impl AsyncWrite + Unpin), line: &str) -> std::io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, async {
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await
    })
    .await?
}

/// Parse a control endpoint. TCP is restricted to local loopback.
pub fn tcp_endpoint(path: &Path) -> std::io::Result<Option<SocketAddr>> {
    let Some(text) = path.to_str() else {
        return Ok(None);
    };
    let Some(addr) = text.strip_prefix("tcp://") else {
        return Ok(None);
    };
    let addr: SocketAddr = addr.parse().map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid TCP control address: {err}"),
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP control address must be loopback",
        ));
    }
    Ok(Some(addr))
}

#[cfg(unix)]
fn root_socket_parent(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let canonical = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let path = std::path::absolute(path)?;
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(error);
            };
            let directory = root_socket_parent(parent)?.join(name);
            match std::fs::create_dir(&directory) {
                Ok(()) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Verify the entry below, including whether it is a symlink.
                    directory
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    for ancestor in canonical.ancestors() {
        let metadata = std::fs::symlink_metadata(ancestor)?;
        let mode = metadata.mode();
        // macOS ships /var/run writable by its system daemon group.
        let macos_run = cfg!(target_os = "macos")
            && ancestor == Path::new("/private/var/run")
            && mode & 0o002 == 0;
        if !metadata.is_dir()
            || metadata.uid() != 0
            || (!macos_run && mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("untrusted control socket directory: {}", ancestor.display()),
            ));
        }
    }
    Ok(canonical)
}

#[derive(Clone)]
pub struct ControlServer {
    path: PathBuf,
    #[cfg(unix)]
    authorized_uid: Option<u32>,
    token: Option<Arc<str>>,
}

impl ControlServer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            #[cfg(unix)]
            authorized_uid: None,
            token: None,
        }
    }
    #[cfg(unix)]
    pub fn authorized_uid(mut self, uid: u32) -> Self {
        self.authorized_uid = Some(uid);
        self
    }

    pub fn tcp_token(mut self, token: String) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn bind_unix(&self) -> std::io::Result<LockedListener> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = if nix::unistd::geteuid().is_root() {
            let parent = root_socket_parent(parent)?;
            let name = self.path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "missing control socket name",
                )
            })?;
            parent.join(name)
        } else {
            std::fs::create_dir_all(parent)?;
            self.path.clone()
        };
        // Serialize stale-socket recovery, including concurrent process starts.
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock = exclusive_file_lock(Path::new(&lock_path))?;
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                let metadata = std::fs::symlink_metadata(&path)?;
                if !metadata.file_type().is_socket()
                    || (metadata.uid() != nix::unistd::geteuid().as_raw()
                        && Some(metadata.uid()) != self.authorized_uid)
                {
                    return Err(err);
                }
                match std::os::unix::net::UnixStream::connect(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(&path)?;
                        UnixListener::bind(&path)?
                    }
                    _ => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };
        let restrict = || -> std::io::Result<()> {
            use nix::fcntl::{AtFlags, AT_FDCWD};
            use nix::sys::stat::{fchmodat, FchmodatFlags, Mode};
            use nix::unistd::{fchownat, Uid};
            let follow = if cfg!(target_os = "macos") {
                FchmodatFlags::NoFollowSymlink
            } else {
                // Privileged Linux binds only beneath root-owned protected directories.
                FchmodatFlags::FollowSymlink
            };
            fchmodat(AT_FDCWD, &path, Mode::S_IRUSR | Mode::S_IWUSR, follow)?;
            if let Some(uid) = self.authorized_uid {
                fchownat(
                    AT_FDCWD,
                    &path,
                    Some(Uid::from_raw(uid)),
                    None,
                    AtFlags::AT_SYMLINK_NOFOLLOW,
                )?;
            }
            Ok(())
        };
        if let Err(error) = restrict() {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        Ok(LockedListener {
            listener,
            _lock: lock,
        })
    }

    pub async fn bind(&self) -> std::io::Result<BoundControlServer> {
        if let Some(addr) = tcp_endpoint(&self.path)? {
            let token = self.token.clone()
                .or_else(|| api::control_token(self.path.to_str().unwrap_or_default()).map(Arc::from))
                .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .ok_or_else(|| std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "TCP control requires a 32-byte hex ZNET_CONTROL_TOKEN or the installed Windows service token",
                ))?;
            return Ok(BoundControlServer::Tcp(
                TcpListener::bind(addr).await?,
                token,
            ));
        }
        #[cfg(unix)]
        {
            Ok(BoundControlServer::Unix(
                self.bind_unix()?,
                self.authorized_uid
                    .unwrap_or_else(|| nix::unistd::geteuid().as_raw()),
            ))
        }
        #[cfg(not(unix))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "use tcp://127.0.0.1:port for the control address",
            ))
        }
    }

    pub async fn run_once(&self, state: Arc<DaemonState>) -> std::io::Result<()> {
        self.bind().await?.accept(state).await?.await
    }

    pub async fn serve(self, state: Arc<DaemonState>) -> std::io::Result<()> {
        self.bind().await?.serve(state).await
    }
}

#[cfg(unix)]
pub struct LockedListener {
    listener: UnixListener,
    _lock: nix::fcntl::Flock<std::fs::File>,
}

/// Keep the inode locked even when an installer unlinks the socket path.
/// Never remove the lock file: another starter may already hold it open.
#[cfg(unix)]
pub fn exclusive_file_lock(lock_path: &Path) -> std::io::Result<nix::fcntl::Flock<std::fs::File>> {
    use nix::fcntl::{Flock, FlockArg};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "untrusted control socket lock",
        ));
    }
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, e)| std::io::Error::from(e))
}

pub enum BoundControlServer {
    Tcp(TcpListener, Arc<str>),
    #[cfg(unix)]
    Unix(LockedListener, u32),
}

impl BoundControlServer {
    async fn accept(
        &self,
        state: Arc<DaemonState>,
    ) -> std::io::Result<znet_transport::BoxFuture<'static, std::io::Result<()>>> {
        match self {
            Self::Tcp(listener, token) => {
                let stream = listener.accept().await?.0;
                Ok(Box::pin(serve_tcp(stream, state, token.clone())))
            }
            #[cfg(unix)]
            Self::Unix(locked, authorized_uid) => {
                let listener = &locked.listener;
                let stream = listener.accept().await?.0;
                let authorized = stream.peer_cred().is_ok_and(|credentials| {
                    credentials.uid() == 0 || credentials.uid() == *authorized_uid
                });
                Ok(Box::pin(async move {
                    if authorized {
                        serve_connection(stream, state).await?;
                    }
                    Ok(())
                }))
            }
        }
    }
    pub async fn serve(self, state: Arc<DaemonState>) -> std::io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut retry_at = tokio::time::Instant::now();
        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                result = async {
                    tokio::time::sleep_until(retry_at).await;
                    self.accept(state.clone()).await
                }, if tasks.len() < MAX_CONNECTIONS => {
                    match result {
                        Ok(conn) => { tasks.spawn(conn); }
                        Err(err) => {
                        crate::logging::warn("control-server", format!("accept failed ({err}); retrying"));
                        retry_at = tokio::time::Instant::now() + Duration::from_millis(100);
                        }
                    }
                }
            }
        }
    }
}

/// Authenticate the exact TCP request against a fresh, single-use challenge.
async fn serve_tcp(
    stream: TcpStream,
    state: Arc<DaemonState>,
    token: Arc<str>,
) -> std::io::Result<()> {
    serve_tcp_with_options(stream, state, token, ControlScope::Local, None).await
}
const MAX_REMOTE_CONNECTIONS: usize = 8;
pub(crate) const REMOTE_REQUEST: usize = 6 * 1024 * 1024;
pub(crate) const REMOTE_RESPONSE: usize = 8 * 1024 * 1024;
static REMOTE_COMMANDS: Semaphore = Semaphore::const_new(2);
static REMOTE_TCP_BUFFER_BUDGET: Semaphore = Semaphore::const_new(16 * 1024 * 1024 / BUFFER_BLOCK);
use api::ControlScope;
use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Instant};

#[derive(Default)]
struct Attempts {
    active: usize,
    failures: u8,
    locked: Option<Instant>,
    recent: std::collections::VecDeque<Instant>,
}
type Table = Arc<Mutex<HashMap<IpAddr, Attempts>>>;
#[path = "mobile_gateway.rs"]
pub mod mobile_gateway;
struct Admission {
    mobile: Option<Arc<crate::config::MobileGatewayConfig>>,
    table: Table,
    ip: IpAddr,
}
impl Admission {
    fn enter(table: &Table, ip: IpAddr, now: Instant) -> Option<Self> {
        let mut map = table.lock().unwrap();
        map.retain(|_, a| {
            a.active > 0
                || a.recent
                    .back()
                    .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(300))
        });
        if map.len() >= 1024 && !map.contains_key(&ip) {
            return None;
        }
        let a = map.entry(ip).or_default();
        if a.active >= 2 || a.locked.is_some_and(|until| now < until) {
            return None;
        }
        if a.locked.take().is_some() {
            a.failures = 0;
        }
        // Keep the last timestamp for idle eviction even after the rate window.
        a.recent
            .retain(|t| now.duration_since(*t) < Duration::from_secs(1));
        if a.recent.len() >= 12 {
            return None;
        }
        a.recent.push_back(now);
        a.active += 1;
        Some(Self {
            mobile: None,
            table: table.clone(),
            ip,
        })
    }
    fn record(&self, reason: Option<&str>) {
        let mut map = self.table.lock().unwrap();
        let a = map.get_mut(&self.ip).unwrap();
        if let Some(reason) = reason {
            a.failures = a.failures.saturating_add(1);
            if a.failures >= 5 {
                a.locked = Some(Instant::now() + Duration::from_secs(60));
            }
            crate::logging::audit(
                "remote",
                format!(
                    "peer={} failure={reason} locked={}",
                    self.ip,
                    a.locked.is_some()
                ),
            );
        } else {
            a.failures = 0;
            a.locked = None;
        }
    }
}
impl Drop for Admission {
    fn drop(&mut self) {
        self.table.lock().unwrap().get_mut(&self.ip).unwrap().active -= 1;
    }
}

pub async fn serve_remote(
    listener: TcpListener,
    state: Arc<DaemonState>,
    token: Arc<str>,
    config: crate::config::RemoteControlConfig,
) -> std::io::Result<()> {
    let table = Table::default();
    let mut tasks = JoinSet::new();
    loop {
        let (stream, addr) = tokio::select! {
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            incoming = listener.accept() => incoming?,
        };
        let ip = addr.ip();
        if tasks.len() >= MAX_REMOTE_CONNECTIONS
            || !state.remote_peer_online(ip)
            || !config.allowed_peers.iter().any(|n| n.contains(&ip))
            || state
                .runtime()
                .is_none_or(|r| r.config().daemon.remote_control != config)
        {
            continue;
        }
        let Some(admission) = Admission::enter(&table, ip, Instant::now()) else {
            continue;
        };
        tasks.spawn(serve_tcp_with_options(
            stream,
            state.clone(),
            token.clone(),
            ControlScope::Remote,
            Some(admission),
        ));
    }
}

async fn serve_tcp_with_options(
    stream: TcpStream,
    state: Arc<DaemonState>,
    token: Arc<str>,
    scope: ControlScope,
    admission: Option<Admission>,
) -> std::io::Result<()> {
    let remote = scope == ControlScope::Remote;
    let (read, write, max, budget, commands) = if remote {
        (
            READ_TIMEOUT,
            Duration::from_secs(45),
            REMOTE_REQUEST,
            &REMOTE_TCP_BUFFER_BUDGET,
            &REMOTE_COMMANDS,
        )
    } else {
        (
            Duration::from_secs(5),
            WRITE_TIMEOUT,
            MAX_REQUEST_BYTES,
            &TCP_BUFFER_BUDGET,
            &COMMANDS,
        )
    };
    let sync_peer = admission
        .as_ref()
        .filter(|a| remote && a.mobile.is_none())
        .and_then(|a| state.sync_ticket(a.ip).map(|id| (a.ip, id)));
    let (reader, mut writer) = stream.into_split();
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
    let challenge = hex::encode(nonce);
    let hello = api::sign_control_line(&token, "challenge:", &challenge, &challenge);
    tokio::time::timeout(write, writer.write_all(hello.as_bytes())).await??;
    let mut reader = BufReader::new(reader);
    let line = match tokio::time::timeout(read, read_request(&mut reader, max, Some(budget))).await
    {
        Ok(Ok(line)) => line,
        err => {
            if let Some(a) = &admission {
                a.record(Some(if err.is_err() {
                    "timeout"
                } else {
                    "invalid_frame"
                }))
            }
            return err.map_err(std::io::Error::from)?.map(|_| ());
        }
    };
    let verified = line.as_deref().and_then(|s| {
        api::verify_control_line(
            &token,
            "request:",
            &challenge,
            s.trim_end_matches(['\r', '\n']),
        )
    });
    if let Some(a) = &admission {
        a.record(if verified.is_some() {
            None
        } else if line.is_none() {
            Some("challenge_disconnect")
        } else {
            Some("hmac")
        });
        if let Some(config) = &a.mobile {
            if !mobile_gateway::current(&state, config)
                || !mobile_gateway::MobileGatewayAuth(config).management(a.ip)
            {
                return Ok(());
            }
            if let Some(target) = verified.and_then(mobile_gateway::forward_target) {
                return mobile_gateway::relay(
                    config,
                    a.ip,
                    target,
                    &state,
                    &mut reader,
                    &mut writer,
                )
                .await;
            }
        } else if !state.remote_peer_online(a.ip) || !state.remote_control_running() {
            return Ok(());
        }
    }
    let mut response_challenge = challenge.clone();
    let response = if let Some(request) = verified {
        let pull = if remote && request.len() < 256 {
            match api::decode_request(request) {
                Ok(api::Request::SyncPull { version }) => Some(version),
                _ => None,
            }
        } else {
            None
        };
        if let Some(version) = pull {
            if version != 2 {
                Response::err("sync_version_unsupported")
            } else if let Some((ip, ticket)) = sync_peer {
                let Ok(_permit) = commands.try_acquire() else {
                    return Ok(());
                };
                let Some(confirm) = sync_confirm(&token, &mut reader, &mut writer).await? else {
                    return Ok(());
                };
                response_challenge = confirm;
                let state = state.clone();
                match tokio::task::spawn_blocking(move || state.consume_sync(ip, &ticket)).await {
                    Ok(Ok(bundle)) => Response::ok(bundle),
                    _ => Response::err("sync_expired_or_changed"),
                }
            } else {
                Response::err("sync_not_granted")
            }
        } else {
            let Some(response) = dispatch(&state, request, &mut reader, commands, scope).await
            else {
                return Ok(());
            };
            response
        }
    } else {
        Response::err("control authentication failed")
    };
    let mut encoded = if remote {
        encode_remote(&response)?
    } else {
        api::encode_response(&response).map_err(std::io::Error::other)?
    };
    if verified.is_some() {
        encoded = api::sign_control_line(&token, "response:", &response_challenge, &encoded)
    }
    tokio::time::timeout(write, writer.write_all(encoded.as_bytes())).await?
}
// The existing mobile relay carries precisely one challenge/request/response.
// A fresh second challenge on this very same stream cannot cross that relay.
// No data is sent in either challenge. Never fall back to a single exchange.
async fn sync_confirm(
    token: &str,
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<Option<String>> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    let challenge = hex::encode(bytes);
    let frame = api::sign_control_line(token, "challenge:", &challenge, &challenge);
    tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(frame.as_bytes())).await??;
    let Some(proof) =
        tokio::time::timeout(Duration::from_secs(5), read_request(reader, 256, None)).await??
    else {
        return Ok(None);
    };
    Ok((api::verify_control_line(
        token,
        "request:",
        &challenge,
        proof.trim_end_matches(['\r', '\n']),
    ) == Some(crate::sync::CONFIRM))
    .then_some(challenge))
}

fn encode_remote(response: &Response) -> std::io::Result<String> {
    // Reserve 64 hex digits, one space and the line terminator.
    struct Limited(Vec<u8>);
    impl std::io::Write for Limited {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > REMOTE_RESPONSE - 66 - self.0.len() {
                return Err(std::io::Error::other("response too large"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Limited(Vec::new());
    if serde_json::to_writer(&mut out, response).is_err() {
        return api::encode_response(&Response::err("response too large"))
            .map_err(std::io::Error::other);
    }
    out.0.push(b'\n');
    String::from_utf8(out.0).map_err(std::io::Error::other)
}
fn decode_scoped(scope: ControlScope, line: &str) -> znet_core::NetResult<api::Request> {
    let mut request = api::decode_request(line)?;
    // The local subscription model defaults to importing rules. Only omission
    // defaults to false on the wire for remote callers. Explicit true is denied.
    if scope == ControlScope::Remote {
        if let api::Request::SubscriptionUpsert { subscription, .. } = &mut request {
            if subscription.import_rules
                && serde_json::from_str::<serde_json::Value>(line)
                    .is_ok_and(|v| v["subscription"].get("import_rules").is_none())
            {
                subscription.import_rules = false;
            }
        }
    }
    Ok(request)
}

async fn dispatch(
    state: &Arc<DaemonState>,
    line: &str,
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    commands: &Semaphore,
    scope: ControlScope,
) -> Option<Response> {
    let request = match decode_scoped(scope, line) {
        Ok(request) => request,
        Err(err) => return Some(Response::err(err.to_string())),
    };
    if !api::authorize(scope, &request, state) {
        crate::logging::audit(
            "remote",
            format!("denied {:?}", std::mem::discriminant(&request)),
        );
        return Some(Response::err(
            if matches!(request, api::Request::UpdateApply) {
                "update apply requires Linux"
            } else {
                "remote_denied"
            },
        ));
    }
    if matches!(request, api::Request::NetSpeedtest { .. }) {
        let speedtest = api::dispatch_speedtest(Arc::clone(state), request);
        tokio::pin!(speedtest);
        return tokio::select! {
            biased;
            incoming = reader.fill_buf() => match incoming {
                // Keep the next request buffered for read_request.
                Ok(bytes) if !bytes.is_empty() => Some(speedtest.await),
                _ => None,
            },
            response = &mut speedtest => Some(response),
        };
    }
    let _permit = commands
        .acquire()
        .await
        .expect("command semaphore stays open");
    Some(api::scoped(Arc::clone(state), request, scope).await)
}

/// Serve JSON Lines on a peer-authenticated Unix connection.
pub async fn serve_connection<S>(stream: S, state: Arc<DaemonState>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    while let Some(line) = tokio::time::timeout(
        READ_TIMEOUT,
        read_request(&mut reader, MAX_REQUEST_BYTES, None),
    )
    .await??
    {
        if line.trim().is_empty() {
            continue;
        }
        let Some(response) =
            dispatch(&state, &line, &mut reader, &COMMANDS, ControlScope::Local).await
        else {
            break;
        };
        let encoded = api::encode_response(&response).map_err(std::io::Error::other)?;
        write_line(&mut writer, &encoded).await?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use znet_core::{Endpoint, NetResult, DEFAULT_SPEEDTEST_PORT};
    use znet_transport::{
        BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, MockTransport, Transport,
    };

    const SPEEDTEST: &str = "{\"cmd\":\"net-speedtest\",\"target\":\"remote\",\"mode\":\"ping\"}\n";

    struct MockOverlay(MockTransport);

    impl Transport for MockOverlay {
        fn name(&self) -> &str {
            "mock-overlay"
        }

        fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
            assert!(dst.is_overlay());
            self.0.dial_addr((dst.ip(), dst.port()).into())
        }

        fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
            self.0.listen(local)
        }

        fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
            self.0.bind_udp(local)
        }
    }

    async fn speedtest_state(
        route: znet_overlay::MeshRoute,
    ) -> (Arc<DaemonState>, BoxStreamAcceptor) {
        let state = Arc::new(DaemonState::new());
        let mut peer = znet_overlay::PeerInfo::new(2, "remote");
        let vip = "10.0.0.2".parse().unwrap();
        peer.vip = Some(vip);
        // A connection can be P2P while the selected route is unknown or relayed.
        peer.mesh_route = route;
        peer.next_hop_hostname = Some("non-unique-name".into());
        if let znet_overlay::MeshRoute::Relay(hop) = route {
            peer.next_hop_peer_id = hop;
        }
        peer.tunnel_proto = Some("udp".into());
        state.update_overlay(vec![peer], Some("10.0.0.1/24".parse().unwrap()));
        state.set_overlay_status(true, None);
        let transport = MockTransport::new();
        let listener = transport
            .listen_addr((vip, DEFAULT_SPEEDTEST_PORT).into())
            .await
            .unwrap();
        state.set_overlay_transport(Some(Arc::new(MockOverlay(transport))));
        (state, listener)
    }

    #[tokio::test]
    async fn speedtest_bypasses_full_commands_and_disconnect_releases_lock_and_stream() {
        let (state, mut listener) = speedtest_state(znet_overlay::MeshRoute::Direct).await;
        let commands = Arc::new(Semaphore::new(4));
        let _all_slots = commands.try_acquire_many(4).unwrap();
        let (client, stream) = tokio::io::duplex(256);
        let running = tokio::spawn({
            let state = Arc::clone(&state);
            let commands = Arc::clone(&commands);
            async move {
                dispatch(
                    &state,
                    SPEEDTEST,
                    &mut BufReader::new(stream),
                    &commands,
                    ControlScope::Local,
                )
                .await
            }
        });
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.speedtest_lock().available_permits(), 0);

        let (_other_client, other_stream) = tokio::io::duplex(256);
        let mut other_reader = BufReader::new(other_stream);
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            dispatch(
                &state,
                SPEEDTEST,
                &mut other_reader,
                &commands,
                ControlScope::Local,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            response.error.as_deref(),
            Some("本机已有测速正在进行中，请稍候")
        );
        assert_eq!(commands.available_permits(), 0);

        drop(client);
        assert!(tokio::time::timeout(Duration::from_secs(1), running)
            .await
            .unwrap()
            .unwrap()
            .is_none());
        assert!(state.speedtest_lock().try_acquire_owned().is_ok());
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut buffer = [0; 64];
            while peer.read(&mut buffer).await.unwrap() != 0 {}
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn speedtest_preserves_pipelined_request_and_reports_topology() {
        let (state, listener) = speedtest_state(znet_overlay::MeshRoute::Direct).await;
        let peer = tokio::spawn(crate::speedtest::serve_speedtest(
            listener,
            Arc::new(|_| true),
        ));
        let (client, stream) = tokio::io::duplex(1024);
        let server = tokio::spawn(serve_connection(stream, state));
        let mut client = BufReader::new(client);
        client
            .write_all(format!("{SPEEDTEST}{{\"cmd\":\"ping\"}}\n").as_bytes())
            .await
            .unwrap();

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let response = api::decode_response(&line).unwrap();
        assert!(response.is_ok(), "{response:?}");
        let data = response.data.unwrap();
        assert_eq!(data["target_vip"], "10.0.0.2");
        assert_eq!(data["hostname"], "remote");
        assert_eq!(data["mode"], "ping");
        assert_eq!(data["topology_snapshot"]["route_cost"], "p2p");
        assert_eq!(data["topology_snapshot"]["tunnel_proto"], "udp");
        assert!(data["rtt"]["avg_ms"].is_number());
        assert!(data.get("upload").is_none());
        assert!(data.get("download").is_none());

        line.clear();
        tokio::time::timeout(Duration::from_secs(1), client.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(api::decode_response(&line).unwrap().is_ok());
        drop(client);
        server.await.unwrap().unwrap();
        peer.abort();
    }

    #[tokio::test]
    async fn speedtest_never_infers_a_route_from_the_connection_kind() {
        use znet_overlay::MeshRoute;
        for route in [
            MeshRoute::Unknown,
            MeshRoute::Relay(None),
            MeshRoute::Relay(Some(3)),
        ] {
            let (state, listener) = speedtest_state(route).await;
            let peer = tokio::spawn(crate::speedtest::serve_speedtest(
                listener,
                Arc::new(|_| true),
            ));
            let (_client, stream) = tokio::io::duplex(1024);
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                dispatch(
                    &state,
                    SPEEDTEST,
                    &mut BufReader::new(stream),
                    &Semaphore::new(4),
                    ControlScope::Local,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            peer.abort();
            assert!(response.is_ok(), "{response:?}");
            let data = response.data.unwrap();
            let snapshot = &data["topology_snapshot"];
            assert_eq!(snapshot["tunnel_proto"], "udp");
            if route == MeshRoute::Unknown {
                assert!(snapshot["route_cost"].is_null());
                assert!(snapshot["next_hop"].is_null());
            } else {
                assert_eq!(snapshot["route_cost"], "relay");
                if route == MeshRoute::Relay(None) {
                    assert!(snapshot["next_hop"].is_null());
                } else {
                    assert_eq!(snapshot["next_hop"], "3");
                }
            }
        }
    }

    #[tokio::test]
    async fn speedtest_discards_result_when_peer_or_session_changes_during_handshake() {
        for switch_session in [false, true] {
            let (state, listener) = speedtest_state(znet_overlay::MeshRoute::Direct).await;
            let live = Arc::clone(&state);
            let peer = tokio::spawn(crate::speedtest::serve_speedtest(
                listener,
                Arc::new(move |_| {
                    // Keep the name and VIP, varying only the session or the node.
                    if switch_session {
                        live.invalidate_overlay_session();
                    }
                    let mut replacement =
                        znet_overlay::PeerInfo::new(if switch_session { 2 } else { 9 }, "remote")
                            .with_vip("10.0.0.2".parse().unwrap());
                    replacement.mesh_route = znet_overlay::MeshRoute::Direct;
                    live.update_overlay(vec![replacement], Some("10.0.0.1/24".parse().unwrap()));
                    live.set_overlay_status(true, None);
                    true
                }),
            ));
            let (_client, stream) = tokio::io::duplex(1024);
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                dispatch(
                    &state,
                    SPEEDTEST,
                    &mut BufReader::new(stream),
                    &Semaphore::new(4),
                    ControlScope::Local,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            peer.abort();
            assert_eq!(
                response.error.as_deref(),
                Some("测速期间组网设备已变化，请刷新")
            );
            assert!(response.data.is_none());
        }
    }

    use tokio::net::UnixStream;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use crate::api::{encode_request, Request, Response};
    use crate::state::{DaemonState, Phase};

    fn socket_path(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "znet-test-{}-{}-{}.sock",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        path
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_system_socket_parent_is_accepted() {
        assert_eq!(
            root_socket_parent(Path::new("/var/run")).unwrap(),
            Path::new("/private/var/run")
        );
    }

    #[tokio::test]
    async fn socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path("permissions");
        let server = ControlServer::new(&path);
        let listener = server.bind_unix().unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(listener);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn unix_rejects_an_unlisted_peer_before_dispatch() {
        let uid = nix::unistd::geteuid().as_raw();
        if uid == 0 {
            return;
        }
        let path = socket_path("peer");
        let server = ControlServer::new(&path);
        let bound = BoundControlServer::Unix(server.bind_unix().unwrap(), uid.wrapping_add(1));
        let state = state();
        let mut client = UnixStream::connect(&path).await.unwrap();
        let _ = client
            .write_all(encode_request(&Request::Shutdown).unwrap().as_bytes())
            .await;
        bound
            .accept(Arc::clone(&state))
            .await
            .unwrap()
            .await
            .unwrap();
        let mut response = String::new();
        let _ = BufReader::new(client).read_line(&mut response).await;
        assert!(response.is_empty());
        assert_ne!(state.phase(), Phase::Stopping);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn second_bind_preserves_live_listener_and_recovers_stale_socket() {
        let path = socket_path("singleton");
        let server = ControlServer::new(&path);
        let first = server.bind().await.unwrap();
        assert!(server.bind().await.is_err());
        assert!(UnixStream::connect(&path).await.is_ok());
        std::fs::remove_file(&path).unwrap();
        assert!(
            server.bind().await.is_err(),
            "unlinked live socket must remain exclusive"
        );
        drop(first);
        let stale = server.bind().await.unwrap();
        drop(stale);
        assert!(server.bind().await.is_ok());
        std::fs::remove_file(&path).unwrap();
    }

    fn state() -> Arc<DaemonState> {
        let state = DaemonState::new()
            .with_outbounds([znet_core::Outbound::Direct(znet_core::DirectOutbound::new(
                "direct",
            ))])
            .with_scenes([znet_core::SceneRuleGroup::enabled(
                "ai-direct",
                "AI 专线",
                "direct",
            )]);
        state.set_phase(Phase::Running);
        Arc::new(state)
    }

    /// 连上 UDS，发一条请求，读一条响应。
    async fn call(path: &Path, request: &Request) -> Response {
        let stream = UnixStream::connect(path).await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        writer
            .write_all(encode_request(request).unwrap().as_bytes())
            .await
            .unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        api::decode_response(&line).unwrap()
    }

    #[tokio::test]
    async fn serves_status_over_uds() {
        let path = socket_path("status");
        let server = ControlServer::new(path.clone());
        let state = state();

        let server_task = async { server.run_once(Arc::clone(&state)).await };
        let client_task = async {
            let response = call(&path, &Request::Status).await;
            assert!(response.is_ok());
            assert_eq!(response.data.unwrap()["phase"], "running");
        };

        let (served, ()) = tokio::join!(server_task, client_task);
        served.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn multiple_requests_share_one_connection() {
        let path = socket_path("multi");
        let server = ControlServer::new(path.clone());
        let state = state();

        let server_task = async { server.run_once(Arc::clone(&state)).await };
        let client_task = async {
            let stream = UnixStream::connect(&path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            for request in [
                Request::Ping,
                Request::ExitSet {
                    outbound: "direct".into(),
                },
                Request::NetRoutes,
            ] {
                writer
                    .write_all(encode_request(&request).unwrap().as_bytes())
                    .await
                    .unwrap();
                let line = lines.next_line().await.unwrap().unwrap();
                let response = api::decode_response(&line).unwrap();
                assert!(response.is_ok(), "{response:?}");
            }
        };

        let (served, ()) = tokio::join!(server_task, client_task);
        served.unwrap();
        assert_eq!(state.epoch(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn scene_group_commands_over_uds() {
        let path = socket_path("scene-groups");
        let server = ControlServer::new(path.clone());
        let config = crate::config::ZnetConfig::parse(
            r#"
[network]
network_name = "test"
instance_name = "test"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "direct"
type = "direct"
[[scene_groups]]
id = "manual"
name = "Manual"
[[scene_groups.scenes]]
id = "child"
name = "Child"
enabled = true
outbound = "direct"
rules = ["DOMAIN,example.test"]
"#,
        )
        .unwrap();
        let runtime =
            crate::runtime::Runtime::build(config, Arc::new(znet_transport::MockTransport::new()))
                .unwrap();
        let state = Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)));

        let client = async {
            let stream = UnixStream::connect(&path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            for (request, expected) in [
                (
                    Request::SceneGroupList {
                        include_rules: true,
                    },
                    Some(serde_json::json!("DOMAIN,example.test")),
                ),
                (
                    Request::SceneGroupToggle {
                        id: "Manual".into(),
                        enabled: None,
                    },
                    None,
                ),
                (
                    Request::SceneGroupSubToggle {
                        group_id: "manual".into(),
                        scene_id: "child".into(),
                        enabled: None,
                    },
                    None,
                ),
                (Request::Status, Some(serde_json::json!(false))),
            ] {
                writer
                    .write_all(encode_request(&request).unwrap().as_bytes())
                    .await
                    .unwrap();
                let response =
                    api::decode_response(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert!(response.ok, "{response:?}");
                let data = response.data.unwrap();
                match request {
                    Request::SceneGroupList { .. } => {
                        assert_eq!(Some(data[0]["scenes"][0]["rules"][0].clone()), expected)
                    }
                    Request::Status => {
                        let group = &data["scene_groups"][0];
                        assert_eq!(group["enabled"], true);
                        assert_eq!(Some(group["scenes"][0]["enabled"].clone()), expected);
                        assert!(group["scenes"][0]["rules"].is_null());
                    }
                    _ => {}
                }
            }
        };
        let (result, ()) = tokio::join!(server.run_once(Arc::clone(&state)), client);
        result.unwrap();
        assert_eq!(state.epoch(), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn bad_request_gets_error_but_connection_survives() {
        let path = socket_path("bad");
        let server = ControlServer::new(path.clone());
        let state = state();

        let server_task = async { server.run_once(Arc::clone(&state)).await };
        let client_task = async {
            let stream = UnixStream::connect(&path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            writer.write_all(b"{\"cmd\":\"nope\"}\n").await.unwrap();
            let line = lines.next_line().await.unwrap().unwrap();
            let response = api::decode_response(&line).unwrap();
            assert!(!response.is_ok());
            assert!(response.error.unwrap().contains("decode request"));

            // 连接仍可用：再发一条正常请求
            writer
                .write_all(encode_request(&Request::Ping).unwrap().as_bytes())
                .await
                .unwrap();
            let line = lines.next_line().await.unwrap().unwrap();
            assert!(api::decode_response(&line).unwrap().is_ok());
        };

        let (served, ()) = tokio::join!(server_task, client_task);
        served.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn shutdown_request_moves_state_to_stopping() {
        let path = socket_path("shutdown");
        let server = ControlServer::new(path.clone());
        let state = state();

        let server_task = async { server.run_once(Arc::clone(&state)).await };
        let client_task = async {
            let response = call(&path, &Request::Shutdown).await;
            assert!(response.is_ok());
        };
        let (served, ()) = tokio::join!(server_task, client_task);
        served.unwrap();
        assert_eq!(state.phase(), Phase::Stopping);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn stale_socket_file_is_replaced() {
        let path = socket_path("stale");
        // Bind and drop a real listener to leave a stale socket inode on disk.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let server = ControlServer::new(path.clone());
        let state = state();

        let server_task = async { server.run_once(Arc::clone(&state)).await };
        let client_task = async {
            // 轮询到 socket 就绪：bind 发生在 run_once 里
            for _ in 0..200 {
                if UnixStream::connect(&path).await.is_ok() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            panic!("server never bound the socket");
        };
        let (served, ()) = tokio::join!(server_task, client_task);
        served.unwrap();
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;
    use crate::api::Request;

    #[test]
    fn rejects_non_loopback_tcp() {
        let err = tcp_endpoint(Path::new("tcp://0.0.0.0:17890")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn authenticates_tcp_on_loopback() {
        let token = "ab".repeat(32);
        let server = ControlServer::new("tcp://127.0.0.1:0").tcp_token(token.clone());
        let bound = server.bind().await.unwrap();
        let addr = match &bound {
            BoundControlServer::Tcp(listener, _) => listener.local_addr().unwrap(),
            #[cfg(unix)]
            BoundControlServer::Unix(..) => unreachable!(),
        };
        let state = Arc::new(DaemonState::new());
        let mut previous_proof = None;
        for key in [
            None,
            Some("wrong"),
            Some(token.as_str()),
            Some(token.as_str()),
        ] {
            let stream = TcpStream::connect(addr).await.unwrap();
            let task = tokio::spawn(bound.accept(state.clone()).await.unwrap());
            let mut stream = BufReader::new(stream);
            let mut challenge = String::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_line(&mut challenge))
                .await
                .expect("TCP challenge timed out")
                .unwrap();
            assert!(api::decode_control_challenge("wrong", &challenge).is_err());
            let nonce = api::decode_control_challenge(&token, &challenge).unwrap();
            let request = api::encode_request(&Request::Ping).unwrap();
            let replay = previous_proof.is_some();
            let line = match key {
                Some(_) if replay => previous_proof.take().unwrap(),
                Some(key) => {
                    let proof = api::authenticate_control_request(key, nonce, &request);
                    if key == token {
                        previous_proof = Some(proof.clone());
                    }
                    proof
                }
                None => request,
            };
            stream.get_mut().write_all(line.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_line(&mut response))
                .await
                .expect("TCP reply timed out")
                .unwrap();
            let accepted = key == Some(token.as_str()) && !replay;
            let payload = if accepted {
                api::authenticate_control_response(&token, nonce, &response).unwrap()
            } else {
                &response
            };
            assert_eq!(api::decode_response(payload).unwrap().is_ok(), accepted);
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .expect("TCP handler shutdown timed out")
                .unwrap()
                .unwrap();
        }
    }
}

#[cfg(test)]
mod request_limit_tests {
    use super::*;

    #[tokio::test]
    async fn bounds_accepted_connections_and_aborts_them_on_shutdown() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = BoundControlServer::Tcp(listener, Arc::from("test-key"));
            let state = Arc::new(DaemonState::new());
            let task = tokio::spawn(server.serve(state));
            let mut clients = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
                assert_ne!(client.read_line(&mut String::new()).await.unwrap(), 0);
                clients.push(client);
            }
            let mut waiting = BufReader::new(TcpStream::connect(addr).await.unwrap());
            let mut challenge = String::new();
            assert!(tokio::time::timeout(
                Duration::from_millis(20),
                waiting.read_line(&mut challenge)
            )
            .await
            .is_err());
            drop(clients.pop());
            assert_ne!(waiting.read_line(&mut challenge).await.unwrap(), 0);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            for mut client in clients {
                assert_eq!(client.read_line(&mut String::new()).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_budget_is_shared_and_released_on_failure_or_drop() {
        let budget = Semaphore::new(2);
        let mut data = vec![b'a'; BUFFER_BLOCK];
        data.push(b'\n');
        let first = read_request(&mut data.as_slice(), MAX_REQUEST_BYTES, Some(&budget))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_permits(), 0);
        let mut other = b"small\n".as_slice();
        assert!(read_request(&mut other, MAX_REQUEST_BYTES, Some(&budget))
            .await
            .is_err());
        drop(first);
        assert_eq!(budget.available_permits(), 2);
        assert!(read_request(&mut other, MAX_REQUEST_BYTES, Some(&budget))
            .await
            .is_ok());
        let mut truncated = b"incomplete".as_slice();
        assert!(
            read_request(&mut truncated, MAX_REQUEST_BYTES, Some(&budget))
                .await
                .is_err()
        );
        assert_eq!(budget.available_permits(), 2);
    }

    #[tokio::test]
    async fn rejects_incomplete_overlong_line_and_preserves_frame_boundaries() {
        let mut reader = BufReader::new(&b"12345"[..]);
        assert_eq!(
            read_request(&mut reader, 4, None).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let mut reader = BufReader::new(&b"123\n4\n"[..]);
        assert_eq!(
            read_request(&mut reader, 4, None).await.unwrap().as_deref(),
            Some("123\n")
        );
        assert_eq!(
            read_request(&mut reader, 4, None).await.unwrap().as_deref(),
            Some("4\n")
        );
    }
}

#[cfg(test)]
mod remote_tests {
    use super::*;

    #[tokio::test]
    async fn sync_requires_a_second_challenge_and_consumes_one_grant() {
        use znet_transport::{OsTransport, Transport};
        let (fixture, ip, grant) = crate::sync::tests::trusted();
        let state = fixture.state.clone();
        let key = "42".repeat(32);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let table = Table::default();
        let payload = r#"{"cmd":"sync-pull","version":2}"#;
        for mode in 0..3 {
            let mut stream = OsTransport::new()
                .dial(znet_core::Endpoint::direct(address))
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let admission = Admission::enter(&table, ip, Instant::now()).unwrap();
            let task = tokio::spawn(serve_tcp_with_options(
                socket,
                state.clone(),
                key.clone().into(),
                ControlScope::Remote,
                Some(admission),
            ));
            if mode == 0 {
                // A single-response gateway must see only the next challenge.
                let hello = api::remote::frame(&mut stream, 256).await.unwrap();
                let first = api::decode_control_challenge(&key, &hello).unwrap();
                stream
                    .write_all(api::authenticate_control_request(&key, first, payload).as_bytes())
                    .await
                    .unwrap();
                let next = api::remote::frame(&mut stream, 256).await.unwrap();
                assert_ne!(first, api::decode_control_challenge(&key, &next).unwrap());
                drop(stream);
                assert_eq!(state.sync_ticket(ip).as_deref(), grant["id"].as_str());
            } else {
                let response = api::remote::transact(stream, &key, payload).await.unwrap();
                if mode == 1 {
                    assert!(response.ok);
                    let body = api::encode_response(&response).unwrap();
                    assert!(body.contains("direct"));
                    assert!(!body.contains("network-passphrase"));
                } else {
                    assert_eq!(response.error.as_deref(), Some("sync_not_granted"));
                }
            }
            task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn denied_before_speedtest_or_semaphore() {
        let state = Arc::new(DaemonState::new());
        let mut reader = BufReader::new(tokio::io::empty());
        for request in [
            r#"{"cmd":"net-speedtest","target":"remote"}"#,
            r#"{"cmd":"shutdown","scope":"local"}"#,
            r#"{"cmd":"sync-catalog"}"#,
            r#"{"cmd":"sync-export","selection":["line:direct"]}"#,
            r#"{"cmd":"sync-apply","id":"forged"}"#,
            r#"{"cmd":"sync-undo","id":"forged"}"#,
            r#"{"cmd":"logs","clear":true}"#,
        ] {
            let result = tokio::time::timeout(
                Duration::from_millis(200),
                dispatch(
                    &state,
                    request,
                    &mut reader,
                    &Semaphore::new(0),
                    ControlScope::Remote,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result.error.as_deref(), Some("remote_denied"))
        }
    }

    #[tokio::test]
    async fn challenge_disconnects_and_invalid_hmac_share_lockout() {
        let table = Table::default();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let state = Arc::new(DaemonState::new());
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(2, "peer").with_vip(ip)],
            None,
        );
        state.set_overlay_status(true, None);
        state.set_remote_control_status(true, None);
        let token = "ab".repeat(32);
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        for i in 0..8 {
            let stream = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let admission = Admission::enter(&table, ip, Instant::now()).unwrap();
            let task = tokio::spawn(serve_tcp_with_options(
                socket,
                state.clone(),
                token.clone().into(),
                ControlScope::Remote,
                Some(admission),
            ));
            let mut reader = BufReader::new(stream);
            let hello = read_request(&mut reader, 256, None).await.unwrap().unwrap();
            let nonce = api::decode_control_challenge(&token, &hello).unwrap();
            if i == 2 {
                let request = api::authenticate_control_request(&token, nonce, r#"{"cmd":"ping"}"#);
                reader
                    .get_mut()
                    .write_all(request.as_bytes())
                    .await
                    .unwrap();
                let response = read_request(&mut reader, 1024, None)
                    .await
                    .unwrap()
                    .unwrap();
                let data = api::authenticate_control_response(&token, nonce, &response).unwrap();
                assert!(api::decode_response(data).unwrap().ok);
            } else if i % 2 == 1 {
                reader
                    .get_mut()
                    .write_all(b"invalid proof\n")
                    .await
                    .unwrap();
                let _ = read_request(&mut reader, 1024, None).await.unwrap();
            }
            drop(reader);
            task.await.unwrap().unwrap();
        }
        let now = Instant::now();
        assert!(Admission::enter(&table, ip, now + Duration::from_secs(59)).is_none());
        let other = IpAddr::from([127, 0, 0, 2]);
        assert!(Admission::enter(&table, other, now).is_some());
        let later = now + Duration::from_secs(61);
        let _first = Admission::enter(&table, ip, later).unwrap();
        let _second = Admission::enter(&table, ip, later).unwrap();
        assert!(Admission::enter(&table, ip, later).is_none());
        assert!(Admission::enter(&Table::default(), ip, now).is_some());
    }

    #[tokio::test]
    async fn frame_limit_counts_newline_and_releases_budget() {
        let response = Response::ok(serde_json::Value::String("x".repeat(REMOTE_RESPONSE)));
        assert_eq!(
            api::decode_response(&encode_remote(&response).unwrap())
                .unwrap()
                .error
                .as_deref(),
            Some("response too large")
        );
        let budget = Semaphore::new(REMOTE_REQUEST / BUFFER_BLOCK);
        let mut bytes = vec![b'x'; REMOTE_REQUEST];
        bytes.push(b'\n');
        assert!(
            read_request(&mut bytes.as_slice(), REMOTE_REQUEST, Some(&budget))
                .await
                .is_err()
        );
        let line = read_request(&mut &bytes[1..], REMOTE_REQUEST, Some(&budget))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_permits(), 0);
        drop(line);
        assert_eq!(budget.available_permits(), REMOTE_REQUEST / BUFFER_BLOCK);
    }
}
