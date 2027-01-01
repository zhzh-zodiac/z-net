//! 真实可用子进程提供者：`easytier-core --no-tun` + `easytier-cli` + 内置 SOCKS5 门户。
//!
//! # 为什么是子进程而不是进程内
//!
//! 进程内接 `easytier`（feature `easytier-native`）本身可行，但整棵上游依赖树在
//! 编 `easytier-proto` 时需要 `protoc`（见 `src/native.rs` 的实测记录）。子进程方案
//! 把这份构建负担留在上游发行版里，本 crate 因此**零上游依赖**即可真机实测：
//!
//! ```text
//! easytier-core --no-tun --socks5 127.0.0.1:<port> --rpc-portal 127.0.0.1:15888 ...
//!        │                    │                         │
//!        │                    │                         └─ easytier-cli peer/route -o json
//!        │                    └─ 覆盖网 TCP/UDP 数据面（OverlayDataPlane）
//!        └─ 不建系统网卡：z-net 的单一 TUN 由 znet-platform 自己管
//! ```
//!
//! # 三段证据链
//!
//! 1. **对端与子网路由**：`easytier-cli peer -o json`（对端 VIP / 代价 / 延迟）+
//!    `easytier-cli route -o json`（对端发布的 `proxy_cidrs`），解析见 [`crate::cli_json`]。
//! 2. **TCP 数据面**：连 SOCKS5 门户做 `CONNECT`，目标写**虚拟 VIP**，由 EasyTier
//!    在覆盖网内转发。
//! 3. **UDP 数据面**：连 SOCKS5 门户做 `UDP ASSOCIATE`，数据报带 RFC 1928 UDP 头。
//!
//! # 已知边界（不是 TODO 而是取舍）
//!
//! - [`crate::OverlayDataPlane::listen_tcp`] **不支持**：内置 SOCKS5 门户只做客户端拨号，
//!   不接受入站连接。出口机要暴露端口请用 EasyTier 的 port-forward / 反代机制。
//! - 上游 `--socks5 <port>` 只接受**端口**，并且固定监听 `0.0.0.0:<port>`（见
//!   `easytier/src/core.rs`）。因此本提供者只允许回环宿主地址，并在文档与测试里
//!   把「端口对局域网可见」这一点显式写出来，避免误以为是私有通道。
//! - `start` / `stop` / `peers` 是**同步阻塞**调用（`EasyTierProvider` 的契约就是同步）：
//!   `start` 会同步等 SOCKS5 端口可连（默认 10s），别在 tokio 的单线程 worker 上
//!   反复调用。数据面本身仍是异步的。

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use znet_core::{NetError, NetResult};
use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn};

use crate::cli_json::{
    attach_subnets, mark_exit_nodes, parse_node_info, parse_peers_json, parse_routes_json,
    LocalNodeInfo,
};
use crate::config::EasyTierConfig;
use crate::provider::{EasyTierProvider, OverlayDataPlane, OverlayStatus, PeerInfo};
use crate::routes::SubnetRoute;
use crate::socks5::{self, Socks5Datagram, TcpStreamConn};

/// 默认 SOCKS5 门户端口（本机回环）。
pub const DEFAULT_SOCKS5_PORT: u16 = 11080;
/// 默认启动就绪等待。
pub const DEFAULT_READINESS_TIMEOUT: Duration = Duration::from_secs(10);
/// 默认数据面拨号超时。
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 默认 `stop` 的优雅退出等待；超时后升级为 `SIGKILL`。
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 子进程 `easytier-cli` 查询接口。
///
/// 抽成 trait 是为了让 [`SubprocessEasyTierProvider::peers`] 的 JSON 解析路径
/// 能在**没有 EasyTier** 的环境里被测到：真机用 [`ProcessEasyTierCli`]，
/// 单测注入固定 JSON。
pub trait EasyTierCli: Send + Sync {
    /// 执行 `easytier-cli -p <rpc> -o json peer`，返回原始 stdout。
    fn peer_json(&self, rpc_portal: &SocketAddr) -> NetResult<String>;

    /// 执行 `easytier-cli -p <rpc> -o json route`，返回原始 stdout。
    fn route_json(&self, rpc_portal: &SocketAddr) -> NetResult<String>;

    fn verbose_peer_json(&self, _rpc_portal: &SocketAddr) -> NetResult<String> {
        Err(NetError::Unsupported("verbose peer".into()))
    }

    fn peer_center_json(&self, _rpc_portal: &SocketAddr) -> NetResult<String> {
        Err(NetError::Unsupported("peer-center".into()))
    }

    /// 执行 `easytier-cli -p <rpc> -o json node`，返回原始 stdout。
    fn node_json(&self, _rpc_portal: &SocketAddr) -> NetResult<String> {
        Ok(String::new())
    }
}

/// 真机实现：fork 一次 `easytier-cli` 并读取 stdout。
#[derive(Debug, Clone)]
pub struct ProcessEasyTierCli {
    token_env: Vec<String>,
    bin: PathBuf,
    timeout: Duration,
    cancelled: Arc<AtomicBool>,
}

fn remove_control_tokens(cmd: &mut Command, extra: &[String]) {
    cmd.env_remove("ZNET_CONTROL_TOKEN")
        .env_remove("ZNET_REMOTE_CONTROL_TOKEN");
    for name in extra {
        cmd.env_remove(name);
    }
}

#[test]
fn control_tokens_are_removed_from_child_environment() {
    let mut cmd = Command::new("easytier");
    remove_control_tokens(&mut cmd, &["CUSTOM_TOKEN".into(), "MOBILE_SECRET".into()]);
    for name in [
        "ZNET_CONTROL_TOKEN",
        "ZNET_REMOTE_CONTROL_TOKEN",
        "CUSTOM_TOKEN",
        "MOBILE_SECRET",
    ] {
        assert!(cmd
            .get_envs()
            .any(|(key, value)| key == name && value.is_none()));
    }
}

impl ProcessEasyTierCli {
    pub fn without_token_env(mut self, name: Option<&str>) -> Self {
        self.token_env.extend(name.map(str::to_owned));
        self
    }

    /// 用指定二进制构造。
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self {
            token_env: Vec::new(),
            bin: bin.into(),
            timeout: DEFAULT_READINESS_TIMEOUT,
            cancelled: Arc::default(),
        }
    }

    /// 同目录下按 `easytier-core` → `easytier-cli` 的命名约定推导。
    pub fn beside_core(core_bin: &Path) -> Self {
        let name = if cfg!(windows) {
            "easytier-cli.exe"
        } else {
            "easytier-cli"
        };
        let mut path = PathBuf::from(core_bin);
        path.set_file_name(name);
        Self::new(path)
    }

    /// 查询超时。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_cancellation(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = cancelled;
        self
    }

    /// 二进制路径。
    pub fn bin(&self) -> &Path {
        &self.bin
    }

    fn query(&self, rpc_portal: &SocketAddr, sub: &str) -> NetResult<String> {
        self.query_mode(rpc_portal, sub, false)
    }

    fn query_mode(&self, rpc_portal: &SocketAddr, sub: &str, verbose: bool) -> NetResult<String> {
        let mut cmd = Command::new(&self.bin);
        remove_control_tokens(&mut cmd, &self.token_env);
        cmd.arg("-p")
            .arg(rpc_portal.to_string())
            .arg("-o")
            .arg("json")
            .args(verbose.then_some("-v"))
            .arg(sub)
            .stdin(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err(NetError::Closed);
        }
        let child = spawn_retrying_busy(cmd.stdout(Stdio::piped()).stderr(Stdio::piped()))
            .map_err(|err| {
                NetError::Io(io::Error::new(
                    err.kind(),
                    format!(
                        "failed to run {} {}: {err} (is easytier-cli installed?)",
                        self.bin.display(),
                        sub
                    ),
                ))
            })?;
        self.wait_for_output(child, sub)
    }

    fn wait_for_output(&self, mut child: Child, sub: &str) -> NetResult<String> {
        let started = Instant::now();
        // Keep the deadline live even after the child exits: a descendant may hold a pipe.
        let result = (|| {
            let stdout = read_cli_pipe(child.stdout.take().unwrap())?;
            let stderr = read_cli_pipe(child.stderr.take().unwrap())?;
            loop {
                if self.cancelled.load(Ordering::Acquire) {
                    return Err(NetError::Closed);
                }
                if started.elapsed() >= self.timeout {
                    return Err(NetError::Timeout(format!(
                        "easytier-cli {sub} exceeded {:?}",
                        self.timeout
                    )));
                }
                if let Some(status) = child.try_wait()? {
                    if stdout.is_finished() && stderr.is_finished() {
                        let stdout = cli_bytes(stdout)?;
                        let stderr = cli_bytes(stderr)?;
                        if !status.success() {
                            return Err(NetError::Other(format!(
                                "easytier-cli {sub} exited with {status}: {}",
                                String::from_utf8_lossy(&stderr).trim()
                            )));
                        }
                        return Ok(String::from_utf8_lossy(&stdout).into_owned());
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })();
        if result.is_err() {
            let _ = child.kill();
            child.wait()?;
        }
        result
    }
}

const CLI_PIPE_LIMIT: u64 = 4 * 1024 * 1024;
type CliReader = std::thread::JoinHandle<io::Result<Vec<u8>>>;

/// 在 Linux 上，当多线程同时写入可执行脚本并 `fork()` 其他子进程时，内核可能在
/// `fork..exec` 的极短窗口内返回 `ETXTBSY` (`ExecutableFileBusy`)；短暂退避重试即可消除。
fn spawn_retrying_busy(cmd: &mut Command) -> io::Result<Child> {
    const MAX_ATTEMPTS: usize = 8;
    for attempt in 0..MAX_ATTEMPTS {
        match cmd.spawn() {
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                std::thread::sleep(Duration::from_millis(10 * (attempt as u64 + 1)));
            }
            other => return other,
        }
    }
    unreachable!()
}

fn read_cli_pipe(pipe: impl Read + Send + 'static) -> io::Result<CliReader> {
    std::thread::Builder::new().spawn(move || {
        let mut data = Vec::new();
        pipe.take(CLI_PIPE_LIMIT + 1).read_to_end(&mut data)?;
        if data.len() as u64 > CLI_PIPE_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "easytier-cli output too large",
            ));
        }
        Ok(data)
    })
}

fn cli_bytes(reader: CliReader) -> io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| io::Error::other("easytier-cli pipe reader panicked"))?
}

impl EasyTierCli for ProcessEasyTierCli {
    fn peer_json(&self, rpc_portal: &SocketAddr) -> NetResult<String> {
        self.query(rpc_portal, "peer")
    }

    fn route_json(&self, rpc_portal: &SocketAddr) -> NetResult<String> {
        self.query(rpc_portal, "route")
    }

    fn verbose_peer_json(&self, rpc_portal: &SocketAddr) -> NetResult<String> {
        // Optional enrichment must not exhaust the 10s freshness budget.
        self.clone()
            .with_timeout(self.timeout.min(Duration::from_secs(2)))
            .query_mode(rpc_portal, "peer", true)
    }

    fn peer_center_json(&self, rpc_portal: &SocketAddr) -> NetResult<String> {
        self.clone()
            .with_timeout(self.timeout.min(Duration::from_secs(4)))
            .query(rpc_portal, "peer-center")
            .map_err(|err| match err {
                NetError::Other(ref text)
                    if text.contains("unrecognized subcommand")
                        || text.contains("wasn't recognized") =>
                {
                    NetError::Unsupported("peer-center".into())
                }
                other => other,
            })
    }

    fn node_json(&self, rpc_portal: &SocketAddr) -> NetResult<String> {
        self.query(rpc_portal, "node")
    }
}

/// 基于「外部 `easytier-core` 子进程 + 内置 SOCKS5 门户」的提供者。
///
/// 生命周期语义（上层 `EasyTierInstance` 依赖这些性质）：
///
/// - `start` 幂等性由上层保证；这里重复 `start` 直接报错，避免悄悄丢掉一个孤儿进程；
/// - `stop` 幂等，未启动时返回 `Ok`；先 `SIGTERM` 再 `SIGKILL`，并回收子进程；
/// - `Drop` 兜底强杀，防止 daemon 崩溃后留下抢占端口的 `easytier-core`。
pub struct SubprocessEasyTierProvider {
    token_env: Vec<String>,
    core_bin: PathBuf,
    cli: Arc<dyn EasyTierCli>,
    socks5: SocketAddr,
    // Tests with an in-process SOCKS server inject its real owner explicitly.
    #[cfg(test)]
    fixture_owner: Option<u32>,
    readiness_timeout: Duration,
    connect_timeout: Duration,
    shutdown_timeout: Duration,
    state: Arc<Mutex<Option<RunningCore>>>,
}

impl std::fmt::Debug for SubprocessEasyTierProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubprocessEasyTierProvider")
            .field("core_bin", &self.core_bin)
            .field("socks5", &self.socks5)
            .field("running", &self.is_running())
            .finish()
    }
}

struct RunningCore {
    child: Child,
    rpc_portal: SocketAddr,
    plane: Option<Arc<SubprocessDataPlane>>,
    virtual_ipv4: Option<ipnet::IpNet>,
    config_file: Option<TempConfig>,
    latency_first: Option<bool>,
}

impl SubprocessEasyTierProvider {
    pub fn without_token_env(mut self, name: Option<&str>) -> Self {
        self.token_env.extend(name.map(str::to_owned));
        self
    }

    /// 用 `easytier-core` 路径构造；`easytier-cli` 按同目录推导。
    pub fn new(core_bin: impl Into<PathBuf>) -> Self {
        let core_bin = core_bin.into();
        let cli = Arc::new(ProcessEasyTierCli::beside_core(&core_bin));
        Self {
            token_env: Vec::new(),
            core_bin,
            cli,
            socks5: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), DEFAULT_SOCKS5_PORT),
            #[cfg(test)]
            fixture_owner: None,
            readiness_timeout: DEFAULT_READINESS_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            state: Arc::new(Mutex::new(None)),
        }
    }

    /// 指定 `easytier-cli` 查询实现。
    pub fn with_cli(mut self, cli: Arc<dyn EasyTierCli>) -> Self {
        self.cli = cli;
        self
    }

    /// 指定 SOCKS5 门户端口（宿主必须是回环）。
    pub fn with_socks5(mut self, socks5: SocketAddr) -> Self {
        self.socks5 = socks5;
        self
    }

    /// 启动就绪等待上限。
    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout;
        self
    }

    /// 数据面拨号超时。
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// 优雅退出等待上限。
    pub fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// `easytier-core` 路径。
    pub fn core_bin(&self) -> &Path {
        &self.core_bin
    }

    /// 当前是否在运行。
    pub fn is_running(&self) -> bool {
        let mut guard = self.lock();
        guard
            .as_mut()
            .is_some_and(|running| matches!(running.child.try_wait(), Ok(None)))
    }

    /// 子进程 PID（未运行时 `None`）。
    pub fn pid(&self) -> Option<u32> {
        self.lock().as_ref().map(|running| running.child.id())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<RunningCore>> {
        // Serialize subprocess startup, shutdown and cleanup without invoking caller callbacks.
        // Recover poisoned state so Drop can still reap the child and remove its config.
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// 启动所需的 SOCKS5 宿主地址。
    fn socks5_for(&self, config: &EasyTierConfig) -> NetResult<SocketAddr> {
        let addr = config.socks5.unwrap_or(self.socks5);
        if !addr.ip().is_loopback() {
            return Err(NetError::Config(format!(
                "socks5 portal host must be loopback, got {addr}"
            )));
        }
        if addr.port() == 0 {
            return Err(NetError::Config(
                "socks5 portal port must be non-zero".into(),
            ));
        }
        Ok(addr)
    }

    fn rpc_portal_for(config: &EasyTierConfig) -> NetResult<SocketAddr> {
        config
            .rpc_portal
            .parse()
            .map_err(|_| NetError::Config(format!("bad rpc_portal: {:?}", config.rpc_portal)))
    }
}

impl Drop for SubprocessEasyTierProvider {
    fn drop(&mut self) {
        if let Some(mut running) = self.lock().take() {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
    }
}

impl EasyTierProvider for SubprocessEasyTierProvider {
    fn requires_physical_underlay(&self) -> bool {
        cfg!(any(target_os = "macos", windows))
    }

    fn name(&self) -> &str {
        "easytier-subprocess"
    }

    fn start(&self, config: &EasyTierConfig) -> NetResult<()> {
        config.validate()?;
        let rpc_portal = Self::rpc_portal_for(config)?;

        // Share the lifecycle lock with stop, including the unregistered child during readiness.
        let mut state = self.lock();
        if let Some(running) = state.as_mut() {
            if running.child.try_wait()?.is_none() {
                return Err(NetError::Other(
                    "easytier-core is already running; call stop() first".into(),
                ));
            }
            *state = None;
        }

        let (args, readiness_addr, plane, config_file) = if config.no_tun {
            let socks5 = self.socks5_for(config)?;
            if socks5 == rpc_portal {
                return Err(NetError::Other(
                    "EasyTier RPC and SOCKS must use distinct ports".into(),
                ));
            }
            let args = core_args(config, socks5.port());
            let plane = Arc::new(SubprocessDataPlane::new(socks5, self.connect_timeout));
            (args, socks5, Some(plane), None)
        } else {
            let cfg_path = TempConfig::new(config)?;
            let args = vec![
                "-c".to_owned(),
                cfg_path.path().to_string_lossy().into_owned(),
                // easytier-core 的 `-c` TOML 不解析 `rpc_portal`，必须通过 CLI 参数传入，
                // 否则非默认端口（如 16888）会回落到 15888 导致就绪探测超时。
                "--rpc-portal".to_owned(),
                rpc_portal.to_string(),
            ];
            (args, rpc_portal, None, Some(cfg_path))
        };

        #[cfg(test)]
        let fixture = self.fixture_owner.is_some();
        #[cfg(not(test))]
        let fixture = false;
        if !fixture {
            check_free(rpc_portal)?;
            if readiness_addr != rpc_portal {
                check_free(readiness_addr)?;
            }
        }

        let mut cmd = Command::new(&self.core_bin);
        // An unknown CLI option makes stock cores fail at startup. A TOML flag or
        // environment variable could be silently ignored by an older executable.
        if let Some(index) = config.underlay_index {
            cmd.arg("--znet-underlay-index")
                .arg(index.to_string())
                .arg("--znet-owner-stdin")
                .env(
                    "ZNET_UNDERLAY_DNS",
                    config
                        .underlay_dns
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                );
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        remove_control_tokens(&mut cmd, &self.token_env);
        cmd.args(&args).stdout(Stdio::null()).stderr(Stdio::piped());
        if let Some(parent) = self.core_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
            cmd.current_dir(parent);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = spawn_retrying_busy(&mut cmd).map_err(|err| {
            NetError::Io(io::Error::new(
                err.kind(),
                format!(
                    "failed to spawn {} {:?}: {err}",
                    self.core_bin.display(),
                    args
                ),
            ))
        })?;

        let owner = child.id();
        #[cfg(test)]
        let owner = self.fixture_owner.unwrap_or(owner);
        let deadline = Instant::now() + self.readiness_timeout;
        let ready = (|| -> NetResult<()> {
            // In SOCKS mode both the RPC and SOCKS listeners must belong to our child.
            if readiness_addr != rpc_portal && !fixture {
                wait_until_port_open(rpc_portal, deadline, owner, &mut child, false)?;
            }
            wait_until_port_open(readiness_addr, deadline, owner, &mut child, config.no_tun)
        })();
        if let Err(err) = ready {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }

        if let Some(config_file) = &config_file {
            let config_path = config_file.path();
            let state = Arc::downgrade(&self.state);
            let monitor = std::thread::Builder::new()
                .name("easytier-config-cleanup".into())
                .spawn(move || loop {
                    std::thread::sleep(Duration::from_millis(250));
                    let Some(state) = state.upgrade() else { break };
                    let mut state = state.lock().unwrap_or_else(|err| err.into_inner());
                    let Some(running) = state.as_mut() else { break };
                    if running.config_file.as_ref().map(TempConfig::path).as_ref()
                        != Some(&config_path)
                    {
                        break;
                    }
                    if matches!(running.child.try_wait(), Ok(Some(_))) {
                        running.config_file.take();
                        break;
                    }
                });
            if let Err(error) = monitor {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }

        // 启动成功后持续排空 stderr 管道，防止 easytier-core 持续写日志塞满
        // OS 管道缓冲区（Linux 64KB）导致子进程阻塞在 write(stderr) 上假死。
        if let Some(mut stderr) = child.stderr.take() {
            let _ = std::thread::Builder::new()
                .name("easytier-stderr-drain".into())
                .spawn(move || {
                    let _ = io::copy(&mut stderr, &mut io::sink());
                });
        }

        let virtual_ipv4 = if config.dhcp { None } else { Some(config.ipv4) };
        *state = Some(RunningCore {
            child,
            rpc_portal,
            plane,
            virtual_ipv4,
            config_file,
            // Raw TOML can override the policy in a native configuration.
            latency_first: (config.no_tun
                || config
                    .raw_toml
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
            .then_some(config.latency_first),
        });
        Ok(())
    }

    fn stop(&self) -> NetResult<()> {
        let mut state = self.lock();
        let Some(running) = state.as_mut() else {
            return Ok(());
        };
        terminate(&mut running.child, self.shutdown_timeout)?;
        *state = None;
        Ok(())
    }

    fn status(&self) -> NetResult<OverlayStatus> {
        let (rpc, fallback_vip) = {
            let guard = self.lock();
            let Some(running) = guard.as_ref() else {
                return Ok(OverlayStatus::stopped(None));
            };
            (running.rpc_portal, running.virtual_ipv4)
        };
        let live_vip = self
            .local_node()
            .ok()
            .flatten()
            .and_then(|n| n.vip)
            .or(fallback_vip)
            .map(|net| net.trunc());
        let (peer_count, subnet_route_count) = match self.query_peers(&rpc) {
            Ok(peers) => (
                peers.len(),
                peers.iter().map(|p| p.subnet_routes.len()).sum(),
            ),
            Err(_) => (0, 0),
        };
        Ok(OverlayStatus {
            running: true,
            virtual_ipv4: live_vip,
            peer_count,
            subnet_route_count,
        })
    }

    fn peers(&self) -> NetResult<Vec<PeerInfo>> {
        let rpc = self
            .lock()
            .as_ref()
            .map(|running| running.rpc_portal)
            .ok_or_else(|| NetError::Unsupported("easytier-core is not running".into()))?;
        self.query_peers(&rpc)
    }

    fn topology_peers(&self) -> NetResult<Vec<PeerInfo>> {
        let (rpc, policy) = self
            .lock()
            .as_ref()
            .map(|running| (running.rpc_portal, running.latency_first))
            .ok_or_else(|| NetError::Unsupported("easytier-core is not running".into()))?;
        let mut peers = self.query_peers(&rpc)?;
        if !peers.is_empty() {
            let verbose = self.cli.verbose_peer_json(&rpc).ok();
            crate::mesh::attach_routes(&mut peers, verbose.as_deref(), policy);
        }
        Ok(peers)
    }

    fn peer_center(&self) -> NetResult<Vec<crate::MeshReport>> {
        let rpc = self
            .lock()
            .as_ref()
            .map(|running| running.rpc_portal)
            .ok_or(NetError::Closed)?;
        crate::mesh::parse_center(&self.cli.peer_center_json(&rpc)?)
    }

    fn is_alive(&self) -> bool {
        self.is_running()
    }

    fn local_node(&self) -> NetResult<Option<LocalNodeInfo>> {
        let (rpc, fallback_vip) = {
            let guard = self.lock();
            let Some(running) = guard.as_ref() else {
                return Ok(None);
            };
            (running.rpc_portal, running.virtual_ipv4)
        };
        let mut info = parse_node_info(&self.cli.node_json(&rpc)?)?;
        if info.vip.is_none() {
            info.vip = fallback_vip;
        }
        Ok(Some(info))
    }

    fn data_plane(&self) -> Option<Arc<dyn OverlayDataPlane>> {
        self.lock()
            .as_ref()
            .and_then(|running| running.plane.as_ref())
            .map(|plane| Arc::clone(plane) as Arc<dyn OverlayDataPlane>)
    }
}

struct TempConfig {
    #[cfg(unix)]
    directory: tempfile::TempDir,
    #[cfg(windows)]
    directory: znet_platform::windows::PrivateTempDir,
}

impl TempConfig {
    fn new(config: &EasyTierConfig) -> NetResult<Self> {
        use std::io::Write;

        #[cfg(unix)]
        let directory = {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .prefix("znet-easytier-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()?
        };
        #[cfg(windows)]
        let directory = znet_platform::windows::PrivateTempDir::new()?;
        let temp = Self { directory };

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(temp.path())?
            .write_all(config.to_toml().as_bytes())?;
        Ok(temp)
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("easytier.toml")
    }
}

impl SubprocessEasyTierProvider {
    /// 拉一次 peer + route 并与 `peer` 表合并。
    fn query_peers(&self, rpc: &SocketAddr) -> NetResult<Vec<PeerInfo>> {
        let peer_json = self.cli.peer_json(rpc)?;
        let mut peers = parse_peers_json(&peer_json)?;
        // route 查询失败不该让整份对端列表作废：路由只是附加值。
        if let Ok(route_json) = self.cli.route_json(rpc) {
            if let Ok(routes) = parse_routes_json(&route_json, &peers) {
                mark_exit_nodes(&mut peers, &routes);
                attach_subnets(&mut peers, &routes);
            }
        }
        Ok(peers)
    }

    /// 子网路由（含未挂到任何已知对端上的条目）。
    pub fn subnet_routes(&self) -> NetResult<Vec<SubnetRoute>> {
        let rpc = self
            .lock()
            .as_ref()
            .map(|running| running.rpc_portal)
            .ok_or_else(|| NetError::Unsupported("easytier-core is not running".into()))?;
        let peers = parse_peers_json(&self.cli.peer_json(&rpc)?)?;
        parse_routes_json(&self.cli.route_json(&rpc)?, &peers)
    }
}

/// 构造 `easytier-core` 的参数（不含可执行文件名）。
///
/// 参数名全部对齐 EasyTier **2.7.1 @0d9c52b1** 的实测实现：
///
/// | 参数 | 来源 | 说明 |
/// | --- | --- | --- |
/// | `--no-tun` | proto flags schema 动态生成 | 布尔 flag，可裸给 |
/// | `--mtu` | 同上（`parse_flags` 里显式特判） | |
/// | `--proxy-networks` | `NetworkOptions::proxy_networks` | 发布子网 CIDR |
/// | `--enable-exit-node` | proto flags schema | L3 出口 |
/// | `--socks5` | `#[arg(long)] socks5: Option<u16>` | **只收端口**，且固定绑 `0.0.0.0` |
///
/// 刻意**不用** [`EasyTierConfig::to_cli_args`]：那份产出带 `--subnet`，
/// 而 2.7.1 的子网 flag 叫 `--proxy-networks`（`--subnet` 会让 `easytier-core`
/// 以 clap 参数错误直接退出）。`to_cli_args` 保留给需要「逻辑视图」的调用方。
pub fn core_args(config: &EasyTierConfig, socks5_port: u16) -> Vec<String> {
    let mut args = vec![
        "--instance-name".to_owned(),
        config.instance_name.clone(),
        "--network-name".to_owned(),
        config.network_name.clone(),
        "--ipv4".to_owned(),
        config.ipv4.to_string(),
        "--rpc-portal".to_owned(),
        config.rpc_portal.clone(),
        "--mtu".to_owned(),
        config.mtu.to_string(),
        // 本 crate 的核心不变量：EasyTier 绝不建系统网卡。
        "--no-tun".to_owned(),
    ];

    args.push(format!(
        "--disable-sym-hole-punching={}",
        config.disable_sym_hole_punching
    ));
    if !config.network_secret.is_empty() {
        args.push("--network-secret".to_owned());
        args.push(config.network_secret.clone());
    }
    for peer in &config.peers {
        args.push("--peers".to_owned());
        args.push(peer.to_uri());
    }
    for listener in &config.listeners {
        args.push("--listeners".to_owned());
        args.push(listener.clone());
    }
    for subnet in &config.subnets {
        args.push("--proxy-networks".to_owned());
        args.push(subnet.to_string());
    }
    if config.enable_exit_node {
        args.push("--enable-exit-node".to_owned());
    }
    if config.latency_first {
        args.push("--latency-first".to_owned());
    }
    if config.enable_kcp_proxy {
        args.push("--enable-kcp-proxy".to_owned());
    }
    // 配置里显式写的 `socks5` 优先于调用方传入的默认端口：上层可能只知道端口，
    // 但配置是唯一权威——否则「配置 9999、实际下发 1080」这种漂移会很难查。
    let socks5_port = config.socks5.map(|addr| addr.port()).unwrap_or(socks5_port);
    args.push("--socks5".to_owned());
    args.push(socks5_port.to_string());
    args
}

// Windows retries even a refused loopback SYN for ~2s. A short connect
// timeout would misclassify free ports. Probe with a temporary bind instead.
#[cfg(windows)]
fn check_free(addr: SocketAddr) -> NetResult<()> {
    match std::net::TcpListener::bind(addr) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Err(NetError::Other(format!(
            "EasyTier port {addr} already in use"
        ))),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(windows))]
fn check_free(addr: SocketAddr) -> NetResult<()> {
    match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(NetError::Other(format!(
            "EasyTier port {addr} already in use"
        ))),
    }
}

#[cfg(windows)]
fn owns_listener(pid: u32, addr: SocketAddr, allow_wildcard: bool) -> NetResult<bool> {
    znet_platform::windows::owns_tcp_listener(pid, addr, allow_wildcard)
        .map_err(|e| NetError::Other(format!("cannot check EasyTier listener: {e}")))
}

#[cfg(target_os = "macos")]
fn owns_listener(pid: u32, addr: SocketAddr, allow_wildcard: bool) -> NetResult<bool> {
    // Select the address family explicitly: lsof prints both wildcards as "*".
    let filter = format!(
        "-i{}TCP:{}",
        if addr.is_ipv4() { 4 } else { 6 },
        addr.port()
    );
    let result = Command::new("/usr/sbin/lsof")
        .args([
            "-nP",
            "-a",
            "-p",
            &pid.to_string(),
            &filter,
            "-S2",
            "-sTCP:LISTEN",
            "-Fn",
        ])
        .output()?;
    let expected = format!("n{addr}");
    let wildcard = format!("n*:{}", addr.port());
    Ok(result.status.success()
        && String::from_utf8_lossy(&result.stdout)
            .lines()
            .any(|line| line == expected || (allow_wildcard && line == wildcard)))
}

fn wait_until_port_open(
    addr: SocketAddr,
    deadline: Instant,
    owner: u32,
    child: &mut Child,
    allow_wildcard: bool,
) -> NetResult<()> {
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = (owner, allow_wildcard);
    let probe = addr;
    loop {
        if let Some(status) = child.try_wait()? {
            let stderr = read_child_stderr(child);
            return Err(NetError::Other(format!(
                "easytier-core exited with {status} during startup: {}",
                if stderr.is_empty() {
                    "<no stderr>".to_owned()
                } else {
                    stderr
                }
            )));
        }
        match TcpStream::connect_timeout(&probe, Duration::from_millis(200)) {
            Ok(stream) => {
                drop(stream);
                #[cfg(any(target_os = "macos", windows))]
                if !owns_listener(owner, addr, allow_wildcard)? {
                    return Err(NetError::Other(format!(
                        "EasyTier listener {addr} is not owned by PID {owner}"
                    )));
                }
                if let Some(status) = child.try_wait()? {
                    return Err(NetError::Other(format!(
                        "easytier-core exited during readiness: {status}"
                    )));
                }
                return Ok(());
            }
            Err(_) if Instant::now() >= deadline => {
                // 必须先杀再读：子进程还活着时 `read_to_string` 会一直阻塞在管道上，
                // 表现为「启动超时」却永远不返回。
                let _ = child.kill();
                let _ = child.wait();
                let stderr = read_child_stderr(child);
                return Err(NetError::Timeout(format!(
                    "easytier-core readiness port {addr} was not ready before deadline{}",
                    if stderr.is_empty() {
                        String::new()
                    } else {
                        format!("; stderr: {stderr}")
                    }
                )));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn read_child_stderr(child: &mut Child) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = String::new();
    // 子进程已退出（或即将被杀），读到底不会阻塞在管道上。
    let _ = stderr.read_to_string(&mut buf);
    buf.trim().to_owned()
}

/// 优雅终止：先 `SIGTERM`（EasyTier 需要它来清理 RPC/hole-punch 状态），
/// 超时后 `SIGKILL`，最后 `wait` 回收僵尸进程。
fn terminate(child: &mut Child, timeout: Duration) -> NetResult<()> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() >= deadline => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            // `try_wait` 失败（例如已经被别人 wait 掉）：不再追究，直接兜底。
            Err(_) => break,
        }
    }

    let _ = child.kill();
    child.wait()?;
    Ok(())
}

/// EasyTier 内置 SOCKS5 门户上的数据面。
///
/// 一个实例一条路径：所有 `connect_tcp` / `bind_udp` 每次现开一条 SOCKS5 会话，
/// 因此单条会话坏掉不会拖垮整个覆盖网。
pub struct SubprocessDataPlane {
    proxy: SocketAddr,
    timeout: Duration,
}

impl SubprocessDataPlane {
    /// 用门户地址构造。
    pub fn new(proxy: SocketAddr, timeout: Duration) -> Self {
        Self { proxy, timeout }
    }

    /// 门户地址。
    pub fn proxy(&self) -> SocketAddr {
        self.proxy
    }
}

impl OverlayDataPlane for SubprocessDataPlane {
    fn connect_tcp(&self, dst: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamConn>> {
        let proxy = self.proxy;
        let timeout = self.timeout;
        Box::pin(async move {
            let stream = socks5::connect_tcp(proxy, dst, timeout).await?;
            Ok(Box::new(TcpStreamConn::new(stream)) as BoxStreamConn)
        })
    }

    fn listen_tcp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamAcceptor>> {
        let proxy = self.proxy;
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "EasyTier's built-in socks5 portal at {proxy} cannot accept inbound \
                     connections (requested listen on {local}); use easytier port-forward \
                     for inbound overlay services"
                ),
            ))
        })
    }

    fn bind_udp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxDatagram>> {
        let proxy = self.proxy;
        let timeout = self.timeout;
        Box::pin(async move {
            let association =
                socks5::Socks5UdpAssociation::open(proxy, local.ip(), timeout).await?;
            let local_endpoint = znet_core::Endpoint::overlay(local.ip(), local.port());
            Ok(Box::new(Socks5Datagram::new(association, local_endpoint)) as BoxDatagram)
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
mod cli_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(body: &str) -> (tempfile::TempDir, ProcessEasyTierCli) {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("cli");
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        (dir, ProcessEasyTierCli::new(bin))
    }

    #[test]
    fn mesh_queries_use_fixed_arguments_deadlines_and_cancellation() {
        let rpc = "127.0.0.1:15888".parse().unwrap();
        let (_dir, cli) = script(r#"echo "$*""#);
        assert_eq!(
            cli.verbose_peer_json(&rpc).unwrap().trim(),
            "-p 127.0.0.1:15888 -o json -v peer"
        );
        assert_eq!(
            cli.peer_center_json(&rpc).unwrap().trim(),
            "-p 127.0.0.1:15888 -o json peer-center"
        );
        let (_dir, cli) = script("exec sleep 30");
        let cli = cli.with_timeout(Duration::from_millis(150));
        assert!(matches!(
            cli.peer_center_json(&rpc),
            Err(NetError::Timeout(_))
        ));
        cli.cancelled.store(true, Ordering::Release);
        assert!(matches!(cli.verbose_peer_json(&rpc), Err(NetError::Closed)));
        assert!(matches!(cli.peer_center_json(&rpc), Err(NetError::Closed)));
    }

    #[test]
    fn timeout_kills_and_reaps_cli() {
        // Record the kernel-assigned PID on spawn. The timeout can legitimately
        // expire before a script starts executing, especially on a busy host.
        let child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id().to_string();
        let started = Instant::now();
        let result = ProcessEasyTierCli::new("sleep")
            .with_timeout(Duration::from_millis(200))
            .wait_for_output(child, "peer");
        assert!(
            matches!(result, Err(NetError::Timeout(_))),
            "expected Timeout, got {result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(6));
        assert!(!Command::new("kill")
            .args(["-0", &pid])
            .output()
            .unwrap()
            .status
            .success());
    }

    #[test]
    fn cancels_running_cli() {
        let (_dir, cli) = script("exec sleep 30");
        let cancel = cli.cancelled.clone();
        let task = std::thread::spawn(move || cli.peer_json(&"127.0.0.1:1".parse().unwrap()));
        std::thread::sleep(Duration::from_millis(100));
        cancel.store(true, Ordering::Release);
        let result = task.join().unwrap();
        assert!(
            matches!(result, Err(NetError::Closed)),
            "expected Closed, got {result:?}"
        );
    }

    #[test]
    fn drains_both_pipes_and_rejects_oversize_output() {
        let rpc = "127.0.0.1:1".parse().unwrap();
        let (_dir, cli) = script("head -c 524288 /dev/zero >&2\nhead -c 524288 /dev/zero");
        assert_eq!(cli.peer_json(&rpc).unwrap().len(), 524288);
        let (_dir, cli) = script("exec head -c 5000000 /dev/zero");
        assert!(cli
            .peer_json(&rpc)
            .unwrap_err()
            .to_string()
            .contains("too large"));
    }
}
