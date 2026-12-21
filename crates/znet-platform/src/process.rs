//! Socket ownership lookup for process-based routing.
//!
//! macOS uses libproc by default. The lsof executor remains available for callers
//! that inject a command runner or explicitly configure an lsof path.

use std::collections::HashMap;
use std::io::{Read, Seek};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
mod macos;

use crate::error::PlatformError;

/// socket 协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketProto {
    Tcp,
    Udp,
}

impl SocketProto {
    /// `lsof -i` 里使用的协议名。
    pub fn as_str(self) -> &'static str {
        match self {
            SocketProto::Tcp => "TCP",
            SocketProto::Udp => "UDP",
        }
    }
}

/// socket 查询键：一个四元组，或一个只给出本地端口的监听项。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketKey {
    pub proto: SocketProto,
    /// 本端地址；`0.0.0.0:<port>` 表示「本机任意地址的该端口」。
    pub local: SocketAddr,
    /// 对端地址；`None` 表示只按端口 / 监听项匹配。
    pub remote: Option<SocketAddr>,
}

impl SocketKey {
    /// 只按本地监听端口查询（`--listen 1080` 这类）。
    pub fn listening(proto: SocketProto, port: u16) -> Self {
        Self {
            proto,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            remote: None,
        }
    }

    /// 按完整四元组查询。
    pub fn connection(proto: SocketProto, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            proto,
            local,
            remote: Some(remote),
        }
    }

    /// 本地端口。
    pub fn port(&self) -> u16 {
        self.local.port()
    }
}

/// 一次成功的进程归属查询结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessMatch {
    /// 进程 ID。
    pub pid: u32,
    /// 进程短名（`lsof` 的 `c` 字段，通常是可执行文件名）。
    pub command: String,
    /// 可执行文件绝对路径。
    pub executable: PathBuf,
}

impl ProcessMatch {
    /// 构造。
    pub fn new(pid: u32, command: impl Into<String>, executable: impl Into<PathBuf>) -> Self {
        Self {
            pid,
            command: command.into(),
            executable: executable.into(),
        }
    }

    /// 可执行文件所在的 `.app` bundle（`/Applications/ChatGPT.app`）。
    ///
    /// 从路径尾部往前找第一个 `.app` 目录；命令行工具没有 bundle，返回 `None`。
    pub fn app_bundle(&self) -> Option<&Path> {
        app_bundle_of(&self.executable)
    }

    /// bundle 名（去掉 `.app`，如 `ChatGPT`）。
    pub fn app_name(&self) -> Option<String> {
        self.app_bundle()
            .and_then(Path::file_stem)
            .map(|stem| stem.to_string_lossy().into_owned())
    }

    /// 用于展示 / 规则记录的稳定标识：优先 bundle 名，其次可执行文件名。
    pub fn display_name(&self) -> String {
        self.app_name().unwrap_or_else(|| self.command.clone())
    }

    /// 是否命中某个应用名。`"ChatGPT"` / `"ChatGPT.app"` 两种写法都接受，
    /// 大小写不敏感（用户手写规则时不希望被大小写坑到）。
    pub fn matches_app(&self, wanted: &str) -> bool {
        let wanted = wanted.trim();
        let wanted = wanted.strip_suffix(".app").unwrap_or(wanted);
        if wanted.is_empty() {
            return false;
        }
        if let Some(name) = self.app_name() {
            if name.eq_ignore_ascii_case(wanted) {
                return true;
            }
        }
        if self.command.eq_ignore_ascii_case(wanted) {
            return true;
        }
        self.executable
            .file_name()
            .map(|name| name.to_string_lossy().eq_ignore_ascii_case(wanted))
            .unwrap_or(false)
    }

    /// 可执行文件路径是否落在给定前缀之下（`PROCESS-PATH` 条件）。
    pub fn matches_path_prefix(&self, prefix: &Path) -> bool {
        self.executable.starts_with(prefix)
    }
}

/// 从可执行文件路径里找出 `.app` bundle 根。
pub fn app_bundle_of(executable: &Path) -> Option<&Path> {
    let mut current = executable;
    while let Some(parent) = current.parent() {
        if current
            .extension()
            .map(|ext| ext.eq_ignore_ascii_case("app"))
            .unwrap_or(false)
        {
            return Some(current);
        }
        current = parent;
    }
    None
}

/// 枚举当前拥有活跃网络 socket 的本机进程（按展示名去重）。
///
/// macOS 基于 libproc 扫描本机进程的 socket FD；其余平台当前返回空列表，
/// 由上层 daemon 结合活跃连接与流量监控记录补充。
pub fn list_active_network_processes() -> Vec<ProcessMatch> {
    #[cfg(target_os = "macos")]
    {
        macos::list_active_network_processes()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// 进程归属查询。
///
/// 做成 trait 是为了让 `znet-daemon` 的规则引擎可以在单测里注入
/// [`MockProcessResolver`]，不依赖真实 `lsof` 与本机是否装了对应 App。
pub trait ProcessResolver: Send + Sync {
    /// 查询一个 socket 四元组 / 监听项属于哪个进程。
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError>;

    /// 只按端口查询（默认实现走 [`SocketKey::listening`]）。
    fn resolve_port(
        &self,
        proto: SocketProto,
        port: u16,
    ) -> Result<Option<ProcessMatch>, PlatformError> {
        self.resolve(&SocketKey::listening(proto, port))
    }
}

/// Bounded short-lived cache for successful lookups, including misses.
pub struct CachedProcessResolver {
    resolver: Arc<dyn ProcessResolver>,
    ttl: Duration,
    capacity: usize,
    entries: Mutex<HashMap<SocketKey, CachedMatch>>,
}

struct CachedMatch {
    expires: Instant,
    process: Option<ProcessMatch>,
}

impl CachedProcessResolver {
    /// Wrap a resolver with a TTL and a maximum number of entries.
    pub fn new(resolver: Arc<dyn ProcessResolver>, ttl: Duration, capacity: usize) -> Self {
        Self {
            resolver,
            ttl,
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl ProcessResolver for CachedProcessResolver {
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
        let now = Instant::now();
        {
            let mut entries = self.entries.lock().unwrap();
            if let Some(entry) = entries.get(key) {
                if entry.expires > now {
                    return Ok(entry.process.clone());
                }
                entries.remove(key);
            }
        }

        // Do not hold the cache lock during system calls.
        let process = self.resolver.resolve(key)?;
        let now = Instant::now();
        if let Some(expires) = now.checked_add(self.ttl).filter(|_| self.capacity > 0) {
            let mut entries = self.entries.lock().unwrap();
            if entries.len() >= self.capacity && !entries.contains_key(key) {
                entries.retain(|_, entry| entry.expires > now);
                if entries.len() >= self.capacity {
                    if let Some(oldest) = entries
                        .iter()
                        .min_by_key(|(_, entry)| entry.expires)
                        .map(|(key, _)| *key)
                    {
                        entries.remove(&oldest);
                    }
                }
            }
            entries.insert(
                *key,
                CachedMatch {
                    expires,
                    process: process.clone(),
                },
            );
        }
        Ok(process)
    }
}

/// 外部命令执行器。
///
/// Captures stdout for system commands. [`crate::restore::CommandRunner`]
/// supplies the separate interface for journaling and dry-running mutations.
pub trait CommandExecutor: Send + Sync {
    /// 执行命令并返回 stdout。
    fn run(&self, program: &str, args: &[String]) -> Result<String, PlatformError>;

    /// Run a probe with a deadline and stop signal. Inline test executors can
    /// use the default; executors that block must provide their own cancellation.
    fn run_cancellable(
        &self,
        program: &str,
        args: &[String],
        _timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<String, PlatformError> {
        if stop.load(Ordering::Acquire) {
            return Err(PlatformError::command(program, args.to_vec(), "cancelled"));
        }
        self.run(program, args)
    }
}

fn spawn_retrying_busy(cmd: &mut Command) -> std::io::Result<std::process::Child> {
    const MAX_ATTEMPTS: usize = 8;
    for attempt in 0..MAX_ATTEMPTS {
        match cmd.spawn() {
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                std::thread::sleep(Duration::from_millis(10 * (attempt as u64 + 1)));
            }
            other => return other,
        }
    }
    unreachable!()
}

/// 真实系统执行器。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemExecutor;

impl CommandExecutor for SystemExecutor {
    fn run(&self, program: &str, args: &[String]) -> Result<String, PlatformError> {
        self.run_cancellable(
            program,
            args,
            Duration::from_secs(if cfg!(windows) { 10 } else { 3 }),
            &AtomicBool::new(false),
        )
    }

    fn run_cancellable(
        &self,
        program: &str,
        args: &[String],
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<String, PlatformError> {
        let command_error = |message| PlatformError::command(program, args.to_vec(), message);
        if stop.load(Ordering::Acquire) {
            return Err(command_error("cancelled"));
        }

        // Anonymous files avoid pipe backpressure and EOF waits on inherited handles.
        let mut stdout = tempfile::tempfile()?;
        let mut stderr = tempfile::tempfile()?;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(stdout.try_clone()?)
            .stderr(stderr.try_clone()?);
        let mut child = spawn_retrying_busy(&mut cmd)?;
        let started = Instant::now();
        let status = loop {
            let remaining = timeout.saturating_sub(started.elapsed());
            let result = if stop.load(Ordering::Acquire) {
                Err(command_error("cancelled"))
            } else if remaining.is_zero() {
                Err(command_error("timed out"))
            } else {
                child.try_wait().map_err(PlatformError::from)
            };
            match result {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::park_timeout(remaining.min(Duration::from_millis(10))),
                Err(err) => {
                    // kill can race with natural exit; wait still reaps the child.
                    let _ = child.kill();
                    child.wait()?;
                    return Err(err);
                }
            }
        };
        stdout.rewind()?;
        stderr.rewind()?;
        let mut output = Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let stdout_len = stdout.metadata()?.len();
        let stderr_len = stderr.metadata()?.len();
        stdout.take(stdout_len).read_to_end(&mut output.stdout)?;
        stderr.take(stderr_len).read_to_end(&mut output.stderr)?;
        command_stdout(program, args, output)
    }
}

fn command_stdout(program: &str, args: &[String], output: Output) -> Result<String, PlatformError> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(PlatformError::command(
            program,
            args.to_vec(),
            format!("exit status {}: {}", output.status, detail),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// macOS socket ownership resolver.
pub struct MacProcessResolver {
    #[cfg(target_os = "macos")]
    native: Option<CachedProcessResolver>,
    exec: Arc<dyn CommandExecutor>,
    lsof: String,
}

impl MacProcessResolver {
    /// Use cached native libproc queries on macOS.
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            native: Some(CachedProcessResolver::new(
                Arc::new(macos::LibprocResolver),
                Duration::from_secs(3),
                1024,
            )),
            ..Self::with_executor(Arc::new(SystemExecutor))
        }
    }

    /// 注入执行器（测试用）。
    pub fn with_executor(exec: Arc<dyn CommandExecutor>) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            native: None,
            exec,
            lsof: "lsof".to_owned(),
        }
    }

    /// 覆盖 `lsof` 路径（自建环境里 lsof 可能在 `/usr/sbin`）。
    pub fn with_lsof(mut self, path: impl Into<String>) -> Self {
        #[cfg(target_os = "macos")]
        {
            self.native = None;
        }
        self.lsof = path.into();
        self
    }

    fn socket_records(&self, key: &SocketKey) -> Result<Vec<LsofSocket>, PlatformError> {
        let args = vec![
            "-nP".to_owned(),
            "-F".to_owned(),
            "pcn".to_owned(),
            format!("-i{0}:{1}", key.proto.as_str(), key.port()),
        ];
        let output = self.exec.run(&self.lsof, &args)?;
        Ok(parse_lsof_sockets(&output))
    }

    fn executable_of(&self, pid: u32) -> Result<Option<PathBuf>, PlatformError> {
        let args = vec![
            "-a".to_owned(),
            "-p".to_owned(),
            pid.to_string(),
            "-d".to_owned(),
            "txt".to_owned(),
            "-F".to_owned(),
            "n".to_owned(),
        ];
        match self.exec.run(&self.lsof, &args) {
            Ok(output) => Ok(parse_lsof_path(&output)),
            // 进程在两次查询之间退出是常态，不是错误。
            Err(_) => Ok(None),
        }
    }
}

impl Default for MacProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver for MacProcessResolver {
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
        #[cfg(target_os = "macos")]
        if let Some(native) = &self.native {
            return native.resolve(key);
        }
        let records = self.socket_records(key)?;
        let Some(record) = pick_record(&records, key) else {
            return Ok(None);
        };
        // 查不到可执行文件路径时退化成进程名，仍然可用（PROCESS-NAME 命中）。
        let executable = self
            .executable_of(record.pid)?
            .unwrap_or_else(|| PathBuf::from(&record.command));
        Ok(Some(ProcessMatch::new(
            record.pid,
            record.command.clone(),
            executable,
        )))
    }
}

/// `lsof -F` 输出里的一条 socket 记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsofSocket {
    pub pid: u32,
    pub command: String,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
}

/// 解析 `lsof -nP -F pcn -iTCP:<port>` 的字段输出。
///
/// 真实形态（一个进程可有多条 socket）：
///
/// ```text
/// p4711
/// cChatGPT
/// n127.0.0.1:52341->127.0.0.1:1080
/// n*:8080
/// ```
///
/// 无法解析的 `n` 行被忽略：`lsof` 会输出 `pipe`、`KQUEUE` 之类非网络项。
pub fn parse_lsof_sockets(output: &str) -> Vec<LsofSocket> {
    let mut records = Vec::new();
    let mut pid: Option<u32> = None;
    let mut command = String::new();

    for line in output.lines() {
        let line = line.trim_end();
        let Some((&tag, value)) = line
            .as_bytes()
            .split_first()
            .map(|(tag, rest)| (tag, std::str::from_utf8(rest).unwrap_or_default()))
        else {
            continue;
        };
        match tag {
            b'p' => {
                pid = value.trim().parse::<u32>().ok();
                command.clear();
            }
            b'c' => command = value.to_owned(),
            b'n' => {
                let Some(pid) = pid else { continue };
                let Some((local, remote)) = parse_lsof_net_name(value) else {
                    continue;
                };
                records.push(LsofSocket {
                    pid,
                    command: command.clone(),
                    local,
                    remote,
                });
            }
            _ => {}
        }
    }
    records
}

/// 解析 `lsof -F n` 的可执行文件路径（取第一个绝对路径）。
pub fn parse_lsof_path(output: &str) -> Option<PathBuf> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix('n'))
        .map(str::trim)
        .find(|value| value.starts_with('/'))
        .map(PathBuf::from)
}

/// 解析 `127.0.0.1:52341->127.0.0.1:1080` / `*:8080` / `[::1]:9000`。
fn parse_lsof_net_name(value: &str) -> Option<(SocketAddr, Option<SocketAddr>)> {
    let (local, remote) = match value.split_once("->") {
        Some((local, remote)) => (local, Some(remote)),
        None => (value, None),
    };
    // `lsof` 只在确实有对端时才带 `->`；`(ESTABLISHED)` 之类的后缀不在此出现。
    let local = parse_lsof_addr(local)?;
    let remote = match remote {
        Some(remote) => Some(parse_lsof_addr(remote)?),
        None => None,
    };
    Some((local, remote))
}

/// 解析单个 `host:port`；`*` 视为 `0.0.0.0`。
fn parse_lsof_addr(value: &str) -> Option<SocketAddr> {
    let value = value.trim();
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let host = if host == "*" { "0.0.0.0" } else { host };
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()?;
    Some(SocketAddr::new(ip, port))
}

/// 从候选记录里选出最匹配的一条。
///
/// 优先级：四元组完全一致 > 同本地端口且对端未知 > 同本地端口。端口一致但
/// 本地地址不同是可接受的（`lsof` 可能报 `*` 而查询用的是具体地址）。
fn pick_record<'a>(records: &'a [LsofSocket], key: &SocketKey) -> Option<&'a LsofSocket> {
    records
        .iter()
        .find(|record| {
            record.local == key.local && key.remote.is_some() && record.remote == key.remote
        })
        .or_else(|| {
            records
                .iter()
                .find(|record| record.local.port() == key.port() && record.remote.is_none())
        })
        .or_else(|| {
            records
                .iter()
                .find(|record| record.local.port() == key.port())
        })
}

/// 内存实现：单测与「进程查询不可用」的降级路径用。
#[derive(Debug, Default, Clone)]
pub struct MockProcessResolver {
    entries: Vec<(SocketKey, ProcessMatch)>,
}

impl MockProcessResolver {
    /// 空表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条归属。
    pub fn with(mut self, key: SocketKey, matched: ProcessMatch) -> Self {
        self.entries.push((key, matched));
        self
    }

    /// 登记「某端口的监听进程」。
    pub fn with_port(self, proto: SocketProto, port: u16, matched: ProcessMatch) -> Self {
        self.with(SocketKey::listening(proto, port), matched)
    }
}

impl ProcessResolver for MockProcessResolver {
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
        if let Some((_, matched)) = self.entries.iter().find(|(entry, _)| entry == key) {
            return Ok(Some(matched.clone()));
        }
        Ok(self
            .entries
            .iter()
            .find(|(entry, _)| entry.proto == key.proto && entry.port() == key.port())
            .map(|(_, matched)| matched.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSOF_SOCKETS: &str = "p4711\ncChatGPT\nn127.0.0.1:52341->127.0.0.1:1080\n\
                                n*:8080\np4712\ncssh\nn[::1]:9000->[::1]:22\n";

    fn key(name: &str) -> SocketKey {
        match name {
            "chatgpt" => SocketKey::connection(
                SocketProto::Tcp,
                "127.0.0.1:52341".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap(),
            ),
            "port" => SocketKey::listening(SocketProto::Tcp, 1080),
            other => panic!("unknown key {other}"),
        }
    }

    #[test]
    fn parses_lsof_socket_records() {
        let records = parse_lsof_sockets(LSOF_SOCKETS);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].pid, 4711);
        assert_eq!(records[0].command, "ChatGPT");
        assert_eq!(records[0].local, "127.0.0.1:52341".parse().unwrap());
        assert_eq!(records[0].remote, Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(records[1].local, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(records[1].remote, None);
        assert_eq!(records[2].local, "[::1]:9000".parse().unwrap());
    }

    #[test]
    fn parser_ignores_non_network_and_malformed_lines() {
        let output = "p1\ncapp\nnKQUEUE\nnnot-an-address\nn*:0\nq\nn1.2.3.4:99->";
        let records = parse_lsof_sockets(output);
        assert!(records.is_empty(), "{records:?}");
        // 没有 pid 的 n 行不产生记录
        assert!(parse_lsof_sockets("cfoo\nn1.2.3.4:80").is_empty());
    }

    #[test]
    fn parses_executable_path() {
        assert_eq!(
            parse_lsof_path("p4711\nn/Applications/ChatGPT.app/Contents/MacOS/ChatGPT\n"),
            Some(PathBuf::from(
                "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
            ))
        );
        assert_eq!(parse_lsof_path("p1\nnKQUEUE\n"), None);
    }

    #[test]
    fn app_bundle_and_names_are_derived_from_path() {
        let matched = ProcessMatch::new(
            4711,
            "ChatGPT",
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        );
        assert_eq!(
            matched.app_bundle(),
            Some(Path::new("/Applications/ChatGPT.app"))
        );
        assert_eq!(matched.app_name().as_deref(), Some("ChatGPT"));
        assert_eq!(matched.display_name(), "ChatGPT");
        assert!(matched.matches_app("ChatGPT"));
        assert!(matched.matches_app("chatgpt.app"));
        assert!(!matched.matches_app("Gemini"));
        assert!(matched.matches_path_prefix(Path::new("/Applications")));
    }

    #[test]
    fn command_line_tool_without_bundle_still_matches() {
        let matched = ProcessMatch::new(42, "curl", "/usr/bin/curl");
        assert!(matched.app_bundle().is_none());
        assert_eq!(matched.display_name(), "curl");
        assert!(matched.matches_app("curl"));
        assert!(!matched.matches_app("ChatGPT"));
    }

    #[test]
    fn resolver_runs_two_lsof_queries_and_returns_app_path() {
        let exec = Arc::new(ScriptedExecutor::new(vec![
            Ok(LSOF_SOCKETS.to_owned()),
            Ok("p4711\nn/Applications/ChatGPT.app/Contents/MacOS/ChatGPT\n".to_owned()),
        ]));
        let resolver = MacProcessResolver::with_executor(exec.clone());
        let matched = resolver.resolve(&key("chatgpt")).unwrap().unwrap();
        assert_eq!(matched.pid, 4711);
        assert!(matched.matches_app("ChatGPT"));
        let calls = exec.calls();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].1.iter().any(|arg| arg == "-iTCP:52341"));
        assert!(calls[1].1.iter().any(|arg| arg == "4711"));
    }

    #[test]
    fn resolver_matches_by_port_when_remote_unknown() {
        // 只给端口时，`*:8080` 与 `127.0.0.1:52341` 都能被端口命中；
        // 取第一条同端口的记录，符合「先到先得」的确定性行为。
        let exec = Arc::new(ScriptedExecutor::new(vec![
            Ok("p9\ncnode\nn*:1080\n".to_owned()),
            Ok("p9\nn/opt/homebrew/bin/node\n".to_owned()),
        ]));
        let resolver = MacProcessResolver::with_executor(exec);
        let matched = resolver.resolve(&key("port")).unwrap().unwrap();
        assert_eq!(matched.command, "node");
        assert_eq!(matched.executable, PathBuf::from("/opt/homebrew/bin/node"));
    }

    #[test]
    fn resolver_returns_none_when_process_is_gone() {
        let exec = Arc::new(ScriptedExecutor::new(vec![
            Ok("p4711\ncChatGPT\nn127.0.0.1:52341->127.0.0.1:1080\n".to_owned()),
            Err(PlatformError::Unsupported("no such process".into())),
        ]));
        let resolver = MacProcessResolver::with_executor(exec);
        let matched = resolver.resolve(&key("chatgpt")).unwrap().unwrap();
        // 路径查不到时退化为命令名，而不是整体失败
        assert_eq!(matched.executable, PathBuf::from("ChatGPT"));
    }

    #[test]
    fn resolver_failure_propagates_as_platform_error() {
        let exec = Arc::new(ScriptedExecutor::new(vec![Err(
            PlatformError::Unsupported("lsof missing".into()),
        )]));
        let resolver = MacProcessResolver::with_executor(exec);
        assert!(resolver.resolve(&key("port")).is_err());
    }

    #[test]
    fn cache_hits_and_expires() {
        use std::sync::atomic::{AtomicU32, Ordering};

        #[derive(Default)]
        struct CountingResolver(AtomicU32);

        impl ProcessResolver for CountingResolver {
            fn resolve(&self, _: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
                let pid = self.0.fetch_add(1, Ordering::Relaxed) + 1;
                Ok(Some(ProcessMatch::new(pid, "test", "/bin/test")))
            }
        }

        let cache = CachedProcessResolver::new(
            Arc::new(CountingResolver::default()),
            Duration::from_secs(3),
            1,
        );
        let socket = key("port");
        let lookup = || cache.resolve(&socket).unwrap().unwrap().pid;
        let started = Instant::now();
        assert_eq!(lookup(), 1);
        assert_eq!(lookup(), 1);
        let deadline = cache.entries.lock().unwrap()[&socket].expires;
        assert!(deadline >= started + Duration::from_secs(3));
        assert!(deadline <= Instant::now() + Duration::from_secs(3));
        // Set the expiry to the current instant to exercise the TTL without a wall-clock sleep.
        cache
            .entries
            .lock()
            .unwrap()
            .get_mut(&socket)
            .unwrap()
            .expires = Instant::now();
        assert_eq!(lookup(), 2);
        assert_eq!(cache.resolve(&key("chatgpt")).unwrap().unwrap().pid, 3);
        assert_eq!(lookup(), 4, "capacity eviction discarded the old key");
    }

    #[test]
    fn mock_resolver_is_deterministic() {
        let chatgpt = ProcessMatch::new(
            4711,
            "ChatGPT",
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        );
        let resolver = MockProcessResolver::new()
            .with(key("chatgpt"), chatgpt.clone())
            .with_port(SocketProto::Tcp, 1080, chatgpt.clone());
        assert_eq!(
            resolver.resolve(&key("chatgpt")).unwrap(),
            Some(chatgpt.clone())
        );
        assert_eq!(
            resolver.resolve_port(SocketProto::Tcp, 1080).unwrap(),
            Some(chatgpt)
        );
        assert_eq!(resolver.resolve_port(SocketProto::Udp, 1080).unwrap(), None);
    }

    /// 按顺序返回预设结果的执行器，同时记录每次调用参数。
    struct ScriptedExecutor {
        results: std::sync::Mutex<Vec<Result<String, PlatformError>>>,
        calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }

    impl ScriptedExecutor {
        fn new(results: Vec<Result<String, PlatformError>>) -> Self {
            Self {
                results: std::sync::Mutex::new(results),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandExecutor for ScriptedExecutor {
        fn run(&self, program: &str, args: &[String]) -> Result<String, PlatformError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.to_vec()));
            let mut results = self.results.lock().unwrap();
            if results.is_empty() {
                return Err(PlatformError::Unsupported("no scripted result".into()));
            }
            results.remove(0)
        }
    }
}
