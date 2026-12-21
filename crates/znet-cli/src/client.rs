//! 控制面客户端（同步 Unix socket 或回环 TCP）。
//!
//! 刻意使用同步 socket 而不是 tokio：
//! CLI 是「发一条、读一条、退出」的短命进程，为它拉一个运行时没有意义。
//!
//! 读超时是必须的：daemon 卡死时 CLI 必须自己报错退出，而不是挂在终端上。

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use znet_core::{NetError, NetResult};
use znet_daemon::api::{self, Request, Response};

trait ControlStream: std::io::Read + std::io::Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
}

impl ControlStream for std::net::TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

#[cfg(unix)]
impl ControlStream for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_write_timeout(timeout)
    }
}

/// 单次请求的默认读超时。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// 控制面客户端。
#[derive(Debug, Clone)]
pub struct Client {
    path: PathBuf,
    timeout: Duration,
}

impl Client {
    /// 连接到指定 Unix socket 路径或 `tcp://127.0.0.1:port`。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// 使用平台默认控制地址。
    pub fn with_default_path() -> Self {
        Self::new(znet_daemon::default_socket_path())
    }

    /// 覆盖读超时。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 控制地址。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 发一条请求并读一条响应。
    ///
    /// 连接失败会带出「daemon 是否在跑」的提示：这是 CLI 最常见的失败，
    /// 直接给 `Connection refused` 对使用者没有信息量。
    pub fn call(&self, request: &Request) -> NetResult<Response> {
        let encode = api::encode_request(request)?;
        let speedtest_timeout = match request {
            Request::NetSpeedtest {
                mode,
                duration_secs,
                ..
            } => Some(
                znet_daemon::speedtest::deadline_for(*mode, *duration_secs)
                    + Duration::from_secs(5),
            ),
            _ => None,
        };
        let line = self.exchange_with_read_timeout(&encode, speedtest_timeout)?;
        let response = api::decode_response(&line)?;
        if speedtest_timeout.is_some()
            && !response.is_ok()
            && response.error.as_deref().is_some_and(|error| {
                let error = error.to_ascii_lowercase();
                error.contains("unknown command")
                    || (error.starts_with("protocol error: decode request:")
                        || error.starts_with("decode request:"))
                        && error.contains("unknown variant")
                        && error.contains("net-speedtest")
            })
        {
            return Ok(Response::err("当前 znetd 版本不支持内置测速，请升级服务"));
        }
        Ok(response)
    }

    /// 发一条原始 JSON Lines 请求，返回原始响应行。
    pub fn exchange(&self, request_line: &str) -> NetResult<String> {
        self.exchange_with_read_timeout(request_line, None)
    }

    fn exchange_with_read_timeout(
        &self,
        request_line: &str,
        response_timeout: Option<Duration>,
    ) -> NetResult<String> {
        let stream = self.connect().map_err(|err| {
            NetError::Other(format!(
                "cannot reach z-net daemon at {}: {err} (is `znet-daemon` running?)",
                self.path.display()
            ))
        })?;
        self.exchange_connected(stream, request_line, response_timeout)
    }

    fn connect(&self) -> std::io::Result<Box<dyn ControlStream>> {
        if let Some(addr) = znet_daemon::server::tcp_endpoint(&self.path)? {
            return Ok(Box::new(std::net::TcpStream::connect_timeout(
                &addr,
                self.timeout,
            )?));
        }
        #[cfg(unix)]
        return Ok(Box::new(std::os::unix::net::UnixStream::connect(
            &self.path,
        )?));
        #[cfg(not(unix))]
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "use tcp://127.0.0.1:port for the control address",
        ))
    }

    /// None 仅代表 connect 明确失败。连接后的任何错误都不能触发离线写盘。
    pub(crate) fn call_if_running(&self, request: &Request) -> NetResult<Option<Response>> {
        use std::io::ErrorKind;
        let line = api::encode_request(request)?;
        let stream = match self.connect() {
            Ok(stream) => stream,
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
                return Ok(None)
            }
            Err(e) => return Err(e.into()),
        };
        let reply = self.exchange_connected(stream, &line, None)?;
        api::decode_response(&reply).map(Some)
    }

    fn exchange_connected(
        &self,
        stream: Box<dyn ControlStream>,
        request_line: &str,
        response_timeout: Option<Duration>,
    ) -> NetResult<String> {
        let endpoint = znet_daemon::server::tcp_endpoint(&self.path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut reader = BufReader::new(stream);
        let token = endpoint.and_then(|_| api::control_token(&self.path.to_string_lossy()));
        let mut challenge = String::new();
        let credentials = if let Some(token) = &token {
            std::io::Read::take(&mut reader, 130).read_line(&mut challenge)?;
            Some((
                token.as_str(),
                api::decode_control_challenge(token, &challenge)?,
            ))
        } else {
            None
        };
        let authenticated = credentials
            .map(|(token, nonce)| api::authenticate_control_request(token, nonce, request_line));
        reader
            .get_mut()
            .write_all(authenticated.as_deref().unwrap_or(request_line).as_bytes())?;
        reader.get_mut().flush()?;

        if let Some(timeout) = response_timeout {
            reader.get_mut().set_read_timeout(Some(timeout))?;
        }
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|err| {
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut
            {
                NetError::Timeout(format!(
                    "daemon did not respond within {:?}",
                    response_timeout.unwrap_or(self.timeout)
                ))
            } else {
                NetError::Io(err)
            }
        })?;
        if read == 0 {
            return Err(NetError::Other(
                "daemon closed the control connection without a response".into(),
            ));
        }
        if let Some((token, nonce)) = credentials {
            let payload = api::authenticate_control_response(token, nonce, &line)?;
            return Ok(format!("{payload}\n"));
        }
        if endpoint.is_some()
            && line
                .trim_end()
                .split_once(' ')
                .is_some_and(|(proof, nonce)| {
                    [proof, nonce].iter().all(|field| {
                        field.len() == 64 && field.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                })
        {
            return Err(NetError::Protocol(
                "TCP daemon requires ZNET_CONTROL_TOKEN or access to the Windows service token"
                    .into(),
            ));
        }
        Ok(line)
    }

    /// 控制面往返压测。
    ///
    /// 只测 **控制面 RTT**（一次 `ping` 往返），不测数据面吞吐——数据面压测需要
    /// 真实 TUN 与协议栈，属于联调阶段的工作。这里如实标注测量对象。
    pub fn bench(&self, rounds: u32) -> NetResult<BenchReport> {
        if rounds == 0 {
            return Err(NetError::InvalidTarget("rounds must be > 0".into()));
        }
        let mut samples = Vec::with_capacity(rounds as usize);
        for _ in 0..rounds {
            let started = Instant::now();
            let response = self.call(&Request::Ping)?;
            if !response.is_ok() {
                return Err(NetError::Protocol(format!(
                    "daemon rejected ping: {:?}",
                    response.error
                )));
            }
            samples.push(started.elapsed());
        }
        Ok(BenchReport::from_samples(rounds, samples))
    }
}

/// 压测结果（微秒）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchReport {
    pub rounds: u32,
    pub min_us: u128,
    pub max_us: u128,
    pub avg_us: u128,
    pub total_us: u128,
}

impl BenchReport {
    fn from_samples(rounds: u32, samples: Vec<Duration>) -> Self {
        let total: Duration = samples.iter().sum();
        let min = samples.iter().min().copied().unwrap_or_default();
        let max = samples.iter().max().copied().unwrap_or_default();
        let avg = total / samples.len().max(1) as u32;
        Self {
            rounds,
            min_us: min.as_micros(),
            max_us: max.as_micros(),
            avg_us: avg.as_micros(),
            total_us: total.as_micros(),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Arc;

    use znet_daemon::{DaemonState, Phase};

    fn socket_path(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "znet-cli-test-{}-{}-{}.sock",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        path
    }

    fn state() -> Arc<DaemonState> {
        let state = DaemonState::new().with_outbounds([znet_core::Outbound::Direct(
            znet_core::DirectOutbound::new("direct"),
        )]);
        state.set_phase(Phase::Running);
        Arc::new(state)
    }

    /// 先在测试线程 bind，避免客户端抢在后台线程之前连接（竞态）。
    fn bind_daemon(path: &Path) -> std::os::unix::net::UnixListener {
        let _ = std::fs::remove_file(path);
        std::os::unix::net::UnixListener::bind(path).unwrap()
    }

    /// 用 std 起一个极简 daemon（协议与真实 daemon 完全相同），跑在后台线程里。
    fn spawn_fake_daemon(
        listener: std::os::unix::net::UnixListener,
        state: Arc<DaemonState>,
        requests: usize,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut handled = 0;
            while handled < requests {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                // bench 会开多条连接：每条连接可能带多条请求
                let reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                for line in reader.lines() {
                    let Ok(line) = line else { return };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let response = match api::decode_request(&line) {
                        Ok(request) => api::handle(&state, &request),
                        Err(err) => Response::err(err.to_string()),
                    };
                    let encoded = api::encode_response(&response).unwrap();
                    writer.write_all(encoded.as_bytes()).unwrap();
                    writer.flush().unwrap();
                    handled += 1;
                }
            }
        })
    }

    #[test]
    fn calls_status_and_exit_set() {
        let path = socket_path("status");
        let state = state();
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, Arc::clone(&state), 2);

        let client = Client::new(path.clone());
        let status = client.call(&Request::Status).unwrap();
        assert!(status.is_ok());
        assert_eq!(status.data.unwrap()["phase"], "running");

        let exit = client
            .call(&Request::ExitSet {
                outbound: "direct".into(),
            })
            .unwrap();
        assert!(exit.is_ok());
        assert_eq!(state.exit().as_deref(), Some("direct"));

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bench_measures_round_trips() {
        let path = socket_path("bench");
        let state = state();
        // 每条 ping 一条连接
        let listener = bind_daemon(&path);
        let handle = spawn_fake_daemon(listener, state, 5);

        let report = Client::new(path.clone()).bench(5).unwrap();
        assert_eq!(report.rounds, 5);
        assert!(report.min_us <= report.max_us);
        assert!(report.avg_us >= report.min_us);
        assert!(report.total_us >= report.max_us);

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_daemon_is_reported_clearly() {
        let client = Client::new(socket_path("missing"));
        let err = client.call(&Request::Status).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("cannot reach z-net daemon"), "{text}");
        assert!(text.contains("znet-daemon"), "{text}");
    }

    #[test]
    fn timeout_is_classified() {
        // 起一个只 accept 不回复的服务端
        let path = socket_path("hang");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_millis(300));
                drop(stream);
            }
        });

        let client = Client::new(path.clone()).with_timeout(Duration::from_millis(50));
        let err = client.call(&Request::Status).unwrap_err();
        assert!(matches!(err, NetError::Timeout(_)), "{err}");

        handle.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bench_rejects_zero_rounds() {
        let client = Client::new(socket_path("zero"));
        assert!(client.bench(0).is_err());
    }

    #[test]
    fn default_path_matches_daemon() {
        let client = Client::with_default_path();
        assert_eq!(client.path(), znet_daemon::default_socket_path());
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;

    #[test]
    fn client_calls_loopback_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut request)
                .unwrap();
            assert!(request.contains("ping"));
            stream.write_all(b"{\"ok\":true,\"data\":null}\n").unwrap();
        });
        let response = Client::new(format!("tcp://{addr}"))
            .call(&Request::Ping)
            .unwrap();
        assert!(response.is_ok());
        worker.join().unwrap();
    }
}
