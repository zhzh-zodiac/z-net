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

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;

use crate::api::{self, Response};
use crate::state::DaemonState;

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

#[derive(Debug, Clone)]
pub struct ControlServer {
    path: PathBuf,
    allow_non_root: bool,
}

impl ControlServer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            allow_non_root: false,
        }
    }
    pub fn allow_non_root(mut self, allow: bool) -> Self {
        self.allow_non_root = allow;
        self
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn bind_unix(&self) -> std::io::Result<UnixListener> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Serialize stale-socket recovery, including concurrent process starts.
        use nix::fcntl::{Flock, FlockArg};
        use std::os::unix::fs::FileTypeExt;
        let mut lock_path = self.path.as_os_str().to_owned();
        lock_path.push(".lock");
        let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(lock_path)?;
        let _lock = Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_,e)| std::io::Error::from(e))?;
        let listener = match UnixListener::bind(&self.path) {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                if !std::fs::symlink_metadata(&self.path)?.file_type().is_socket() {
                    return Err(err);
                }
                match std::os::unix::net::UnixStream::connect(&self.path) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(&self.path)?;
                        UnixListener::bind(&self.path)?
                    }
                    _ => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };
        if self.allow_non_root {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o666))?;
        }
        Ok(listener)
    }

    pub async fn bind(&self) -> std::io::Result<BoundControlServer> {
        if let Some(addr) = tcp_endpoint(&self.path)? {
            return Ok(BoundControlServer::Tcp(TcpListener::bind(addr).await?));
        }
        #[cfg(unix)]
        { self.bind_unix().map(BoundControlServer::Unix) }
        #[cfg(not(unix))]
        { Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"use tcp://127.0.0.1:port for the control address")) }
    }

    pub async fn run_once(&self, state: Arc<DaemonState>) -> std::io::Result<()> {
        self.bind().await?.accept(state).await?.await?
    }

    pub async fn serve(self, state: Arc<DaemonState>) -> std::io::Result<()> {
        self.bind().await?.serve(state).await
    }
}

pub enum BoundControlServer {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl BoundControlServer {
    async fn accept(&self, state: Arc<DaemonState>) -> std::io::Result<tokio::task::JoinHandle<std::io::Result<()>>> {
        Ok(match self {
            Self::Tcp(listener) => tokio::spawn(serve_connection(listener.accept().await?.0,state)),
            #[cfg(unix)]
            Self::Unix(listener) => tokio::spawn(serve_connection(listener.accept().await?.0,state)),
        })
    }
    pub async fn serve(self, state: Arc<DaemonState>) -> std::io::Result<()> {
        loop {
            if let Err(err) = self.accept(state.clone()).await {
                // 瞬时错误（例如 EMFILE 打开文件数短暂耗尽、ECONNABORTED 客户端提前断开）
                // 绝不能退出循环关闭控制面监听 socket，否则主进程活着但控制面永久失联。
                crate::logging::warn(
                    "control-server",
                    format!("accept failed ({err}); backing off 100ms"),
                );
                eprintln!("znetd: warning: control server accept failed ({err}); retrying");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serve JSON Lines on either local transport.
pub async fn serve_connection<S>(stream: S, state: Arc<DaemonState>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = match api::decode_request(&line) {
            Ok(request) => api::handle_async_shared(Arc::clone(&state), request).await,
            Err(err) => Response::err(err.to_string()),
        };
        let encoded = api::encode_response(&response).map_err(std::io::Error::other)?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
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

    #[tokio::test]
    async fn service_socket_allows_local_users() {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path("permissions");
        let server = ControlServer::new(&path).allow_non_root(true);
        let listener = server.bind_unix().unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);
        drop(listener);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn second_bind_preserves_live_listener_and_recovers_stale_socket() {
        let path = socket_path("singleton");
        let server = ControlServer::new(&path);
        let first = server.bind().await.unwrap();
        assert!(server.bind().await.is_err());
        assert!(UnixStream::connect(&path).await.is_ok());
        drop(first);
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
        let config = crate::config::ZnetConfig::parse(r#"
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
"#).unwrap();
        let runtime = crate::runtime::Runtime::build(config, Arc::new(znet_transport::MockTransport::new())).unwrap();
        let state = Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)));

        let client = async {
            let stream = UnixStream::connect(&path).await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            for (request, expected) in [
                (Request::SceneGroupList { include_rules: true }, Some(serde_json::json!("DOMAIN,example.test"))),
                (Request::SceneGroupToggle { id: "Manual".into(), enabled: None }, None),
                (Request::SceneGroupSubToggle { group_id: "manual".into(), scene_id: "child".into(), enabled: None }, None),
                (Request::Status, Some(serde_json::json!(false))),
            ] {
                writer.write_all(encode_request(&request).unwrap().as_bytes()).await.unwrap();
                let response = api::decode_response(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert!(response.ok, "{response:?}");
                let data = response.data.unwrap();
                match request {
                    Request::SceneGroupList { .. } => assert_eq!(Some(data[0]["scenes"][0]["rules"][0].clone()), expected),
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
    async fn serves_tcp_on_loopback() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let server = ControlServer::new(format!("tcp://{addr}"));
        let state = Arc::new(DaemonState::new());
        let task = tokio::spawn(async move { server.run_once(state).await });
        let mut stream = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return stream,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
                }
            }
        })
        .await
        .expect("TCP control server did not bind");
        stream
            .write_all(api::encode_request(&Request::Ping).unwrap().as_bytes())
            .await
            .unwrap();
        let mut lines = BufReader::new(stream).lines();
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(api::decode_response(&line).unwrap().is_ok());
        drop(lines);
        task.await.unwrap().unwrap();
    }
}
