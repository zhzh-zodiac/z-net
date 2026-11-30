//! 本地控制 API 的 UDS 服务端。
//!
//! 走 Unix Domain Socket 而不是 TCP：控制面能改出口、切场景、触发退出，
//! 绝不能暴露到网络上（`ARCHITECTURE.md` §4 桌面端 UDS / NamedPipe）。
//!
//! 协议是一问一答的 JSON Lines：客户端写一行请求、服务端回一行响应，
//! 同一连接可连续发多条（`znet-cli bench` 就靠这个测 RTT）。
//!
//! 连接处理**逐条容错**：单条畸形请求只回一个 `ok=false`，不影响后续请求，
//! 也不会让 daemon 退出——控制面可用性优先于严格性。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::api::{self, Response};
use crate::state::DaemonState;

/// 控制服务端。
#[derive(Debug, Clone)]
pub struct ControlServer {
    path: PathBuf,
}

impl ControlServer {
    /// 绑定到指定 socket 路径。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// socket 路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 绑定监听器；自动清掉崩溃残留的旧 socket 文件。
    fn bind(&self) -> std::io::Result<UnixListener> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            // 文件存在但删不掉（权限 / 不是 socket）：宁可报错也不要 bind 到错误位置。
            Err(err) => return Err(err),
        }
        UnixListener::bind(&self.path)
    }

    /// 只服务一个连接（测试与一次性脚本用）。
    pub async fn run_once(&self, state: Arc<DaemonState>) -> std::io::Result<()> {
        let listener = self.bind()?;
        let (stream, _) = listener.accept().await?;
        serve_connection(stream, state).await
    }

    /// 常驻服务：每个连接一个 task。
    pub async fn serve(self, state: Arc<DaemonState>) -> std::io::Result<()> {
        let listener = self.bind()?;
        loop {
            let (stream, _) = listener.accept().await?;
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                // 连接级错误不应影响其它客户端。
                let _ = serve_connection(stream, state).await;
            });
        }
    }
}

/// 处理一条连接上的全部请求，直到客户端关闭。
pub async fn serve_connection(stream: UnixStream, state: Arc<DaemonState>) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let response = match api::decode_request(&line) {
            Ok(request) => api::handle_async(&state, &request).await,
            Err(err) => Response::err(err.to_string()),
        };
        let encoded = api::encode_response(&response).map_err(std::io::Error::other)?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        std::fs::write(&path, b"stale").unwrap();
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
