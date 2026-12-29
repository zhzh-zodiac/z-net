//! # znet-daemon
//!
//! z-net 常驻后台服务：双 TUN 解耦编排、代理数据面、连接注册表、控制 API、订阅调度与覆盖网托管。
//!
//! - 流量指标与持久化已拆分为独立 crate `znet-metrics`（经 [`metrics`] 重导出）；
//! - 自发现与健康预警已拆分为独立 crate `znet-diagnostics`（经 [`diagnostics`] 重导出）。

pub mod api;
pub mod bypass;
pub mod config;
pub mod conns;
pub mod desktop_links;
pub use znet_diagnostics as diagnostics;
pub mod discover;
pub mod dns_resolver;
pub mod exit_server;
pub mod forward;
pub mod logging;
pub use server::mobile_gateway;
pub use znet_metrics as metrics;
pub mod handoff;
pub mod pipeline;
pub mod private_state;
pub mod runtime;
pub mod server;
pub mod sharing;
pub mod snapshot;
pub mod speedtest;
pub mod state;
pub mod sync;
pub mod web_metrics;

use std::path::PathBuf;

pub use api::{handle, Request, Response};
pub use bypass::{default_vpn_bypass, BypassList, BypassOrigin, BypassRule, DEFAULT_BYPASS};
pub use conns::{
    Cancellation, ConnectionId, ConnectionRecord, ConnectionRegistry, ConnectionSnapshot, Converge,
    DnsCachePurge, NoopDnsPurge, RecordingDnsPurge, SystemDnsCachePurge,
    DEFAULT_DNS_FLUSH_DEBOUNCE,
};
pub use forward::{Line, LineRouter, TcpRelay, TcpRelayStats, UdpRelay};
pub use server::ControlServer;
pub use sharing::{
    SharedLine, SharingPlan, Socks5UpstreamTransport, ATRUST_DEFAULT_LISTEN, ATRUST_SHARE_PORT,
    DEFAULT_SHARE_PORT,
};
pub use state::{DaemonState, Phase, RouteEntry, SceneToggleOutcome, StatusReport};

/// 环境变量：覆盖本地控制地址。
pub const SOCKET_ENV: &str = "ZNET_SOCKET";

/// 上游 EasyTier 是否已进程内静态嵌入（当前固定为 `false`，桌面与 Linux 统一托管官方子进程）。
pub const OVERLAY_NATIVE_WIRED: bool = false;

/// 默认本地控制地址。
///
/// 优先读 [`SOCKET_ENV`]；Unix 默认使用临时目录中的 UDS，Windows 默认使用
/// `tcp://127.0.0.1:17777`，保证 CLI 与 daemon 两个进程
/// 用同一条规则能算出同一路径。
///
/// 发布形态应由特权 helper 把路径固定到 `/var/run/znet/daemon.sock`，
/// 这里不写死系统目录是为了让 Wave 1 的非特权联调直接可用。
pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var(SOCKET_ENV) {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from("tcp://127.0.0.1:17777")
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir().join("znet-daemon.sock")
    }
}

/// 本 crate 的能力声明，供 `znet-cli status` 如实展示。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// 控制面 API 是否可用（Wave 1：是）。
    pub control_api: bool,
    /// 真实 TUN 是否可用（取决于平台实现）。
    pub tun: bool,
    /// EasyTier 真实数据面是否接入（Wave 1：否）。
    pub overlay_native: bool,
}

impl Capabilities {
    /// 当前编译产物的能力。
    pub fn current() -> Self {
        Self {
            control_api: true,
            tun: znet_platform::tun_available(),
            overlay_native: crate::OVERLAY_NATIVE_WIRED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_defaults_to_temp_dir() {
        // 注意：不读取/写入真实环境变量，避免测试之间互相影响。
        let path = default_socket_path();
        #[cfg(unix)]
        {
            assert!(path.is_absolute() || path.ends_with("znet-daemon.sock"));
            assert!(path.to_string_lossy().contains("znet"));
        }
        #[cfg(not(unix))]
        {
            assert_eq!(path.to_string_lossy(), "tcp://127.0.0.1:17777");
        }
    }

    #[test]
    fn capabilities_are_honest() {
        let caps = Capabilities::current();
        assert!(caps.control_api);
        assert_eq!(caps.overlay_native, OVERLAY_NATIVE_WIRED);
        assert_eq!(caps.tun, znet_platform::tun_available());
    }
}

pub mod subscriptions;
