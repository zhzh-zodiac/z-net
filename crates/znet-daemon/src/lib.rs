//! # znet-daemon
//!
//! 常驻后台服务（Wave 1 / 任务 A3）。
//!
//! Wave 1 交付的是**可运行、可测试的编排骨架**：
//!
//! | 模块 | 职责 |
//! | --- | --- |
//! | [`state`] | 守护进程状态：阶段、TUN、对端/路由、出口、场景、连接计数与配置世代 |
//! | [`dispatch`] | 目的地址分流：旁路 -> 虚拟网 -> 家庭子网 -> 出口接管 -> 栈 |
//! | [`packet`] | 从裸 IP 报文取目的地址（分流第一跳） |
//! | [`dataplane`] | 单 TUN 编排：读帧 -> 判定 -> 投递到 Overlay / Stack |
//! | [`api`] | 控制面协议：`status` / `net routes` / `exit set` / `scene toggle` / `bench` |
//! | [`server`] | UDS 服务端（JSON Lines，连接级容错） |
//!
//! ## 与 `znet-stack` / `znet-proxy` 的接缝
//!
//! 编排层只认 [`znet_transport::Transport`] 与 [`dataplane::PacketSink`]，
//! 因此 Wave 1 就能在没有协议栈的情况下编译、单测；联调时把真实
//! `znet-stack` / `znet-proxy` 装进 [`dataplane::TransportSet`] 即可，无需改动编排逻辑。
//!
//! ## 尚未实现（如实标注）
//!
//! - `serve` 常驻循环的进程入口 / 信号处理（需要真实 TUN 与特权 helper 联调）；
//! - 系统事件监听（切网 / 休眠唤醒）；
//! - 配置落盘与跨设备快照同步（Wave 3）。
//!
//! 这些都不影响编译与现有单测，也不假装已可用。

pub mod api;
pub mod bypass;
pub mod config;
pub mod conns;
pub mod dataplane;
pub mod diagnostics;
pub mod discover;
pub mod dispatch;
pub mod dns_resolver;
pub mod exit_server;
pub mod forward;
pub mod logging;
pub mod metrics;
pub mod packet;
pub mod pipeline;
pub mod runtime;
pub mod server;
pub mod sharing;
pub mod snapshot;
pub mod state;
pub mod web_metrics;

use std::path::PathBuf;

pub use api::{handle, Request, Response};
pub use bypass::{default_vpn_bypass, BypassList, BypassOrigin, BypassRule};
pub use conns::{
    Cancellation, ConnectionId, ConnectionRecord, ConnectionRegistry, ConnectionSnapshot, Converge,
    DnsCachePurge, NoopDnsPurge, RecordingDnsPurge, SystemDnsCachePurge,
    DEFAULT_DNS_FLUSH_DEBOUNCE,
};
pub use dataplane::{DataPlane, DataPlaneStats, FrameSource, PacketSink, TransportSet};
pub use dispatch::{Dispatcher, Egress, DEFAULT_BYPASS};
pub use forward::{Line, LineRouter, TcpRelay, TcpRelayStats, UdpRelay};
pub use server::ControlServer;
pub use sharing::{
    SharedLine, SharingPlan, Socks5UpstreamTransport, ATRUST_DEFAULT_LISTEN, ATRUST_SHARE_PORT,
    DEFAULT_SHARE_PORT,
};
pub use state::{DaemonState, Phase, RouteEntry, SceneToggleOutcome, StatusReport};

/// 环境变量：覆盖本地控制地址。
pub const SOCKET_ENV: &str = "ZNET_SOCKET";

/// 上游 EasyTier 是否已**进程内**接入。
///
/// 当前二进制是否编入 EasyTier 进程内数据面。
pub const OVERLAY_NATIVE_WIRED: bool = cfg!(feature = "easytier-native");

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
