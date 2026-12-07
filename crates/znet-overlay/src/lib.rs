//! # znet-overlay
//!
//! EasyTier 覆盖网适配层（Wave 1 / 任务 A1）。
//!
//! 职责边界（`ARCHITECTURE.md` §2.1 / §3.2）：
//!
//! - **配置生成**：[`EasyTierConfig`] 产出 `no-tun` 配置（CLI 参数或 `config.toml`），
//!   EasyTier 必须以 `no-tun` 运行，系统只保留 z-net 自己的唯一一个 TUN；
//! - **实例生命周期**：[`EasyTierInstance`] 封装启动 / 停止 / 重启，启动前强制校验配置；
//! - **对端与子网路由**：[`PeerInfo`] / [`OverlayRoutes`] 读取对端 VIP 与旁路由发布的
//!   子网 CIDR，并按「虚拟网 > 家庭子网 > 0.0.0.0/1 + 128.0.0.0/1」确定优先级；
//! - **传输桥接**：[`OverlayTransport`] 把 EasyTier 虚拟 Socket 桥接成
//!   [`znet_transport::Transport`]，供 `znet-proxy` 以统一接口拨号。
//!
//! ## 三条可选接入路径
//!
//! 1. **子进程（当前真机可用）**：[`SubprocessEasyTierProvider`] 把上游发行版
//!    `easytier-core --no-tun --socks5 127.0.0.1:<port>` 作为外部进程运行，
//!    用 [`ProcessEasyTierCli`] 读 `easytier-cli` 的 JSON 拿对端与子网路由，
//!    再用内置 SOCKS5 门户完成覆盖网 TCP/UDP 拨号。关闭 native feature 时
//!    不需要构建上游或安装 `protoc`。
//! 2. **进程内嵌入（`easytier-native`）**：直接使用 EasyTier v2.7.1 的
//!    `InstanceManager` 与虚拟 TCP/UDP Socket；构建期需要 `protoc`。
//! 3. **内存 Mock**：[`mock`] 让 `OverlayTransport`、`znet-daemon` 的测试
//!    完全脱离 EasyTier 运行。

mod cli_json;
mod config;
mod instance;
pub mod mock;
#[cfg(feature = "easytier-native")]
pub mod native;
mod provider;
mod routes;
mod socks5;
mod subprocess;
mod transport;

pub use cli_json::{
    parse_node_info, parse_node_ipv4, parse_peers_json, parse_routes_json, LocalNodeInfo,
};
pub use config::{EasyTierConfig, PeerScheme, PeerUri, DEFAULT_MTU, DEFAULT_RPC_PORTAL};
pub use instance::EasyTierInstance;
#[cfg(feature = "easytier-native")]
pub use native::{NativeDataPlane, NativeEasyTierProvider};
pub use provider::{EasyTierProvider, OverlayDataPlane, OverlayStatus, PeerCost, PeerId, PeerInfo};
pub use routes::{
    parse_cidr, OverlayRoutes, RouteKind, SubnetRoute, CAPTURE_ROUTE_A, CAPTURE_ROUTE_B,
};
pub use subprocess::{
    core_args, EasyTierCli, ProcessEasyTierCli, SubprocessDataPlane, SubprocessEasyTierProvider,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_READINESS_TIMEOUT, DEFAULT_SHUTDOWN_TIMEOUT,
    DEFAULT_SOCKS5_PORT,
};
pub use transport::{OverlayOsTransport, OverlayTransport, OVERLAY_TRANSPORT_NAME};

/// 架构要求的 EasyTier 目标版本（需 git 依赖）。
pub const EASYTIER_TARGET_VERSION: &str = "2.7";
