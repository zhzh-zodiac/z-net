//! # znet-overlay
//!
//! EasyTier 覆盖网适配层。
//!
//! 职责边界（`ARCHITECTURE.md` §2.1 / §3.2）：
//!
//! - **配置生成**：[`EasyTierConfig`] 默认产出原生双 TUN 配置（`no_tun = false`、
//!   `bind_device = true`、`accept_dns = false`），由官方 `easytier-core` 自行管理覆盖网网卡与路由；
//! - **实例生命周期**：[`EasyTierInstance`] 与 [`SubprocessEasyTierProvider`] 封装托管子进程的
//!   启动 / 停止 / 重启与存活检测；
//! - **对端与子网路由**：[`PeerInfo`] / [`OverlayRoutes`] 经 [`ProcessEasyTierCli`] 读取对端 VIP
//!   与旁路由发布的子网 CIDR；
//! - **传输桥接**：[`OverlayOsTransport`] 强绑定 EasyTier 原生 TUN 接口索引并实现
//!   [`znet_transport::Transport`]（未就绪或断线时触发防环路快速失败），[`OverlayTransport`]
//!   保留用于兼容/Mock 数据面测试。

mod cli_json;
mod config;
mod instance;
pub mod mock;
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

/// CI 打包与默认兼容的 EasyTier 目标版本（同步 `.github/workflows/release.yml`）。
pub const EASYTIER_TARGET_VERSION: &str = "2.6.4";
