//! # znet-core
//!
//! z-net 的公共契约层：只放**数据结构与错误类型**，不含任何 I/O、平台相关或协议实现。
//!
//! Wave 0 锁定的四个核心类型（见 `z-net/TASKS.md` §2）：
//!
//! - [`Endpoint`]：统一寻址——走 EasyTier 虚拟 Socket，还是走系统物理网卡 / 回环。
//! - [`Target`]：拨号目标——已解析的 IP:Port，或需要远端解析的域名 + 端口。
//! - [`Outbound`]：命名线路——`Direct` / `Socks5` / `Http` / `AnyTls` / `PeerExit`。
//! - [`SceneRuleGroup`]：场景规则组——带 `enabled` 热开关位，开关变化由上层热更新。
//!
//! 统一错误类型见 [`NetError`]。

mod endpoint;
mod error;
mod outbound;
mod scene;
mod server_addr;
mod target;

pub use endpoint::Endpoint;
pub use error::{ErrorKind, NetError, NetResult};
pub use outbound::{
    AnyTlsOutbound, DirectOutbound, HttpOutbound, Hysteria2Outbound, Outbound, OutboundKind,
    PeerExitOutbound, ShadowsocksOutbound, Socks5Outbound, TrojanOutbound, VlessOutbound,
    VmessOutbound, DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT,
    DEFAULT_REMOTE_CONTROL_PORT, DEFAULT_SPEEDTEST_PORT,
};
pub use scene::{SceneGroup, SceneGroupSource, SceneRuleGroup};
pub use server_addr::ServerAddr;
pub use target::Target;
