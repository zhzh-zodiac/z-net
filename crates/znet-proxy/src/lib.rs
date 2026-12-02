//! # znet-proxy
//!
//! 出站与出口协议（Wave 1 / 任务 C3）。
//!
//! 所有实现**完全基于** [`znet_transport`] 的 `Transport` / `StreamConn` /
//! `StreamAcceptor` / `Datagram`，没有一处写死 `TokioTcp` / `TcpListener`。
//! 因此同一份协议代码可以跑在：
//!
//! - `OsTransport`：本机 `docker-atrust`、旁路由、公网直连；
//! - `OverlayTransport`（`znet-overlay`）：EasyTier 虚拟 Socket；
//! - `MockTransport`：脱离 EasyTier 的全链路测试。
//!
//! 模块：
//!
//! - [`socks5`]：TCP `CONNECT` + UDP `ASSOCIATE`，客户端与服务端，ATYP 1/3/4。
//! - [`http`]：HTTP `CONNECT` 客户端与服务端（含响应后预读保留）。
//! - [`exit`]：出口多端口分发与准入控制（端口 → 协议/线路 + 对端白名单）。
//! - [`relay`]：`split_conn` 上的双向并发转发。
//! - [`rules`]：多 Outbound 规则引擎（域名 / IP / 进程 + 场景 `enabled` 开关 + 热替换）。
//! - [`anytls`]：AnyTLS v2 TCP 客户端与 UoT v2 UDP（Wave 2）。
//! - [`urltest`]：URLTest 自动测速选优（并发探测 + 缓存 + 失败剔除）。
//!
//! 所有模块依然只依赖 [`znet_transport`] 的抽象，不写死任何系统 socket。

pub mod anytls;
pub mod exit;
pub mod hysteria2;
pub mod http;
pub mod relay;
pub mod rules;
pub mod socks5;
pub mod ss;
pub mod trojan;
pub mod tls;
pub mod urltest;
pub mod vmess;
pub mod ws;

mod util;

pub use exit::{ExitDispatcher, ExitProtocol, ExitRoute};
pub use http::{HttpConnectClient, HttpConnectServer, ProxyAuth};
pub use relay::relay_bidirectional;
pub use socks5::{Auth, Socks5Client, Socks5Request, Socks5Server, Socks5UdpAssociation};
pub use ss::{CipherMethod, SsClient};
pub use trojan::TrojanClient;
pub use vmess::VmessClient;
