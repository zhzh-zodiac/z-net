//! # znet-transport
//!
//! z-net 的**唯一传输接缝**。
//!
//! 无论目标是本机 `127.0.0.1:1080`、公网代理节点，还是 EasyTier 虚拟 IP，
//! 代理引擎都通过同一套接口建连（见 `ARCHITECTURE.md` §3.1）：
//!
//! ```text
//! Transport::dial  -> Box<dyn StreamConn>      // TCP
//! Transport::listen -> Box<dyn StreamAcceptor> // TCP 监听
//! Transport::bind_udp -> Box<dyn Datagram>     // UDP
//! ```
//!
//! Wave 0 只落**契约**：traits + boxed future + 类型别名。
//! `OsTransport` / `OverlayTransport` / `MockTransport` 的具体实现在 Wave 1（任务 C1/A1）。
//!
//! ## 为什么用 boxed future 而不是 `async fn` in trait
//!
//! `Transport` 与 `StreamConn` 都必须能作为 `dyn` 存在（多线路并存、传输层二选一），
//! 而 `async fn` in trait 产出的 future 不带 `auto` trait bound，不能进 trait object。
//! 引入 `async-trait` 只为一个签名不划算，因此沿用 `surge/surge-rs/crates/rea-net`
//! 的做法：手写 [`BoxFuture`] 别名，同时满足 dyn-safe 与零额外依赖。

mod datagram;
mod mock;
mod os;
mod platform_network;
mod prefixed;
mod resolver;
mod stream;
mod transport;

pub use datagram::{require_endpoint, Datagram};
pub use mock::{MockNet, MockTransport};
pub use os::{InterfaceBinding, OsTransport, DEFAULT_LISTEN_BACKLOG};
pub use platform_network::{NoopPlatformNetwork, PlatformNetwork};
pub use prefixed::PrefixedConn;
pub use resolver::{resolve_server, HostResolver, StaticHostResolver};
pub use stream::{
    BoxStreamAcceptor, BoxStreamConn, ReadHalfConn, StreamAcceptor, StreamConn, WriteHalfConn,
};
pub use transport::Transport;

use std::future::Future;
use std::pin::Pin;

/// dyn-safe 的 boxed future。`BoxFuture<'a, T>` 即 `Pin<Box<dyn Future<Output = T> + Send + 'a>>`。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 装箱后的传输实现——多线路并行时上层按名字持有。
pub type BoxTransport = Box<dyn Transport>;
/// 装箱后的 UDP 通道。
pub type BoxDatagram = Box<dyn Datagram>;
