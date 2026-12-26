//! # znet-stack
//!
//! 用户态网络栈（Wave 1 / 任务 C2）。
//!
//! 三个模块，各自只做一件事：
//!
//! - [`tcp`]：`smoltcp` + `AnyIP` 的 **四元组** TCP 终结器。修复了参考实现
//!   `surge/surge-rs/crates/rea-tcpip` 按 `(dst_ip, dst_port)` 去重导致
//!   「同一目标并发连接丢 SYN」的缺陷：每个不同四元组各自建监听 socket。
//! - [`udp`]：TUN 侧 UDP 报文的纯编解码，含 1200 字节载荷上限与超 MTU 显式报错。
//! - [`nat`]：UDP NAT 会话表，每个四元组独立出站通道，经 `Transport` 转发。
//! - [`device`]：把 IP 报文队列包装成 smoltcp 的 `phy::Device`。
//!
//! - [`dns`]：Wave 2 的客户端 `fake-ip` DNS（1~5 s 短 TTL）+ `fake-ip-filter`
//!   白名单，附标准 DNS 报文的 A/AAAA 编解码。

pub mod device;
pub mod dns;
pub mod error;
mod limits;
pub mod nat;
pub mod tcp;
pub mod udp;

pub use device::{QueueDevice, DEFAULT_MTU};
pub use error::StackError;
pub use limits::StackLimits;
pub use nat::{UdpKey, UdpNat, DEFAULT_IDLE_TIMEOUT_MILLIS};
pub use tcp::{FourTuple, TcpEvent, TcpTerminator, LISTEN_TIMEOUT_MILLIS, SOCKET_BUF};
pub use udp::{build_udp, build_udp_with_mtu, parse_udp, UdpDatagram, UDP_MTU};
pub use smoltcp::iface::SocketHandle;
