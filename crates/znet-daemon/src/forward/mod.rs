//! 数据面接线：把 Wave 1 的 `znet-stack` 与 `znet-proxy` 真正接到 daemon 上。
//!
//! Wave 1 的 daemon 只做到「读帧 -> 判定 -> 投递」的编排骨架（`dataplane`），
//! 本模块补上判定之后的两条真实数据通路：
//!
//! ```text
//! TCP: TUN 报文 -> TcpTerminator（四元组终结）-> LineRouter（线路）-> 上游 -> 回写 terminator
//! UDP: TUN 报文 -> parse_udp -> UdpNat（会话表 -> Transport）-> 回写完整 IP 包
//! ```
//!
//! 三个关键设计：
//!
//! - [`LineRouter`] 把「命名线路」翻译成真实拨号：`Direct` 走 [`Transport`](znet_transport::Transport)，
//!   `Socks5` / `Http` 走 `znet-proxy` 的客户端（域名目标用 `ATYP=3` / CONNECT
//!   authority 透传，由上游解析）。
//! - **每条连接双向并发**：`split_conn` 拆读 / 写两半，各自一个 task，
//!   避免一个方向的大传输把另一个方向饿死。
//! - **收敛可控**：每条连接登记到 [`ConnectionRegistry`](crate::conns::ConnectionRegistry)，拿到
//!   [`Cancellation`](crate::conns::Cancellation)；场景开关 / 切出口时 registry 取消它，转发 task 立刻退出。
//!
//! 端到端测试全部跑在 `MockTransport` 上：不依赖真实网络与 EasyTier。

mod line;
mod router;
mod tcp_relay;
mod udp_adapter;

pub(crate) use line::DirectFilter;
pub use line::Line;
pub use router::{LineRouter, UdpDialPlan, UrlTestLine};
pub use tcp_relay::{TcpRelay, TcpRelayStats};
pub use udp_adapter::{UdpRegistration, UdpRelay};

#[cfg(test)]
mod tests;
