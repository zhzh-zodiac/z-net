use znet_core::{Endpoint, NetResult};

use crate::datagram::Datagram;
use crate::stream::{BoxStreamAcceptor, BoxStreamConn};
use crate::BoxFuture;

/// 唯一传输接缝。
///
/// 两个实现在 Wave 1 落地（`znet-transport` 的 `OsTransport`、`znet-overlay` 的
/// `OverlayTransport`），本 crate 只锁签名：
///
/// - 目标 [`Endpoint::Direct`] → 系统物理网卡 / 回环（`OsTransport`）。
/// - 目标 [`Endpoint::Overlay`] → EasyTier 虚拟 Socket（`OverlayTransport`）。
///
/// 返回值用 `NetResult`（`znet_core::NetError`）以便上层统一收口；
/// 实现内部若拿到 `io::Error`，用 `NetError::Io` 转换。
pub trait Transport: Send + Sync {
    /// 传输实现名（`os` / `overlay` / `mock`），用于日志与 CLI 展示。
    fn name(&self) -> &str;

    /// 建立 TCP 连接。
    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>>;

    /// 监听 TCP 端口。
    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>>;

    /// 绑定 UDP 通道。
    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>>;

    /// 绑定一个已应用物理接口策略（`IP_BOUND_IF` / `IP_UNICAST_IF`）的非阻塞标准 UDP Socket，
    /// 供 QUIC（如 Hysteria2）直接交给 `quinn::Endpoint::new` 使用，避免单 TUN 下回环。
    fn bind_std_udp(&self, local: std::net::SocketAddr) -> NetResult<std::net::UdpSocket> {
        let sock = std::net::UdpSocket::bind(local)?;
        sock.set_nonblocking(true)?;
        Ok(sock)
    }
}

impl Transport for Box<dyn Transport> {
    fn name(&self) -> &str {
        (**self).name()
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        (**self).dial(dst)
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        (**self).listen(local)
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
        (**self).bind_udp(local)
    }

    fn bind_std_udp(&self, local: std::net::SocketAddr) -> NetResult<std::net::UdpSocket> {
        (**self).bind_std_udp(local)
    }
}
