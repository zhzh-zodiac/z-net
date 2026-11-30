use std::io;

use znet_core::{Endpoint, Target};

use crate::BoxFuture;

/// 统一 UDP 通道抽象。
///
/// 对应 `Transport::bind_udp`：SOCKS5 `UDP ASSOCIATE`、QUIC、DNS 都需要它。
/// 与 [`crate::StreamConn`] 一样只负责字节与寻址，不含协议语义——
/// SOCKS5 UDP 报头（`RSV/FRAG/ATYP`）由 `znet-proxy` 编解码。
pub trait Datagram: Send {
    /// 发送一个数据报到 `dst`，返回写入的字节数。
    ///
    /// `dst` 允许是 [`Endpoint::Overlay`]（EasyTier 虚拟 Socket）或
    /// [`Endpoint::Direct`]（物理网卡 / 回环）。
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        dst: Endpoint,
    ) -> BoxFuture<'a, io::Result<usize>>;

    /// 接收一个数据报，返回 `(长度, 来源端点)`。
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<(usize, Endpoint)>>;

    /// 本地绑定端点；实现可返回 `None`。
    fn local_endpoint(&self) -> Option<Endpoint> {
        None
    }
}

/// 带目标解析的辅助方法：域名目标必须先由上层解析成 [`Endpoint`] 才能发 UDP。
///
/// 单独做成 free function 而不是 trait 默认方法，是为了让 `Datagram` 保持最小契约。
pub fn require_endpoint(target: Target) -> io::Result<Endpoint> {
    match target {
        Target::Ip(addr) => Ok(Endpoint::direct(addr)),
        Target::Domain { .. } => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "udp requires a resolved endpoint; resolve the domain first",
        )),
    }
}

impl Datagram for Box<dyn Datagram> {
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        dst: Endpoint,
    ) -> BoxFuture<'a, io::Result<usize>> {
        (**self).send_to(buf, dst)
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        (**self).recv_from(buf)
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        (**self).local_endpoint()
    }
}