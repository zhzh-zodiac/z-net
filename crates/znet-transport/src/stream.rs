use std::io;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::BoxFuture;

/// 装箱后的字节流。
pub type BoxStreamConn = Box<dyn StreamConn>;
/// 装箱后的流监听器。
pub type BoxStreamAcceptor = Box<dyn StreamAcceptor>;

/// 统一字节流抽象。`Box<dyn StreamConn>` 即文档里的「统一连接」。
///
/// 沿用 `surge/surge-rs/crates/rea-net` 的契约：本 trait **不含任何协议语义**，
/// 只提供字节流的读写与关闭，因此 SOCKS5 / AnyTLS / EasyTier 虚拟 Socket
/// 都能塞进同一个盒子。
///
/// 返回 `io::Result` 而非 `NetError`：这里是最底层，避免传输层实现被上层错误类型绑死；
/// 上层用 `NetError::Io` 统一收口。
pub trait StreamConn: Send {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>>;

    /// 拆成读半部与写半部，用于**双向并发**转发。
    ///
    /// `read` / `write_all` 都借 `&mut self`，无法同时使用；而 TCP 隧道必须双向同时流动，
    /// 否则一个方向的大传输会把另一个方向饿死。默认返回 `None`——调用方据此显式报
    /// 「该策略不支持转发」，而不是退化成一个方向拷贝（那会表现为「下载正常但上传卡死」）。
    fn into_split(
        self: Box<Self>,
    ) -> Option<(
        Box<dyn AsyncRead + Send + Unpin>,
        Box<dyn AsyncWrite + Send + Unpin>,
    )> {
        None
    }

    /// 拆成两个**单向** `StreamConn`（读半部 / 写半部），供双向并发转发使用。
    ///
    /// 与 [`Self::into_split`] 的区别：这里保留 `StreamConn` 语义，因此加解密流
    /// （Shadowsocks、TLS）不必先实现 `AsyncRead`/`AsyncWrite`，只要把内部状态
    /// 按读 / 写切开即可。
    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        None
    }
}

impl<T: StreamConn> StreamConn for Box<T> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        (**self).read(buf)
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        (**self).write_all(buf)
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        (**self).shutdown()
    }

    fn into_split(
        self: Box<Self>,
    ) -> Option<(
        Box<dyn AsyncRead + Send + Unpin>,
        Box<dyn AsyncWrite + Send + Unpin>,
    )> {
        // 取出内层 `T` 再拆，直接派发到具体实现的 `into_split`。
        // 注意不能先 `let inner: Box<dyn StreamConn> = self;`：那是**再包一层**，
        // 会重新落回本 impl 造成无限递归。
        (*self).into_split()
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        (*self).split_conn()
    }
}

/// `Box<dyn StreamConn>` 需要单独实现：`self: Box<Self>` 的类型就是
/// `Box<Box<dyn StreamConn>>`，必须先拆掉外层盒子，再走 trait object 的虚调用。
impl StreamConn for Box<dyn StreamConn> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        (**self).read(buf)
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        (**self).write_all(buf)
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        (**self).shutdown()
    }

    fn into_split(
        self: Box<Self>,
    ) -> Option<(
        Box<dyn AsyncRead + Send + Unpin>,
        Box<dyn AsyncWrite + Send + Unpin>,
    )> {
        StreamConn::into_split(*self)
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        StreamConn::split_conn(*self)
    }
}

/// 单向字节流半部：只允许读。
///
/// `split_conn` 的实现者用它表达读半部；写操作显式报错而不是静默丢弃数据。
pub struct ReadHalfConn<R>(pub R);

impl<R: AsyncRead + Send + Unpin> StreamConn for ReadHalfConn<R> {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        use tokio::io::AsyncReadExt;
        Box::pin(async move { self.0.read(buf).await })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// 单向字节流半部：只允许写。
pub struct WriteHalfConn<W>(pub W);

impl<W: AsyncWrite + Send + Unpin> StreamConn for WriteHalfConn<W> {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "write half cannot read",
            ))
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        use tokio::io::AsyncWriteExt;
        Box::pin(async move { self.0.write_all(buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        use tokio::io::AsyncWriteExt;
        Box::pin(async move { self.0.shutdown().await })
    }
}

/// 流监听器：接受入站连接。
///
/// 用于 SOCKS5 / HTTP CONNECT 服务端与出口机的多端口共享，
/// 必须能泛化到 `OsTransport`（`TcpListener`）与 `OverlayTransport`（虚拟 Socket 监听）。
pub trait StreamAcceptor: Send {
    /// 接受一条入站连接，并返回对端目标。
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, znet_core::Target)>>;

    /// 本地监听端点；实现可返回 `None`（例如系统未提供）。
    fn local_endpoint(&self) -> Option<znet_core::Endpoint> {
        None
    }
}

impl StreamAcceptor for Box<dyn StreamAcceptor> {
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, znet_core::Target)>> {
        (**self).accept()
    }

    fn local_endpoint(&self) -> Option<znet_core::Endpoint> {
        (**self).local_endpoint()
    }
}
