//! 带预读前缀的连接包装。
//!
//! HTTP CONNECT 有一个必须处理的细节：代理回 `200` 之后，上游数据可能**紧跟**在
//! 响应头后面一起到达。读头时若把这段字节丢掉，就是「握手成功但首包丢失」这种
//! 最难查的故障。因此握手返回时把残余字节交给 [`PrefixedConn`]，它先吐出前缀，
//! 再继续读底层连接。
//!
//! 前缀只影响读方向，所以 `split_conn` 会把前缀挂在读半部，写半部原样委托。

use std::io;

use crate::stream::{BoxStreamConn, StreamConn};
use crate::BoxFuture;

/// 先返回预读前缀、再透传底层连接的 [`StreamConn`]。
pub struct PrefixedConn {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxStreamConn,
}

impl PrefixedConn {
    /// `prefix` 会先于 `inner` 的数据被读出。
    pub fn new(prefix: Vec<u8>, inner: BoxStreamConn) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// 尚未读出的前缀字节数。
    pub fn pending_prefix(&self) -> usize {
        self.prefix.len().saturating_sub(self.pos)
    }
}

impl StreamConn for PrefixedConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.pos < self.prefix.len() {
                let remain = &self.prefix[self.pos..];
                let n = remain.len().min(buf.len());
                buf[..n].copy_from_slice(&remain[..n]);
                self.pos += n;
                return Ok(n);
            }
            self.inner.read(buf).await
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.inner.write_all(buf).await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.inner.shutdown().await })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let Self { prefix, pos, inner } = *self;
        let (read, write) = inner.split_conn()?;
        Some((
            Box::new(PrefixedRead {
                prefix,
                pos,
                inner: read,
            }),
            write,
        ))
    }
}

/// `PrefixedConn` 的读半部。
struct PrefixedRead {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxStreamConn,
}

impl StreamConn for PrefixedRead {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.pos < self.prefix.len() {
                let remain = &self.prefix[self.pos..];
                let n = remain.len().min(buf.len());
                buf[..n].copy_from_slice(&remain[..n]);
                self.pos += n;
                return Ok(n);
            }
            self.inner.read(buf).await
        })
    }

    fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "prefixed read half cannot write",
            ))
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个只提供固定字节的内存连接。
    struct Cursor {
        data: Vec<u8>,
        pos: usize,
    }

    impl StreamConn for Cursor {
        fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                let n = (self.data.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            })
        }

        fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
            Some((
                Box::new(Cursor {
                    data: self.data,
                    pos: 0,
                }),
                Box::new(Cursor {
                    data: Vec::new(),
                    pos: 0,
                }),
            ))
        }
    }

    #[tokio::test]
    async fn prefix_is_served_before_inner_data() {
        let inner: BoxStreamConn = Box::new(Cursor {
            data: b"world".to_vec(),
            pos: 0,
        });
        let mut conn = PrefixedConn::new(b"hello ".to_vec(), inner);

        let mut out = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            let n = conn.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"hello world");
        assert_eq!(conn.pending_prefix(), 0);
    }

    #[tokio::test]
    async fn split_keeps_prefix_on_read_half() {
        let inner: BoxStreamConn = Box::new(Cursor {
            data: b"tail".to_vec(),
            pos: 0,
        });
        let (mut read, mut write) = Box::new(PrefixedConn::new(b"head-".to_vec(), inner))
            .split_conn()
            .expect("cursor supports split");

        let mut buf = [0u8; 16];
        let n = read.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"head-");

        write.write_all(b"ignored").await.unwrap();
        assert!(read.write_all(b"nope").await.is_err());
    }

    #[tokio::test]
    async fn empty_prefix_is_transparent() {
        let inner: BoxStreamConn = Box::new(Cursor {
            data: b"abc".to_vec(),
            pos: 0,
        });
        let mut conn = PrefixedConn::new(Vec::new(), inner);
        let mut buf = [0u8; 8];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abc");
    }

    #[tokio::test]
    async fn write_goes_to_inner() {
        let mut conn = PrefixedConn::new(
            b"x".to_vec(),
            Box::new(Cursor {
                data: Vec::new(),
                pos: 0,
            }),
        );
        conn.write_all(b"payload").await.unwrap();
        conn.shutdown().await.unwrap();
    }
}
