//! 基于 [`StreamConn`] 的读写辅助。
//!
//! `StreamConn` 只提供 `read` / `write_all`，没有 `AsyncRead` 的 `read_exact`。
//! 协议握手都需要「读满 N 字节」，因此这里补一个小工具，并把
//! `io::Error` 统一收口成 `NetError::Io`、把对端提前关闭收口成
//! `NetError::Protocol`——握手期 EOF 是协议错误，不是普通 I/O 失败。

use znet_core::{NetError, NetResult};
use znet_transport::BoxStreamConn;

/// 读满 `buf.len()` 字节。
pub(crate) async fn read_exact(conn: &mut BoxStreamConn, buf: &mut [u8]) -> NetResult<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = conn.read(&mut buf[filled..]).await.map_err(NetError::Io)?;
        if n == 0 {
            return Err(NetError::Protocol(
                "peer closed during protocol handshake".into(),
            ));
        }
        filled += n;
    }
    Ok(())
}

/// 一次性写完全部字节。
pub(crate) async fn write_all(conn: &mut BoxStreamConn, data: &[u8]) -> NetResult<()> {
    conn.write_all(data).await.map_err(NetError::Io)
}

/// 单纯读取若干字节，读到多少算多少（用于读「头部直到分隔符」）。
pub(crate) async fn read_some(conn: &mut BoxStreamConn, buf: &mut [u8]) -> NetResult<usize> {
    conn.read(buf).await.map_err(NetError::Io)
}
