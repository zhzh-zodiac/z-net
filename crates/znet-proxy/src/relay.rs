//! 双向并发转发。
//!
//! TCP 隧道必须两个方向同时流动：一个方向的大传输不能把另一个方向饿死。
//! 因此要求连接实现 [`StreamConn::split_conn`]，把读半部与写半部切开后各跑一个
//! 拷贝循环。没有实现 `split_conn` 的连接会显式报 `Unsupported`，而不是退化成
//! 「先拷 A→B 再拷 B→A」——后者在长连接上会表现为「下得动、上不动」。

use std::io::ErrorKind;

use znet_core::{NetError, NetResult};
use znet_transport::BoxStreamConn;

/// 拷贝缓冲区大小。
const RELAY_BUF: usize = 16 * 1024;

/// 在两个连接之间双向转发，直到两个方向都结束。
pub async fn relay_bidirectional(a: BoxStreamConn, b: BoxStreamConn) -> NetResult<()> {
    let (a_read, a_write) = a
        .split_conn()
        .ok_or_else(|| NetError::Unsupported("connection does not support split_conn".into()))?;
    let (b_read, b_write) = b
        .split_conn()
        .ok_or_else(|| NetError::Unsupported("connection does not support split_conn".into()))?;

    let forward = pipe(a_read, b_write);
    let backward = pipe(b_read, a_write);
    tokio::try_join!(forward, backward)?;
    Ok(())
}

/// 单方向拷贝；结束时对目标半部 `shutdown`，把 EOF 传给对端。
async fn pipe(mut from: BoxStreamConn, mut to: BoxStreamConn) -> NetResult<()> {
    let mut buf = vec![0u8; RELAY_BUF];
    loop {
        match from.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                to.write_all(&buf[..n]).await.map_err(NetError::Io)?;
            }
            // 对端 RST 等价于关闭，不当作致命错误。
            Err(err) if err.kind() == ErrorKind::ConnectionReset => break,
            Err(err) => return Err(NetError::Io(err)),
        }
    }
    // 写半部关闭失败通常表示对端已断开，忽略即可。
    let _ = to.shutdown().await;
    Ok(())
}
