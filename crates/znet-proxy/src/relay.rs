//! 双向并发转发。
//!
//! TCP 隧道必须两个方向同时流动：一个方向的大传输不能把另一个方向饿死。
//! 因此要求连接实现 [`StreamConn::split_conn`]，把读半部与写半部切开后各跑一个
//! 拷贝循环。没有实现 `split_conn` 的连接会显式报 `Unsupported`，而不是退化成
//! 「先拷 A→B 再拷 B→A」——后者在长连接上会表现为「下得动、上不动」。
//!
//! 调用方如果**已经**拿到了半部（例如先拆分确认能力、再发 SOCKS5 成功应答），
//! 应当直接走 [`relay_split_with_hooks`]，避免为了转发再拆一次或改用别的抽象。

use std::io::ErrorKind;

use znet_core::{NetError, NetResult};
use znet_transport::BoxStreamConn;

/// 拷贝缓冲区大小。
const RELAY_BUF: usize = 16 * 1024;

/// 已拆分半部的双向转发，并在每个方向上报已转发的字节数。
///
/// `a` / `b` 都是 `(读半部, 写半部)`：`a` 的读流向 `b` 的写（`on_a_to_b` 计数），
/// `b` 的读流向 `a` 的写（`on_b_to_a` 计数）。
pub async fn relay_split_with_hooks(
    a: (BoxStreamConn, BoxStreamConn),
    b: (BoxStreamConn, BoxStreamConn),
    on_a_to_b: impl Fn(u64) + Send + Sync,
    on_b_to_a: impl Fn(u64) + Send + Sync,
) -> NetResult<()> {
    let (a_read, a_write) = a;
    let (b_read, b_write) = b;
    let forward = pipe(a_read, b_write, &on_a_to_b);
    let backward = pipe(b_read, a_write, &on_b_to_a);
    tokio::try_join!(forward, backward)?;
    Ok(())
}

/// 在两个连接之间双向转发，直到两个方向都结束。
pub async fn relay_bidirectional(a: BoxStreamConn, b: BoxStreamConn) -> NetResult<()> {
    relay_bidirectional_with_hooks(a, b, |_| {}, |_| {}).await
}

/// 在两个连接之间双向转发，并在每个方向上报已转发的字节数。
///
/// `on_a_to_b` 对应 a → b，`on_b_to_a` 对应 b → a。
pub async fn relay_bidirectional_with_hooks(
    a: BoxStreamConn,
    b: BoxStreamConn,
    on_a_to_b: impl Fn(u64) + Send + Sync,
    on_b_to_a: impl Fn(u64) + Send + Sync,
) -> NetResult<()> {
    let a = split(a)?;
    let b = split(b)?;
    relay_split_with_hooks(a, b, on_a_to_b, on_b_to_a).await
}

fn split(conn: BoxStreamConn) -> NetResult<(BoxStreamConn, BoxStreamConn)> {
    conn.split_conn()
        .ok_or_else(|| NetError::Unsupported("connection does not support split_conn".into()))
}

/// 单方向拷贝；结束时对目标半部 `shutdown`，把 EOF 传给对端。
async fn pipe(
    mut from: BoxStreamConn,
    mut to: BoxStreamConn,
    on_bytes: &(dyn Fn(u64) + Sync),
) -> NetResult<()> {
    let mut buf = vec![0u8; RELAY_BUF];
    loop {
        match from.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                to.write_all(&buf[..n]).await.map_err(NetError::Io)?;
                on_bytes(n as u64);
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
