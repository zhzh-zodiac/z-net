//! 用户态网络栈的错误类型。
//!
//! 与 `znet-core::NetError` 的关系：`NetError` 是**全局**错误分类，供上层
//! 重试 / 断连接决策；这里只表达协议栈自身的失败（报文超 MTU、包不合法等），
//! 需要向上冒泡时再 [`From`] 转换。

use znet_core::NetError;

/// 协议栈内部错误。
#[derive(Debug, thiserror::Error)]
pub enum StackError {
    /// 底层传输 / I/O 失败。
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// 传输层失败（虚拟 Socket 或系统 socket）。
    #[error(transparent)]
    Transport(#[from] NetError),

    /// 数据报超过对端可承载的 MTU。
    ///
    /// **必须显式报错**而不是静默分片或截断：UDP 没有重传，一旦悄悄丢字节，
    /// 上层只会看到「偶发解析失败」，极难定位。调用方据此决定丢弃并回 ICMP。
    #[error("datagram of {len} bytes exceeds UDP MTU of {mtu} bytes")]
    DatagramTooLarge { len: usize, mtu: usize },

    /// IP / UDP 报文格式非法（截断、版本不符、分片等）。
    #[error("malformed packet: {0}")]
    Malformed(String),

    #[error("all usable 198.18.0.0/15 fake IP addresses are leased")]
    FakeIpExhausted,

    /// 会话不存在（已过期或从未建立）。
    #[error("unknown udp session: {0}")]
    UnknownSession(String),
}

impl From<StackError> for NetError {
    fn from(err: StackError) -> Self {
        match err {
            StackError::Io(err) => NetError::Io(err),
            StackError::Transport(err) => err,
            StackError::DatagramTooLarge { len, mtu } => NetError::Protocol(format!(
                "datagram of {len} bytes exceeds UDP MTU of {mtu} bytes"
            )),
            StackError::FakeIpExhausted => NetError::Protocol(err.to_string()),
            StackError::Malformed(detail) => NetError::Protocol(detail),
            StackError::UnknownSession(key) => {
                NetError::Protocol(format!("unknown udp session: {key}"))
            }
        }
    }
}
