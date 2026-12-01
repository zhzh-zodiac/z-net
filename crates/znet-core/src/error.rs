use std::fmt;
use std::io;

/// z-net 统一结果别名。
pub type NetResult<T> = Result<T, NetError>;

/// z-net 统一错误类型。
///
/// 定位：错误分类**只按失败语义**划分，不按 crate 划分，避免每个 crate 各造一套
/// 错误导致 `?` 连锁转换。上层（daemon / cli）据此决定是否重试、是否断开存量连接。
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// 底层 socket / 文件 I/O 失败。
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    /// 域名解析失败。
    #[error("dns error: {0}")]
    Dns(String),

    /// 拨号目标非法（端口为 0、域名串为空等）。
    #[error("invalid target: {0}")]
    InvalidTarget(String),

    /// 端点非法（例如不能走 Overlay 的地址被塞进 `Endpoint::Overlay`）。
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),

    /// 配置非法（线路缺失、规则组引用了不存在的 Outbound 等）。
    #[error("invalid config: {0}")]
    Config(String),

    /// 当前实现不支持的组合（例如该线路不支持 UDP）。
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// 连接 / 握手 / I/O 空闲超时。
    #[error("timeout: {0}")]
    Timeout(String),

    /// 对端已关闭或本地主动关闭。
    #[error("connection closed")]
    Closed,

    /// 协议编解码或状态机错误。
    #[error("protocol error: {0}")]
    Protocol(String),

    /// 认证失败（SOCKS5 / HTTP / AnyTLS 凭据被拒）。
    #[error("authentication failed: {0}")]
    Auth(String),

    /// 兜底分类。
    #[error("{0}")]
    Other(String),
}

impl NetError {
    /// 是否属于超时类错误——上层通常据此重试。
    pub fn is_timeout(&self) -> bool {
        matches!(self, NetError::Timeout(_))
    }

    /// 是否可重试：超时与部分 I/O 失败可换线路重试，认证失败不可。
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            NetError::Timeout(_) | NetError::Io(_) | NetError::Dns(_)
        )
    }

    /// 粗分类，供 UI 展示与日志聚合使用。
    pub fn kind(&self) -> ErrorKind {
        match self {
            NetError::Io(_) => ErrorKind::Io,
            NetError::Dns(_) => ErrorKind::Dns,
            NetError::InvalidTarget(_) | NetError::InvalidEndpoint(_) => ErrorKind::InvalidInput,
            NetError::Config(_) => ErrorKind::Config,
            NetError::Unsupported(_) => ErrorKind::Unsupported,
            NetError::Timeout(_) => ErrorKind::Timeout,
            NetError::Closed => ErrorKind::Closed,
            NetError::Protocol(_) => ErrorKind::Protocol,
            NetError::Auth(_) => ErrorKind::Auth,
            NetError::Other(_) => ErrorKind::Other,
        }
    }
}

/// 错误粗分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Io,
    Dns,
    InvalidInput,
    Config,
    Unsupported,
    Timeout,
    Closed,
    Protocol,
    Auth,
    Other,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ErrorKind::Io => "io",
            ErrorKind::Dns => "dns",
            ErrorKind::InvalidInput => "invalid-input",
            ErrorKind::Config => "config",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Closed => "closed",
            ErrorKind::Protocol => "protocol",
            ErrorKind::Auth => "auth",
            ErrorKind::Other => "other",
        };
        f.write_str(s)
    }
}
