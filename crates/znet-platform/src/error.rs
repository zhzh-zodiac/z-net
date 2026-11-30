//! 平台层错误类型。
//!
//! 只按**失败语义**分类：TUN 设备、帧格式、系统命令、规划参数。
//! 上层统一用 `znet_core::NetError` 收口，这里不抢那套分类。

use std::fmt;
use std::io;

use crate::frame::FrameError;

/// 平台层错误。
#[derive(Debug)]
pub enum PlatformError {
    /// 系统调用 / 设备 I/O 失败。
    Io(io::Error),
    /// utun 创建失败（通常是权限或平台不支持）。
    Tun(String),
    /// 帧格式错误。
    Frame(FrameError),
    /// 外部命令执行失败。
    Command {
        program: String,
        args: Vec<String>,
        message: String,
    },
    /// 规划参数非法（空 DNS 列表、非法网段等）。
    Plan(String),
    /// 当前平台不支持。
    Unsupported(String),
}

impl PlatformError {
    /// 构造命令失败错误。
    pub fn command(program: impl Into<String>, args: Vec<String>, message: impl Into<String>) -> Self {
        PlatformError::Command {
            program: program.into(),
            args,
            message: message.into(),
        }
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::Io(e) => write!(f, "platform io error: {e}"),
            PlatformError::Tun(e) => write!(f, "tun error: {e}"),
            PlatformError::Frame(e) => write!(f, "frame error: {e}"),
            PlatformError::Command {
                program,
                args,
                message,
            } => write!(
                f,
                "command failed: {program} {args:?}: {message}"
            ),
            PlatformError::Plan(e) => write!(f, "plan error: {e}"),
            PlatformError::Unsupported(e) => write!(f, "unsupported: {e}"),
        }
    }
}

impl std::error::Error for PlatformError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PlatformError::Io(e) => Some(e),
            PlatformError::Frame(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PlatformError {
    fn from(e: io::Error) -> Self {
        PlatformError::Io(e)
    }
}

impl From<FrameError> for PlatformError {
    fn from(e: FrameError) -> Self {
        PlatformError::Frame(e)
    }
}