use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::error::NetError;

/// 拨号目标。
///
/// 关键设计：域名与 IP **必须是两个变体**，不能先把域名解析成 IP 再拨号。
///
/// 原因见 `ARCHITECTURE.md` §2.3：公司内网域名在公网 DNS 返回 `NXDOMAIN`，
/// 客户端靠 `fake-ip` + `ATYP=3` 把**域名**透传给 `docker-atrust` / 对端出口，
/// 由远端完成真实解析。若此处提前塌缩成 `SocketAddr`，域名信息就永久丢失。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Target {
    /// 已解析的 IP 目标。
    Ip(SocketAddr),
    /// 需要远端解析的域名目标。
    Domain { host: String, port: u16 },
}

impl Target {
    /// 由已解析地址构造。
    pub fn ip(addr: SocketAddr) -> Self {
        Target::Ip(addr)
    }

    /// 由域名 + 端口构造；空域名视为调用方 bug，直接返回错误。
    pub fn domain(host: impl Into<String>, port: u16) -> Result<Self, NetError> {
        let host = host.into();
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_ascii_control() || c.is_whitespace())
        {
            return Err(NetError::InvalidTarget("invalid domain".into()));
        }
        if port == 0 {
            return Err(NetError::InvalidTarget(format!("{host}:0")));
        }
        Ok(Target::Domain { host, port })
    }

    /// 端口。
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(addr) => addr.port(),
            Target::Domain { port, .. } => *port,
        }
    }

    /// 主机字符串（IP 目标返回其文本形式）。
    pub fn host(&self) -> String {
        match self {
            Target::Ip(addr) => addr.ip().to_string(),
            Target::Domain { host, .. } => host.clone(),
        }
    }

    /// 是否为域名目标——需要 `ATYP=3` 透传。
    pub fn is_domain(&self) -> bool {
        matches!(self, Target::Domain { .. })
    }

    /// 若已是 IP 目标，取出地址。
    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Target::Ip(addr) => Some(*addr),
            Target::Domain { .. } => None,
        }
    }

    /// 端口改为指定值（UDP ASSOCIATE 等场景需要重写端口）。
    pub fn with_port(self, port: u16) -> Self {
        match self {
            Target::Ip(mut addr) => {
                addr.set_port(port);
                Target::Ip(addr)
            }
            Target::Domain { host, .. } => Target::Domain { host, port },
        }
    }

    /// 解析 `host:port` / `[v6]:port` 形式的 authority。
    ///
    /// 只做**文本**解析，不做 DNS 查询：能解析成 IP 则给 [`Target::Ip`]，
    /// 否则保留域名交给远端。
    pub fn parse_authority(authority: &str) -> Result<Self, NetError> {
        let authority = authority.trim();
        if authority.is_empty() {
            return Err(NetError::InvalidTarget("empty authority".into()));
        }
        if let Ok(addr) = authority.parse::<SocketAddr>() {
            return Ok(Target::Ip(addr));
        }

        // 非 SocketAddr：拆出最后一段作为端口，同时兼容 [::1]:443 形式。
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => {
                return Err(NetError::InvalidTarget(format!(
                    "missing port in {authority:?}"
                )))
            }
        };
        let port: u16 = port
            .parse()
            .map_err(|_| NetError::InvalidTarget(format!("bad port in {authority:?}")))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        Target::domain(host, port)
    }
}

impl From<SocketAddr> for Target {
    fn from(addr: SocketAddr) -> Self {
        Target::Ip(addr)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Ip(addr) => write!(f, "{addr}"),
            Target::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_rejects_controls_and_whitespace_without_trimming() {
        for c in (0..=31).map(char::from).chain(['\x7f', ' ', '\u{2003}']) {
            assert!(Target::domain(format!("example{c}.com"), 80).is_err());
            assert!(Target::domain(format!("example.com{c}"), 80).is_err());
        }
    }
}
