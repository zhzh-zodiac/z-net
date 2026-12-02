use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::{Endpoint, NetError, NetResult};

/// 代理服务端地址；域名由物理 DNS 解析后才进入传输层。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "addr", rename_all = "kebab-case")]
pub enum ServerAddr {
    DirectIp(SocketAddr),
    DirectDomain { host: String, port: u16 },
    Overlay { ip: IpAddr, port: u16 },
}

impl ServerAddr {
    pub fn parse_direct(raw: &str) -> NetResult<Self> {
        if let Ok(addr) = raw.parse::<SocketAddr>() {
            if addr.port() > 0 {
                return Ok(Self::DirectIp(addr));
            }
        } else if let Some((host, port)) = raw.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                if port > 0 && Self::valid_domain(host) {
                    return Ok(Self::DirectDomain {
                        host: host.to_owned(),
                        port,
                    });
                }
            }
        }
        Err(NetError::InvalidEndpoint(format!(
            "invalid server address: {raw}"
        )))
    }

    /// ASCII DNS 主机名，可带一个末尾根标签。
    pub fn valid_domain(host: &str) -> bool {
        let name = host.strip_suffix('.').unwrap_or(host);
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }

    pub fn parse_overlay(raw: &str) -> NetResult<Self> {
        let addr: SocketAddr = raw
            .parse()
            .map_err(|_| NetError::InvalidEndpoint(format!("overlay requires IP:port: {raw}")))?;
        if addr.port() == 0 {
            return Err(NetError::InvalidEndpoint("server port must be > 0".into()));
        }
        Ok(Self::Overlay {
            ip: addr.ip(),
            port: addr.port(),
        })
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::DirectIp(addr) => addr.port(),
            Self::DirectDomain { port, .. } | Self::Overlay { port, .. } => *port,
        }
    }

    pub fn is_overlay(&self) -> bool {
        matches!(self, Self::Overlay { .. })
    }

    pub fn as_endpoint(&self) -> Option<Endpoint> {
        match self {
            Self::DirectIp(addr) => Some(Endpoint::direct(*addr)),
            Self::Overlay { ip, port } => Some(Endpoint::overlay(*ip, *port)),
            Self::DirectDomain { .. } => None,
        }
    }

    pub fn domain_host(&self) -> Option<&str> {
        match self {
            Self::DirectDomain { host, .. } => Some(host),
            _ => None,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::DirectIp(addr) => addr.ip().to_string(),
            Self::Overlay { ip, .. } => ip.to_string(),
            Self::DirectDomain { host, .. } => host.clone(),
        }
    }
}

impl From<Endpoint> for ServerAddr {
    fn from(endpoint: Endpoint) -> Self {
        match endpoint {
            Endpoint::Direct { addr } => Self::DirectIp(addr),
            Endpoint::Overlay { ip, port } => Self::Overlay { ip, port },
        }
    }
}

impl fmt::Display for ServerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectIp(addr) => write!(f, "direct:{addr}"),
            Self::DirectDomain { host, port } => write!(f, "direct:{host}:{port}"),
            Self::Overlay { ip, port } => write!(f, "overlay:[{ip}]:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_server_addresses_and_preserves_endpoint_copy() {
        for raw in [
            "127.0.0.1:443",
            "[::1]:443",
            "proxy.example:443",
            "localhost:1",
        ] {
            assert_eq!(
                ServerAddr::parse_direct(raw).unwrap().port(),
                if raw.ends_with(":1") { 1 } else { 443 }
            );
        }
        for raw in [
            "x:0", "x:65536", "a b:1", "-a:1", "a..b:1", "::1:443", "a_:1", "a:foo",
        ] {
            assert!(ServerAddr::parse_direct(raw).is_err(), "{raw}");
        }
        assert!(ServerAddr::parse_overlay("proxy.example:443").is_err());
        let ep = Endpoint::loopback(1080);
        let addr = ServerAddr::from(ep);
        assert_eq!(addr.as_endpoint(), Some(ep));
        let domain = ServerAddr::parse_direct("proxy.example:443").unwrap();
        assert_eq!(domain.domain_host(), Some("proxy.example"));
        assert_eq!(domain.as_endpoint(), None);
    }
}
