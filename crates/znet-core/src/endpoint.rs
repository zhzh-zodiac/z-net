use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

/// 统一寻址抽象。
///
/// z-net 的所有出网目标只有两种承载方式，`Transport` 实现按此分流：
///
/// - [`Endpoint::Overlay`]：走 EasyTier 虚拟 Socket（组网内对端、旁路由 VIP）。
/// - [`Endpoint::Direct`]：走系统物理网卡或本机回环（`docker-atrust`、直连）。
///
/// 注意：`Overlay` 的 `ip` 是 EasyTier 虚拟网内的 VIP，绝不能交给内核路由，
/// 因此单独成一个变体而不是复用 `SocketAddr`——避免误把虚拟 IP 当物理地址直连。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Endpoint {
    /// 覆盖网端点：`ip` 为 EasyTier 虚拟 IP。
    Overlay { ip: IpAddr, port: u16 },
    /// 直连端点：物理网卡可路由的地址或回环。
    Direct { addr: SocketAddr },
}

impl Endpoint {
    /// 构造覆盖网端点。
    pub fn overlay(ip: IpAddr, port: u16) -> Self {
        Endpoint::Overlay { ip, port }
    }

    /// 构造直连端点。
    pub fn direct(addr: impl Into<SocketAddr>) -> Self {
        Endpoint::Direct {
            addr: addr.into(),
        }
    }

    /// 本机回环端点，常用于 `127.0.0.1:1080` 这类本地服务出口。
    pub fn loopback(port: u16) -> Self {
        Endpoint::direct(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    }

    /// 端口。
    pub fn port(&self) -> u16 {
        match self {
            Endpoint::Overlay { port, .. } => *port,
            Endpoint::Direct { addr } => addr.port(),
        }
    }

    /// IP 地址（覆盖网为 VIP）。
    pub fn ip(&self) -> IpAddr {
        match self {
            Endpoint::Overlay { ip, .. } => *ip,
            Endpoint::Direct { addr } => addr.ip(),
        }
    }

    /// 是否需要经过 EasyTier 覆盖网。
    pub fn is_overlay(&self) -> bool {
        matches!(self, Endpoint::Overlay { .. })
    }

    /// 是否为本机回环。
    pub fn is_loopback(&self) -> bool {
        match self {
            Endpoint::Overlay { ip, .. } => ip.is_loopback(),
            Endpoint::Direct { addr } => addr.ip().is_loopback(),
        }
    }

    /// 是否可退化成一个普通 `SocketAddr`（直连恒可，覆盖网的 VIP 仅作形式转换）。
    ///
    /// 覆盖网返回 `None`：使用它的传输层必须显式走虚拟 Socket，不能当成内核地址。
    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Endpoint::Direct { addr } => Some(*addr),
            Endpoint::Overlay { .. } => None,
        }
    }

    /// 覆盖网 VIP 的 `IpAddr` + 端口形式，供虚拟 Socket 接口使用。
    pub fn as_overlay_addr(&self) -> Option<SocketAddr> {
        match self {
            Endpoint::Overlay { ip, port } => Some(SocketAddr::new(*ip, *port)),
            Endpoint::Direct { .. } => None,
        }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Endpoint::direct(addr)
    }
}

impl From<(IpAddr, u16)> for Endpoint {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Endpoint::overlay(ip, port)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endpoint::Overlay { ip, port } => write!(f, "overlay:[{ip}]:{port}"),
            Endpoint::Direct { addr } => write!(f, "direct:{addr}"),
        }
    }
}