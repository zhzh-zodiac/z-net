use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::endpoint::Endpoint;

/// Built-in SOCKS5 listener on a peer's encrypted overlay address.
pub const DEFAULT_EXIT_DISCOVERY_PORT: u16 = 10800;
pub const DEFAULT_PEER_EXIT_PORT: u16 = 10801;

/// 线路类型标签，用于 UI 展示与规则匹配时按类型批量选中。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundKind {
    /// 物理网卡直连。
    Direct,
    /// 本机 / 组网内 SOCKS5。
    Socks5,
    /// HTTP CONNECT。
    Http,
    /// AnyTLS（首期主用协议）。
    AnyTls,
    /// 组网内对端出口（经 EasyTier 虚拟 Socket 到对端代理端口）。
    PeerExit,
}

impl OutboundKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            OutboundKind::Direct => "direct",
            OutboundKind::Socks5 => "socks5",
            OutboundKind::Http => "http",
            OutboundKind::AnyTls => "anytls",
            OutboundKind::PeerExit => "peer-exit",
        }
    }
}

/// 命名线路（Outbound）。
///
/// 架构上所有出网目标都收敛成「命名的线路」，可并行存在、按规则命中，
/// 也可整体切换默认出口（见 `ARCHITECTURE.md` §2.1）。
/// 这里的结构**只描述配置**，不承担拨号行为——拨号由 `znet-proxy` 基于
/// `znet-transport::Transport` 完成，避免配置层与传输层耦合。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Outbound {
    Direct(DirectOutbound),
    Socks5(Socks5Outbound),
    Http(HttpOutbound),
    AnyTls(AnyTlsOutbound),
    PeerExit(PeerExitOutbound),
}

impl Outbound {
    /// 线路名（配置内唯一）。
    pub fn name(&self) -> &str {
        match self {
            Outbound::Direct(o) => &o.name,
            Outbound::Socks5(o) => &o.name,
            Outbound::Http(o) => &o.name,
            Outbound::AnyTls(o) => &o.name,
            Outbound::PeerExit(o) => &o.name,
        }
    }

    pub fn kind(&self) -> OutboundKind {
        match self {
            Outbound::Direct(_) => OutboundKind::Direct,
            Outbound::Socks5(_) => OutboundKind::Socks5,
            Outbound::Http(_) => OutboundKind::Http,
            Outbound::AnyTls(_) => OutboundKind::AnyTls,
            Outbound::PeerExit(_) => OutboundKind::PeerExit,
        }
    }

    /// 出口服务端端点；`Direct` 没有服务端，返回 `None`。
    pub fn server(&self) -> Option<Endpoint> {
        match self {
            Outbound::Direct(_) => None,
            Outbound::Socks5(o) => Some(o.server),
            Outbound::Http(o) => Some(o.server),
            Outbound::AnyTls(o) => Some(o.server),
            Outbound::PeerExit(o) => Some(Endpoint::overlay(o.peer, o.port)),
        }
    }

    /// 这条线路是否需要 EasyTier 覆盖网承载。
    pub fn is_overlay(&self) -> bool {
        match self {
            Outbound::PeerExit(_) => true,
            Outbound::Socks5(o) => o.server.is_overlay(),
            Outbound::Http(o) => o.server.is_overlay(),
            Outbound::AnyTls(o) => o.server.is_overlay(),
            Outbound::Direct(_) => false,
        }
    }
}

/// 直连：绑定物理接口或回环，不经过任何代理。
///
/// `bind_interface` 对应 macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF`，
/// 是单 TUN 接管全局流量时的防环路关键（见 `ARCHITECTURE.md` §2.3）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectOutbound {
    pub name: String,
    /// 物理接口名（macOS `en0`）或接口索引（Windows），`None` 表示由系统选路。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    /// 命中该线路时不发 DNS 查询，直接用域名建连（`DIRECT + no-resolve`）。
    #[serde(default)]
    pub no_resolve: bool,
}

impl DirectOutbound {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            bind_interface: None,
            no_resolve: false,
        }
    }
}

/// 本机服务出口 / 组网内应用型出口，走标准 SOCKS5。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Outbound {
    pub name: String,
    pub server: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// 是否支持 UDP ASSOCIATE（QUIC / UDP 流量）。
    #[serde(default = "default_true")]
    pub udp_associate: bool,
}

impl Socks5Outbound {
    pub fn new(name: impl Into<String>, server: Endpoint) -> Self {
        Self {
            name: name.into(),
            server,
            username: None,
            password: None,
            udp_associate: true,
        }
    }

    /// 是否配置了用户名密码认证。
    pub fn has_credentials(&self) -> bool {
        self.username.is_some()
    }
}

/// HTTP CONNECT 出口（旁路由 OpenClash / mihomo 的 HTTP 端口）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpOutbound {
    pub name: String,
    pub server: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// 是否为 TLS（https 代理端口）。
    #[serde(default)]
    pub tls: bool,
}

impl HttpOutbound {
    pub fn new(name: impl Into<String>, server: Endpoint) -> Self {
        Self {
            name: name.into(),
            server,
            username: None,
            password: None,
            tls: false,
        }
    }
}

/// AnyTLS 出口（首期主用协议，复用 `surge/surge-rs` 的 `rea-proto-anytls` 逻辑自研实现）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsOutbound {
    pub name: String,
    pub server: Endpoint,
    /// TLS SNI；`None` 时由服务端地址推导。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// 认证密码。
    pub password: String,
    /// 跳过证书校验（自签证书的内网节点）。
    #[serde(default)]
    pub skip_cert_verify: bool,
}

impl AnyTlsOutbound {
    pub fn new(name: impl Into<String>, server: Endpoint, password: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            server,
            sni: None,
            password: password.into(),
            skip_cert_verify: false,
        }
    }
}

/// 组网内对端出口：经 EasyTier 虚拟 Socket 连到对端监听的 SOCKS5 / HTTP 端口。
///
/// `peer` 是 EasyTier 虚拟 IP（VIP），不是物理网卡地址；出口机按每条可共享线路
/// 映射独立虚拟端口暴露（见 `ARCHITECTURE.md` §2.3「单机多线路共享」）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerExitOutbound {
    pub name: String,
    /// 出口机的 EasyTier 虚拟 IP。
    pub peer: IpAddr,
    /// 出口机上为该线路映射的虚拟端口。
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl PeerExitOutbound {
    pub fn new(name: impl Into<String>, peer: IpAddr, port: u16) -> Self {
        Self {
            name: name.into(),
            peer,
            port,
            username: None,
            password: None,
        }
    }
}

fn default_true() -> bool {
    true
}
