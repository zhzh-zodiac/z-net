use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{Endpoint, ServerAddr};

/// Remote management listener on the overlay address.
pub const DEFAULT_REMOTE_CONTROL_PORT: u16 = 10798;
pub const DEFAULT_SPEEDTEST_PORT: u16 = 10799;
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
    /// Shadowsocks AEAD（SIP004）。
    Shadowsocks,
    /// Trojan（TLS 承载）。
    Trojan,
    /// VMess（AEAD，alterId = 0）。
    Vmess,
    /// VLESS（含可选 TLS / WebSocket / `xtls-rprx-vision`）。
    Vless,
    /// Hysteria 2（QUIC / HTTP3）。
    Hysteria2,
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
            OutboundKind::Shadowsocks => "ss",
            OutboundKind::Trojan => "trojan",
            OutboundKind::Vmess => "vmess",
            OutboundKind::Vless => "vless",
            OutboundKind::Hysteria2 => "hysteria2",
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
    Shadowsocks(ShadowsocksOutbound),
    Trojan(TrojanOutbound),
    Vmess(VmessOutbound),
    Vless(VlessOutbound),
    Hysteria2(Hysteria2Outbound),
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
            Outbound::Shadowsocks(o) => &o.name,
            Outbound::Trojan(o) => &o.name,
            Outbound::Vmess(o) => &o.name,
            Outbound::Vless(o) => &o.name,
            Outbound::Hysteria2(o) => &o.name,
            Outbound::PeerExit(o) => &o.name,
        }
    }

    pub fn kind(&self) -> OutboundKind {
        match self {
            Outbound::Direct(_) => OutboundKind::Direct,
            Outbound::Socks5(_) => OutboundKind::Socks5,
            Outbound::Http(_) => OutboundKind::Http,
            Outbound::AnyTls(_) => OutboundKind::AnyTls,
            Outbound::Shadowsocks(_) => OutboundKind::Shadowsocks,
            Outbound::Trojan(_) => OutboundKind::Trojan,
            Outbound::Vmess(_) => OutboundKind::Vmess,
            Outbound::Vless(_) => OutboundKind::Vless,
            Outbound::Hysteria2(_) => OutboundKind::Hysteria2,
            Outbound::PeerExit(_) => OutboundKind::PeerExit,
        }
    }

    /// 出口服务端端点；`Direct` 没有服务端，返回 `None`。
    pub fn server(&self) -> Option<Endpoint> {
        match self {
            Outbound::Direct(_) => None,
            Outbound::Socks5(o) => o.server.as_endpoint(),
            Outbound::Http(o) => o.server.as_endpoint(),
            Outbound::AnyTls(o) => o.server.as_endpoint(),
            Outbound::Shadowsocks(o) => o.server.as_endpoint(),
            Outbound::Trojan(o) => o.server.as_endpoint(),
            Outbound::Vmess(o) => o.server.as_endpoint(),
            Outbound::Vless(o) => o.server.as_endpoint(),
            Outbound::Hysteria2(o) => o.server.as_endpoint(),
            Outbound::PeerExit(o) => Some(Endpoint::overlay(o.peer, o.port)),
        }
    }

    /// 服务端地址，保留尚未解析的域名。
    pub fn server_addr(&self) -> Option<ServerAddr> {
        match self {
            Self::Direct(_) => None,
            Self::Socks5(o) => Some(o.server.clone()),
            Self::Http(o) => Some(o.server.clone()),
            Self::AnyTls(o) => Some(o.server.clone()),
            Self::Shadowsocks(o) => Some(o.server.clone()),
            Self::Trojan(o) => Some(o.server.clone()),
            Self::Vmess(o) => Some(o.server.clone()),
            Self::Vless(o) => Some(o.server.clone()),
            Self::Hysteria2(o) => Some(o.server.clone()),
            Self::PeerExit(o) => Some(Endpoint::overlay(o.peer, o.port).into()),
        }
    }

    pub fn domain_host(&self) -> Option<&str> {
        match self {
            Self::Socks5(o) => o.server.domain_host(),
            Self::Http(o) => o.server.domain_host(),
            Self::AnyTls(o) => o.server.domain_host(),
            Self::Shadowsocks(o) => o.server.domain_host(),
            Self::Trojan(o) => o.server.domain_host(),
            Self::Vmess(o) => o.server.domain_host(),
            Self::Vless(o) => o.server.domain_host(),
            Self::Hysteria2(o) => o.server.domain_host(),
            _ => None,
        }
    }

    /// 这条线路是否需要 EasyTier 覆盖网承载。
    pub fn is_overlay(&self) -> bool {
        match self {
            Outbound::PeerExit(_) => true,
            Outbound::Socks5(o) => o.server.is_overlay(),
            Outbound::Http(o) => o.server.is_overlay(),
            Outbound::AnyTls(o) => o.server.is_overlay(),
            Outbound::Shadowsocks(o) => o.server.is_overlay(),
            Outbound::Trojan(o) => o.server.is_overlay(),
            Outbound::Vmess(o) => o.server.is_overlay(),
            Outbound::Vless(o) => o.server.is_overlay(),
            Outbound::Hysteria2(o) => o.server.is_overlay(),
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
    pub server: ServerAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// 是否支持 UDP ASSOCIATE（QUIC / UDP 流量）。
    #[serde(default = "default_true")]
    pub udp_associate: bool,
}

impl Socks5Outbound {
    pub fn new(name: impl Into<String>, server: impl Into<ServerAddr>) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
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
    pub server: ServerAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// 是否为 TLS（https 代理端口）。
    #[serde(default)]
    pub tls: bool,
}

impl HttpOutbound {
    pub fn new(name: impl Into<String>, server: impl Into<ServerAddr>) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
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
    pub server: ServerAddr,
    /// TLS SNI；`None` 时由服务端地址推导。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// 认证密码。
    pub password: String,
    /// 跳过证书校验（自签证书的内网节点）。
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl AnyTlsOutbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            sni: None,
            password: password.into(),
            skip_cert_verify: false,
            alpn: Vec::new(),
            udp: true,
        }
    }
}

/// Shadowsocks AEAD 出口（SIP004）。
///
/// 只支持 AEAD 密码（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`
/// 与 SS2022 `2022-blake3-*`），明确拒绝 stream cipher 与 SSR 的混淆插件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksOutbound {
    pub name: String,
    pub server: ServerAddr,
    /// AEAD 密码方法名（小写）。
    pub cipher: String,
    pub password: String,
    /// 是否转发 UDP（SS UDP relay）。
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl ShadowsocksOutbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        cipher: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            cipher: cipher.into(),
            password: password.into(),
            udp: true,
        }
    }
}

/// Trojan 出口：TLS 承载 + `sha224(password)` 请求头。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanOutbound {
    pub name: String,
    pub server: ServerAddr,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    /// 走 WebSocket 时的路径；`None` 表示裸 TLS。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    /// WebSocket 的 `Host:` 头。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl TrojanOutbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            password: password.into(),
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
            udp: true,
        }
    }
}

/// VMess 出口（AEAD 头，`alterId = 0`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessOutbound {
    pub name: String,
    pub server: ServerAddr,
    pub uuid: String,
    /// 请求体密码：`"auto"` / `"aes-128-gcm"` / `"chacha20-poly1305"`。
    #[serde(default = "default_vmess_security")]
    pub security: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl VmessOutbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        uuid: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            uuid: uuid.into(),
            security: default_vmess_security(),
            tls: false,
            sni: None,
            skip_cert_verify: false,
            ws_path: None,
            ws_host: None,
            udp: true,
        }
    }
}

/// VLESS 出口（支持 TLS / WebSocket / `xtls-rprx-vision`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessOutbound {
    pub name: String,
    pub server: ServerAddr,
    pub uuid: String,
    /// 可选流控（如 `"xtls-rprx-vision"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl VlessOutbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        uuid: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            uuid: uuid.into(),
            flow: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
            udp: true,
        }
    }
}

/// Hysteria 2 出口（QUIC + HTTP/3 认证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Outbound {
    pub name: String,
    pub server: ServerAddr,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    /// `salamander` 混淆类型；`None` 表示不混淆。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    /// 声明上行带宽（Mbit/s），服务端据此选择 Brutal 拥塞控制。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
}

impl Hysteria2Outbound {
    pub fn new(
        name: impl Into<String>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            server: server.into(),
            password: password.into(),
            sni: None,
            skip_cert_verify: false,
            obfs: None,
            obfs_password: None,
            up_mbps: None,
            down_mbps: None,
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

fn default_vmess_security() -> String {
    "auto".to_owned()
}
