//! EasyTier 配置模型与 `config.toml` / CLI 参数生成。
//!
//! 桌面端采用「双 TUN 解耦架构」（托管完整原生 `easytier-core` 子进程）：
//! - [`EasyTierConfig::new`] 默认 `no_tun = false`、`bind_device = true`，由 EasyTier
//!   原生创建并管理自己的系统虚拟网卡，保证 P2P 打洞、入站访问、UDP 透传与 ICMP 完整可用；
//! - 保留 `no_tun = true` 兼容（用于特殊单 TUN 嵌入或测试场景）；
//! - 始终禁止 EasyTier 修改宿主机系统 DNS（`accept_dns = false`），MagicDNS 由 z-net 内置 DNS 桥接转发；
//! - `rpc_portal` 必须落在回环地址，防止运行时管理端口暴露。

use std::net::SocketAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_core::{NetError, NetResult};

/// EasyTier RPC 默认监听地址——只允许回环。
///
/// RPC 端口能改运行时配置（含 proxy 设置），暴露到网络等于把出口机开放给任意人。
pub const DEFAULT_RPC_PORTAL: &str = "127.0.0.1:15888";

/// EasyTier 默认 MTU（虚拟网内链路）。
pub const DEFAULT_MTU: u16 = 1380;

/// 合法对端 URI 的传输协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerScheme {
    /// 裸 TCP（默认）。
    Tcp,
    /// UDP 打洞（原生）。
    Udp,
    /// WebSocket。
    Ws,
    /// WebSocket over TLS。
    Wss,
    /// QUIC。
    Quic,
    /// WireGuard。
    Wg,
}

impl PeerScheme {
    /// 协议名（与 EasyTier CLI 的 `scheme://` 前缀一致）。
    pub fn as_str(&self) -> &'static str {
        match self {
            PeerScheme::Tcp => "tcp",
            PeerScheme::Udp => "udp",
            PeerScheme::Ws => "ws",
            PeerScheme::Wss => "wss",
            PeerScheme::Quic => "quic",
            PeerScheme::Wg => "wg",
        }
    }

    fn parse(scheme: &str) -> Option<Self> {
        Some(match scheme.to_ascii_lowercase().as_str() {
            "tcp" => PeerScheme::Tcp,
            "udp" => PeerScheme::Udp,
            "ws" => PeerScheme::Ws,
            "wss" => PeerScheme::Wss,
            "quic" => PeerScheme::Quic,
            "wg" => PeerScheme::Wg,
            _ => return None,
        })
    }
}

/// 解析后的对端地址。
///
/// 只做**文本**解析，不做 DNS 查询：`peer.example.com:11010` 允许保留域名，
/// 由 EasyTier 自己解析（它有自己的重连/多地址策略）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerUri {
    pub scheme: PeerScheme,
    /// 主机部分（域名或 IP，IPv6 已去掉方括号）。
    pub host: String,
    pub port: u16,
}

impl PeerUri {
    /// 解析 `scheme://host:port`、`host:port`。
    ///
    /// 不支持路径 / 用户名 / 查询串：EasyTier 的 peer URI 只有协议与地址，
    /// 出现多余成分说明调用方拼错了，宁可报错也不要静默丢弃。
    pub fn parse(input: &str) -> NetResult<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(NetError::Config("empty peer uri".into()));
        }

        let (scheme, rest) = match input.split_once("://") {
            Some((scheme, rest)) => {
                let scheme = PeerScheme::parse(scheme).ok_or_else(|| {
                    NetError::Config(format!("unsupported peer scheme in {input:?}"))
                })?;
                (scheme, rest)
            }
            None => (PeerScheme::Tcp, input),
        };

        if rest.is_empty() {
            return Err(NetError::Config(format!("missing address in {input:?}")));
        }
        if rest.contains('/') || rest.contains('?') || rest.contains('@') {
            return Err(NetError::Config(format!(
                "peer uri must be scheme://host:port, got {input:?}"
            )));
        }

        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| NetError::Config(format!("missing port in {input:?}")))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(NetError::Config(format!("empty host in {input:?}")));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| NetError::Config(format!("bad port in {input:?}")))?;
        if port == 0 {
            return Err(NetError::Config(format!("zero port in {input:?}")));
        }

        Ok(PeerUri {
            scheme,
            host: host.to_owned(),
            port,
        })
    }

    /// 规范化成带协议前缀的形式。
    pub fn to_uri(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{host}:{}", self.scheme.as_str(), self.port)
    }
}

impl std::fmt::Display for PeerUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// EasyTier 实例配置。
///
/// 字段命名贴近 EasyTier 2.6/2.7 的 `config.toml`，支持托管完整原生 `easytier-core`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EasyTierConfig {
    /// 本机实例名（`hostname`），用于对端列表展示。
    pub instance_name: String,
    /// 网络名（组网内的「房间号」）。
    pub network_name: String,
    /// 网络密钥；空字符串表示开放网络（不推荐）。
    #[serde(default)]
    pub network_secret: String,
    /// 本机在虚拟网内的 VIP（如 `10.144.0.3/24`，前缀是虚拟网 CIDR）。
    /// 当 `dhcp = true` 时可忽略。
    pub ipv4: IpNet,
    /// 是否由 EasyTier DHCP 自动分配虚拟 IP。
    #[serde(default)]
    pub dhcp: bool,
    /// 静态对端列表。
    #[serde(default)]
    pub peers: Vec<PeerUri>,
    /// 本机监听地址（`tcp://0.0.0.0:11010` 等）。
    #[serde(default)]
    pub listeners: Vec<String>,
    /// RPC 监听地址，必须是回环。
    #[serde(default = "default_rpc_portal")]
    pub rpc_portal: String,
    /// 是否禁用 TUN；默认 `false`（桌面端双 TUN 架构下由 EasyTier 原生管理自己的虚拟网卡）。
    #[serde(default)]
    pub no_tun: bool,
    /// 指定 EasyTier 虚拟网卡名（如 Windows 下的 `et0`）；为空时由 EasyTier 自动决定。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_name: Option<String>,
    /// 是否将 EasyTier 底层隧道绑定到物理网卡（默认 `true`，与 z-net 代理接管共存防环路）。
    #[serde(default = "default_true")]
    pub bind_device: bool,
    /// Runtime-only physical egress selected by the desktop supervisor.
    /// Never accept an interface index from user or synchronized configuration.
    #[serde(skip)]
    pub underlay_index: Option<std::num::NonZeroU32>,
    /// Real resolvers of the selected physical path for peer and STUN discovery.
    #[serde(skip)]
    pub underlay_dns: Vec<SocketAddr>,
    /// 允许其它节点经本机访问本机所在的物理子网（旁路由能力）。
    #[serde(default)]
    pub proxy_network: bool,
    /// 本机作为 L3 出口节点。
    #[serde(default)]
    pub enable_exit_node: bool,
    /// 本机向组网内发布的子网（家庭网段 / 旁路由网段）。
    #[serde(default)]
    pub subnets: Vec<IpNet>,
    /// 虚拟网 MTU。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// 默认传输协议（如 `tcp` / `udp` / `quic` / `wg` / `ws` / `wss`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_protocol: Option<String>,
    /// 禁用 P2P 打洞，强制走中继。
    #[serde(default)]
    pub disable_p2p: bool,
    /// Disable symmetric NAT hole punching.
    pub disable_sym_hole_punching: bool,
    /// 延迟优先路由模式。
    #[serde(default)]
    pub latency_first: bool,
    /// 开启 KCP 代理加速。
    #[serde(default)]
    pub enable_kcp_proxy: bool,
    /// 开启 QUIC 代理加速。
    #[serde(default)]
    pub enable_quic_proxy: bool,
    /// 私有模式（拒绝其他网络借道中继）。
    #[serde(default)]
    pub private_mode: bool,
    /// 启用 EasyTier 内部 MagicDNS（系统 DNS 仍由 z-net 接管并按后缀转发，不让 EasyTier 改系统 DNS）。
    #[serde(default)]
    pub enable_magic_dns: bool,
    /// MagicDNS 顶级域后缀（默认 `et.net`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tld_dns_zone: Option<String>,
    /// 额外原生 TOML 片段透传（追加在生成配置末尾，用于透传 EasyTier 新版高级参数）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_toml: Option<String>,
    /// 可选：EasyTier 自带的 SOCKS5 监听端口（仅 `no_tun = true` 兼容场景使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5: Option<SocketAddr>,
}

fn default_true() -> bool {
    true
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_rpc_portal() -> String {
    DEFAULT_RPC_PORTAL.to_owned()
}

impl EasyTierConfig {
    /// 构造一个最小可用配置：默认完整原生 TUN 模式（`no_tun = false`、`bind_device = true`）。
    pub fn new(
        instance_name: impl Into<String>,
        network_name: impl Into<String>,
        ipv4: IpNet,
    ) -> Self {
        Self {
            instance_name: instance_name.into(),
            network_name: network_name.into(),
            network_secret: String::new(),
            ipv4,
            dhcp: false,
            peers: Vec::new(),
            listeners: Vec::new(),
            rpc_portal: DEFAULT_RPC_PORTAL.to_owned(),
            no_tun: false,
            dev_name: None,
            bind_device: true,
            underlay_index: None,
            underlay_dns: Vec::new(),
            proxy_network: false,
            enable_exit_node: false,
            subnets: Vec::new(),
            mtu: DEFAULT_MTU,
            default_protocol: None,
            disable_p2p: false,
            disable_sym_hole_punching: true,
            latency_first: false,
            enable_kcp_proxy: false,
            enable_quic_proxy: false,
            private_mode: false,
            enable_magic_dns: false,
            tld_dns_zone: None,
            raw_toml: None,
            socks5: None,
        }
    }

    /// 链式设置网络密钥。
    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.network_secret = secret.into();
        self
    }

    /// 链式追加对端（自动解析并校验 URI）。
    pub fn with_peers<I, S>(mut self, peers: I) -> NetResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for peer in peers {
            self.peers.push(PeerUri::parse(peer.as_ref())?);
        }
        Ok(self)
    }

    /// 链式追加本机向组网发布的子网。
    pub fn with_subnets<I>(mut self, subnets: I) -> Self
    where
        I: IntoIterator<Item = IpNet>,
    {
        self.subnets.extend(subnets);
        self
    }

    /// 校验配置是否可用于启动。
    ///
    /// 安全底线：`rpc_portal` 必须落在回环地址，否则运行时配置可被任意人改写。
    pub fn validate(&self) -> NetResult<()> {
        if self.network_name.trim().is_empty() {
            return Err(NetError::Config("network_name must not be empty".into()));
        }
        if self.network_name.contains(char::is_whitespace) {
            return Err(NetError::Config(format!(
                "network_name must not contain whitespace: {:?}",
                self.network_name
            )));
        }
        if !self.dhcp && self.ipv4.prefix_len() == 0 {
            return Err(NetError::Config(
                "ipv4 must carry the virtual network prefix when dhcp is false".into(),
            ));
        }
        if self.mtu < 576 {
            return Err(NetError::Config(format!("mtu too small: {}", self.mtu)));
        }

        let rpc = self
            .rpc_portal
            .parse::<SocketAddr>()
            .map_err(|_| NetError::Config(format!("bad rpc_portal: {:?}", self.rpc_portal)))?;
        if !rpc.ip().is_loopback() {
            return Err(NetError::Config(format!(
                "rpc_portal must be loopback, got {rpc}"
            )));
        }

        for listener in &self.listeners {
            PeerUri::parse(listener)
                .map_err(|e| NetError::Config(format!("bad listener {listener:?}: {e}")))?;
        }
        Ok(())
    }

    /// 生成 EasyTier CLI 参数（不含可执行文件名）。
    ///
    /// 顺序稳定，便于单测逐项断言与日志 diff。
    pub fn to_cli_args(&self) -> Vec<String> {
        let mut args = vec![
            "--instance-name".to_owned(),
            self.instance_name.clone(),
            "--network-name".to_owned(),
            self.network_name.clone(),
        ];
        if self.dhcp {
            args.push("--dhcp".to_owned());
        } else {
            args.push("--ipv4".to_owned());
            args.push(self.ipv4.to_string());
        }
        args.extend([
            "--rpc-portal".to_owned(),
            self.rpc_portal.clone(),
            "--mtu".to_owned(),
            self.mtu.to_string(),
        ]);
        args.push(format!(
            "--disable-sym-hole-punching={}",
            self.disable_sym_hole_punching
        ));
        if self.no_tun {
            args.push("--no-tun".to_owned());
        }
        if let Some(dev_name) = &self.dev_name {
            if !dev_name.trim().is_empty() {
                args.push("--dev-name".to_owned());
                args.push(dev_name.clone());
            }
        }
        if !self.network_secret.is_empty() {
            args.push("--network-secret".to_owned());
            args.push(self.network_secret.clone());
        }
        for peer in &self.peers {
            args.push("--peers".to_owned());
            args.push(peer.to_uri());
        }
        for listener in &self.listeners {
            args.push("--listeners".to_owned());
            args.push(listener.clone());
        }
        for subnet in &self.subnets {
            args.push("--proxy-networks".to_owned());
            args.push(subnet.to_string());
        }
        if self.proxy_network {
            args.push("--proxy-network".to_owned());
        }
        if self.enable_exit_node {
            args.push("--enable-exit-node".to_owned());
        }
        if let Some(socks5) = self.socks5 {
            args.push("--socks5".to_owned());
            args.push(socks5.to_string());
        }
        args
    }

    /// 生成 EasyTier 2.6/2.7 原生 `config.toml` 文本。
    ///
    /// 供 `easytier-core -c <file>` 直接加载，完整保留原生组网能力，并强制
    /// `accept_dns = false` 防止与 z-net 系统 DNS 接管冲突。
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("# generated by z-net (native EasyTier mode)\n");
        out.push_str(&format!(
            "instance_name = {}\n",
            toml_string(&self.instance_name)
        ));
        out.push_str(&format!(
            "hostname = {}\n",
            toml_string(&self.instance_name)
        ));
        if self.dhcp {
            out.push_str("dhcp = true\n");
        } else {
            out.push_str(&format!("ipv4 = {}\n", toml_string(&self.ipv4.to_string())));
        }
        out.push_str(&format!("rpc_portal = {}\n", toml_string(&self.rpc_portal)));
        if let Some(socks5) = self.socks5 {
            out.push_str(&format!(
                "socks5_proxy = {}\n",
                toml_string(&socks5.to_string())
            ));
        }

        if !self.listeners.is_empty() {
            out.push_str("\nlisteners = [\n");
            for listener in &self.listeners {
                out.push_str(&format!("  {},\n", toml_string(listener)));
            }
            out.push_str("]\n");
        }

        for subnet in &self.subnets {
            out.push_str("\n[[proxy_network]]\n");
            out.push_str(&format!("cidr = {}\n", toml_string(&subnet.to_string())));
        }

        out.push_str("\n[network_identity]\n");
        out.push_str(&format!(
            "network_name = {}\n",
            toml_string(&self.network_name)
        ));
        out.push_str(&format!(
            "network_secret = {}\n",
            toml_string(&self.network_secret)
        ));

        if self.peers.is_empty() {
            out.push_str("\n# no static peers: this node listens for inbound peers\n");
        } else {
            for peer in &self.peers {
                out.push_str("\n[[peer]]\n");
                out.push_str(&format!("uri = {}\n", toml_string(&peer.to_uri())));
            }
        }

        out.push_str("\n[flags]\n");
        out.push_str(&format!(
            "disable_sym_hole_punching = {}\n",
            self.disable_sym_hole_punching
        ));
        out.push_str(&format!("no_tun = {}\n", self.no_tun));
        out.push_str(&format!("bind_device = {}\n", self.bind_device));
        out.push_str(&format!("enable_exit_node = {}\n", self.enable_exit_node));
        out.push_str(&format!("mtu = {}\n", self.mtu));
        // 禁止 EasyTier 修改宿主机系统 DNS；MagicDNS 由 z-net 内置 DNS 按后缀桥接转发。
        out.push_str("accept_dns = false\n");
        if let Some(dev_name) = &self.dev_name {
            if !dev_name.trim().is_empty() {
                out.push_str(&format!("dev_name = {}\n", toml_string(dev_name.trim())));
            }
        }
        if let Some(proto) = &self.default_protocol {
            if !proto.trim().is_empty() {
                out.push_str(&format!(
                    "default_protocol = {}\n",
                    toml_string(proto.trim())
                ));
            }
        }
        if self.disable_p2p {
            out.push_str("disable_p2p = true\n");
        }
        if self.latency_first {
            out.push_str("latency_first = true\n");
        }
        if self.enable_kcp_proxy {
            out.push_str("enable_kcp_proxy = true\n");
        }
        if self.enable_quic_proxy {
            out.push_str("enable_quic_proxy = true\n");
        }
        if self.private_mode {
            out.push_str("private_mode = true\n");
        }
        if let Some(raw) = &self.raw_toml {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                out.push('\n');
                out.push_str(trimmed);
                out.push('\n');
            }
        }
        out
    }
}

/// 极简 TOML 字符串转义：EasyTier 配置里只会出现单行字符串。
fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn vnet() -> IpNet {
        "10.144.0.3/24".parse().unwrap()
    }

    fn sample_cfg() -> EasyTierConfig {
        EasyTierConfig::new("mac-mini", "rea-home", vnet())
            .with_secret("s3cret")
            .with_peers(["tcp://router.lan:11010", "10.0.0.9:11010"])
            .unwrap()
    }

    #[test]
    fn new_config_is_native_tun_and_valid() {
        let cfg = EasyTierConfig::new("n1", "net", vnet());
        assert!(!cfg.no_tun, "must default to full native tun mode");
        assert!(cfg.bind_device, "must default to bind_device=true");
        cfg.validate().unwrap();
    }

    #[test]
    fn dhcp_config_allows_zero_prefix_ipv4() {
        let mut cfg = sample_cfg();
        cfg.dhcp = true;
        cfg.ipv4 = "0.0.0.0/0".parse().unwrap();
        cfg.validate().unwrap();
        let toml = cfg.to_toml();
        assert!(toml.contains("dhcp = true"), "{toml}");
        assert!(!toml.contains("ipv4 ="), "{toml}");
    }

    #[test]
    fn symmetric_hole_punching_policy_is_explicit_in_toml() {
        let mut config = sample_cfg();
        assert!(config.disable_sym_hole_punching);
        assert!(config
            .to_toml()
            .contains("disable_sym_hole_punching = true"));
        config.disable_sym_hole_punching = false;
        assert!(config
            .to_toml()
            .contains("disable_sym_hole_punching = false"));
    }

    #[test]
    fn cli_args_carry_no_tun_only_when_requested() {
        let mut cfg = sample_cfg();
        assert!(!cfg.to_cli_args().iter().any(|a| a == "--no-tun"));
        cfg.no_tun = true;
        let args = cfg.to_cli_args();
        assert_eq!(args.iter().filter(|a| *a == "--no-tun").count(), 1);
    }

    #[test]
    fn cli_args_layout_is_stable() {
        let args = sample_cfg().to_cli_args();
        assert_eq!(
            args,
            vec![
                "--instance-name",
                "mac-mini",
                "--network-name",
                "rea-home",
                "--ipv4",
                "10.144.0.3/24",
                "--rpc-portal",
                "127.0.0.1:15888",
                "--mtu",
                "1380",
                "--disable-sym-hole-punching=true",
                "--network-secret",
                "s3cret",
                "--peers",
                "tcp://router.lan:11010",
                "--peers",
                "tcp://10.0.0.9:11010",
            ]
        );
    }

    #[test]
    fn cli_args_include_subnet_and_roles() {
        let mut cfg = sample_cfg();
        cfg.subnets = vec!["192.168.1.0/24".parse().unwrap()];
        cfg.proxy_network = true;
        cfg.enable_exit_node = true;
        cfg.socks5 = Some("127.0.0.1:1080".parse().unwrap());
        let args = cfg.to_cli_args();
        assert!(args
            .windows(2)
            .any(|w| w == ["--proxy-networks", "192.168.1.0/24"]));
        assert!(args.contains(&"--proxy-network".to_owned()));
        assert!(args.contains(&"--enable-exit-node".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--socks5", "127.0.0.1:1080"]));
    }

    #[test]
    fn toml_emits_native_flags_and_peers() {
        let mut cfg = sample_cfg();
        cfg.dev_name = Some("et0".into());
        cfg.enable_kcp_proxy = true;
        cfg.latency_first = true;
        cfg.subnets.push("192.168.110.0/24".parse().unwrap());
        let toml = cfg.to_toml();
        assert!(toml.contains("no_tun = false"), "{toml}");
        assert!(toml.contains("bind_device = true"), "{toml}");
        assert!(toml.contains("accept_dns = false"), "{toml}");
        assert!(toml.contains("dev_name = \"et0\""), "{toml}");
        assert!(toml.contains("enable_kcp_proxy = true"), "{toml}");
        assert!(toml.contains("latency_first = true"), "{toml}");
        assert!(toml.contains("[[proxy_network]]"), "{toml}");
        assert!(toml.contains("cidr = \"192.168.110.0/24\""), "{toml}");
        assert!(toml.contains("ipv4 = \"10.144.0.3/24\""));
        assert!(toml.contains("network_name = \"rea-home\""));
        assert!(toml.contains("network_secret = \"s3cret\""));
        assert_eq!(toml.matches("[[peer]]").count(), 2);
        assert!(toml.contains("uri = \"tcp://router.lan:11010\""));
        // 裸 host:port 会被规范化成 tcp://
        assert!(toml.contains("uri = \"tcp://10.0.0.9:11010\""));
    }

    #[test]
    fn toml_escapes_strings() {
        let mut cfg = sample_cfg();
        cfg.network_secret = "a\"b\\c".into();
        let toml = cfg.to_toml();
        assert!(toml.contains(r#"network_secret = "a\"b\\c""#), "{toml}");
    }

    #[test]
    fn validate_rejects_non_loopback_rpc() {
        let mut cfg = sample_cfg();
        cfg.rpc_portal = "0.0.0.0:15888".into();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn validate_rejects_bad_fields() {
        let mut cfg = sample_cfg();
        cfg.network_name = "  ".into();
        assert!(cfg.validate().is_err());

        let mut cfg = sample_cfg();
        cfg.network_name = "a b".into();
        assert!(cfg.validate().is_err());

        let mut cfg = sample_cfg();
        cfg.mtu = 300;
        assert!(cfg.validate().is_err());

        let mut cfg = sample_cfg();
        cfg.listeners = vec!["tcp://".into()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_listen_only_node() {
        let cfg = EasyTierConfig::new("router", "rea-home", vnet());
        assert!(cfg.peers.is_empty());
        cfg.validate().unwrap();
    }

    #[test]
    fn peer_uri_parsing() {
        let p = PeerUri::parse("udp://10.0.0.1:11010").unwrap();
        assert_eq!(p.scheme, PeerScheme::Udp);
        assert_eq!(p.host, "10.0.0.1");
        assert_eq!(p.port, 11010);

        // 裸地址默认 tcp
        let p = PeerUri::parse("router.lan:11010").unwrap();
        assert_eq!(p.scheme, PeerScheme::Tcp);
        assert_eq!(p.to_uri(), "tcp://router.lan:11010");

        // IPv6 方括号
        let p = PeerUri::parse("tcp://[fd00::1]:11010").unwrap();
        assert_eq!(p.host, "fd00::1");
        assert_eq!(p.to_uri(), "tcp://[fd00::1]:11010");
    }

    #[test]
    fn peer_uri_rejects_junk() {
        for bad in [
            "",
            "tcp://",
            "tcp://host",
            "socks://host:1",
            "tcp://host:0",
            "tcp://host:99999",
            "tcp://user@host:11010",
            "tcp://host:11010/path",
        ] {
            assert!(PeerUri::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn ipv4_prefix_zero_is_rejected() {
        let mut cfg = sample_cfg();
        cfg.ipv4 = IpNet::new(Ipv4Addr::new(10, 0, 0, 3).into(), 32).unwrap();
        // /32 合法（单机虚拟网），只有 /0 被拒
        cfg.validate().unwrap();
        cfg.ipv4 = "0.0.0.0/0".parse().unwrap();
        assert!(cfg.validate().is_err());
    }
}
