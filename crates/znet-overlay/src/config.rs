//! EasyTier 配置模型与 `no-tun` 配置生成。
//!
//! z-net 只在客户端内管理**唯一一个 TUN**，EasyTier 必须以 `no-tun` 模式运行：
//! 不创建系统网卡、不下发系统路由，虚拟 IP 只存在于 EasyTier 自己的用户态栈里
//! （见 `ARCHITECTURE.md` §2.1）。因此：
//!
//! - [`EasyTierConfig::new`] 直接产出 `no_tun = true` 的配置；
//! - [`EasyTierConfig::validate`] 把 `no_tun == false` 判为**配置错误**，
//!   从源头杜绝「EasyTier 自己建 utun」这种事；
//! - [`EasyTierConfig::to_cli_args`] / [`EasyTierConfig::to_toml`] 两条落地路径
//!   都保证带上 `--no-tun` / `no_tun = true`。
//!
//! 配置生成是**纯函数**，不接触任何 I/O，因此可以在单测里逐字断言。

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
/// 字段命名尽量贴近 EasyTier 2.7 的 `config.toml`，减少两套模型的翻译成本。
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
    pub ipv4: IpNet,
    /// 静态对端列表。
    #[serde(default)]
    pub peers: Vec<PeerUri>,
    /// 本机监听地址（`tcp://0.0.0.0:11010` 等）。
    #[serde(default)]
    pub listeners: Vec<String>,
    /// RPC 监听地址，必须是回环。
    #[serde(default = "default_rpc_portal")]
    pub rpc_portal: String,
    /// **恒为 `true`**：EasyTier 不得创建系统网卡。
    #[serde(default = "default_true")]
    pub no_tun: bool,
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
    /// 原型期便捷开关：EasyTier 自带的 SOCKS5 监听端口。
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
    /// 构造一个最小可用配置：**固定 `no-tun`**，其余能力默认关闭。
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
            peers: Vec::new(),
            listeners: Vec::new(),
            rpc_portal: DEFAULT_RPC_PORTAL.to_owned(),
            no_tun: true,
            proxy_network: false,
            enable_exit_node: false,
            subnets: Vec::new(),
            mtu: DEFAULT_MTU,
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
    /// 除字段合法性外，有两条安全底线：
    /// 1. `no_tun` 必须为 `true`——否则 EasyTier 会自己建 utun，破坏单 TUN 架构；
    /// 2. `rpc_portal` 必须落在回环地址——否则出口机的运行时可被任意人改写。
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
        if !self.no_tun {
            return Err(NetError::Config(
                "no_tun must be true: z-net owns the only TUN device".into(),
            ));
        }
        if self.ipv4.prefix_len() == 0 {
            return Err(NetError::Config(
                "ipv4 must carry the virtual network prefix".into(),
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
            "--ipv4".to_owned(),
            self.ipv4.to_string(),
            "--rpc-portal".to_owned(),
            self.rpc_portal.clone(),
            "--mtu".to_owned(),
            self.mtu.to_string(),
            // 无条件携带：即使结构体被反序列化成 no_tun=false，启动参数也不允许建网卡。
            "--no-tun".to_owned(),
        ];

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
            args.push("--subnet".to_owned());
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

    /// 生成 EasyTier 2.7 的 `config.toml` 文本。
    ///
    /// 进程内嵌入时直接喂给 `easytier-core`；独立进程方案则写盘后 `--config-file`。
    /// `no_tun` 恒定写入 `true`（理由同 [`Self::to_cli_args`]）。
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("# generated by z-net; EasyTier must never create a TUN device\n");
        out.push_str(&format!(
            "instance_name = {}\n",
            toml_string(&self.instance_name)
        ));
        out.push_str(&format!(
            "hostname = {}\n",
            toml_string(&self.instance_name)
        ));
        out.push_str(&format!("ipv4 = {}\n", toml_string(&self.ipv4.to_string())));
        out.push_str(&format!("mtu = {}\n", self.mtu));
        out.push_str(&format!("rpc_portal = {}\n", toml_string(&self.rpc_portal)));
        out.push_str("no_tun = true\n");
        out.push_str(&format!("proxy_network = {}\n", self.proxy_network));
        out.push_str(&format!("enable_exit_node = {}\n", self.enable_exit_node));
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

        if !self.subnets.is_empty() {
            out.push_str("\n[[proxy_network_ranges]]\n");
            for subnet in &self.subnets {
                out.push_str(&format!("cidr = {}\n", toml_string(&subnet.to_string())));
            }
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
            out.push_str("\n# no static peers: this node only listens\n");
        } else {
            for peer in &self.peers {
                out.push_str("\n[[peer]]\n");
                out.push_str(&format!("uri = {}\n", toml_string(&peer.to_uri())));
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
    fn new_config_is_no_tun_and_valid() {
        let cfg = EasyTierConfig::new("n1", "net", vnet());
        assert!(cfg.no_tun, "must default to no-tun");
        cfg.validate().unwrap();
    }

    #[test]
    fn validate_rejects_tun_mode() {
        let mut cfg = sample_cfg();
        cfg.no_tun = false;
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("no_tun must be true"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn cli_args_always_carry_no_tun() {
        let mut cfg = sample_cfg();
        // 即便有人把它反序列化成 false，启动参数也必须带 --no-tun。
        cfg.no_tun = false;
        let args = cfg.to_cli_args();
        assert!(args.iter().any(|a| a == "--no-tun"));
        assert_eq!(
            args.iter().filter(|a| *a == "--no-tun").count(),
            1,
            "no-tun must be emitted exactly once"
        );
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
                "--no-tun",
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
        assert!(args.windows(2).any(|w| w == ["--subnet", "192.168.1.0/24"]));
        assert!(args.contains(&"--proxy-network".to_owned()));
        assert!(args.contains(&"--enable-exit-node".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--socks5", "127.0.0.1:1080"]));
    }

    #[test]
    fn toml_forces_no_tun_and_contains_peers() {
        let mut cfg = sample_cfg();
        cfg.no_tun = false; // 仍然必须输出 true
        let toml = cfg.to_toml();
        assert!(toml.contains("no_tun = true"), "{toml}");
        assert!(!toml.contains("no_tun = false"));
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
