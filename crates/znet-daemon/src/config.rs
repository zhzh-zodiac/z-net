//! 单一 `znet.toml` 配置加载器（Wave 2.5 / 分组 A）。
//!
//! 一个文件描述整台设备的运行形态，不再拆成 Clash 档案 + EasyTier 命令行 +
//! 手写脚本三份配置（见 `ARCHITECTURE.md` §2.1）：
//!
//! ```toml
//! [network]              # EasyTier 组网（完整原生 TUN 模式）
//! [[outbounds]]          # 多条命名线路：Direct / Socks5 / Http / AnyTls / PeerExit
//! [[urltest]]            # URLTest 节点组（自动测速选优）
//! [[scenes]]             # 场景规则组（域名 / IP / 进程 + enabled 开关）
//! [dns]                  # fake-ip + fake-ip-filter 白名单
//! [bypass]               # 旁路清单（docker vpnkit / aTrust 网关）
//! [sharing]              # 单机多端口共享 + ExitAcl 白名单
//! [daemon]               # 进程 / 恢复 / socket 等运行参数
//! ```
//!
//! ## 校验优先于启动
//!
//! [`ZnetConfig::validate`] 是**纯函数**，不碰 I/O，覆盖四类容易配错的地方：
//!
//! 1. 线路名重复，或场景 / URLTest 引用了不存在的线路；
//! 2. EasyTier 配置违反回环 RPC 等安全底线；
//! 3. 共享端口冲突，或桥接线路用了非 SOCKS5 协议；
//! 4. `fake-ip-filter` 模式非法、旁路 CIDR 写错。
//!
//! `znetd --dry-run` 正是只跑这一层：无 root 也能确认「配置能不能起来」。
//!
//! ## 与其他 crate 的关系
//!
//! 本模块只做**模型与转换**，不持有运行时对象：转出来的 [`Outbound`] /
//! [`SceneRuleGroup`] / [`EasyTierConfig`] 都是 `znet-core` 与 `znet-overlay`
//! 的既有类型，运行时装配由 [`crate::runtime`] 负责。

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_core::{
    AnyTlsOutbound, DirectOutbound, HttpOutbound, Hysteria2Outbound, NetError, NetResult, Outbound,
    PeerExitOutbound, SceneGroup, SceneRuleGroup, ShadowsocksOutbound, Socks5Outbound,
    TrojanOutbound, VlessOutbound, VmessOutbound, DEFAULT_EXIT_DISCOVERY_PORT,
    DEFAULT_PEER_EXIT_PORT,
};
use znet_overlay::{EasyTierConfig, PeerUri};

/// 默认配置文件名。
pub const DEFAULT_CONFIG_FILE: &str = "znet.toml";

/// 默认内置 DNS 监听地址（53 端口由 TUN 侧截获，无需 root 绑定特权端口）。
pub const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:1053";

/// 默认 fake-ip 网段（RFC 2544 基准测试网段，未被公网使用）。
pub const DEFAULT_FAKE_IP_RANGE: &str = "198.18.0.0/15";

/// 默认共享虚拟端口（默认出站）。
pub const DEFAULT_SHARING_PORT: u16 = 1080;

/// 默认的组网内 DNS 上游超时（毫秒）。
pub const DEFAULT_DNS_UPSTREAM_TIMEOUT_MILLIS: u64 = 3_000;

/// 默认恢复监听轮询间隔（毫秒）。
pub const DEFAULT_RECOVERY_POLL_MILLIS: u64 = 2_000;

/// EasyTier 官方默认 RPC 门户端口（回环）。
pub const DEFAULT_NETWORK_RPC_PORTAL: &str = "127.0.0.1:15888";

/// EasyTier 官方默认监听端口。
pub const DEFAULT_NETWORK_PORT: u16 = 11010;

/// 一份完整的 `znet.toml`。
///
/// `deny_unknown_fields` 是刻意的：把 `[outbunds]` 这类拼写错误变成启动期错误，
/// 而不是让用户以为线路已生效、实际一路回落到默认出口。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZnetConfig {
    #[serde(
        default,
        serialize_with = "znet_updater::UpdateConfig::serialize_saved"
    )]
    pub update: znet_updater::UpdateConfig,
    /// EasyTier 组网配置（必填）。
    pub network: NetworkConfig,
    #[serde(default)]
    pub subscriptions: Vec<znet_sub::SubscriptionConfig>,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
    /// 命名线路表；名字在文件内唯一。
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    /// URLTest 节点组。
    #[serde(default)]
    pub urltest: Vec<UrlTestGroupConfig>,
    /// 场景规则组（含 `enabled` 开关）。
    #[serde(default)]
    pub scenes: Vec<SceneRuleGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scene_groups: Vec<SceneGroup>,
    /// 内置 fake-ip DNS。
    #[serde(default)]
    pub dns: DnsConfig,
    /// 旁路清单。
    #[serde(default)]
    pub bypass: BypassConfig,
    /// 单机多端口共享。
    #[serde(default)]
    pub sharing: SharingConfig,
    /// 运行时参数。
    #[serde(default)]
    pub daemon: DaemonConfig,
    /// 实时网络监控与流量统计配置。
    #[serde(default)]
    pub metrics: crate::metrics::MetricsConfig,
}

/// 读取配置文件原始文本，优先按 UTF-8 解码，失败时回退到 GB18030（兼容 GBK / CP936）。
///
/// 返回 `(去除 UTF-8 BOM 后的文本, 是否经历了 GBK/GB18030 转码)`。
pub fn read_config_text(path: impl AsRef<Path>) -> NetResult<(String, bool)> {
    let path = path.as_ref();
    let bytes = std::fs::read(path)
        .map_err(|err| NetError::Config(format!("cannot read config {}: {err}", path.display())))?;
    match String::from_utf8(bytes) {
        Ok(text) => {
            let cleaned = text
                .strip_prefix('\u{feff}')
                .map(str::to_owned)
                .unwrap_or(text);
            Ok((cleaned, false))
        }
        Err(err) => {
            let bytes = err.into_bytes();
            let (decoded, _, had_errors) = encoding_rs::GB18030.decode(&bytes);
            if had_errors {
                return Err(NetError::Config(format!(
                    "cannot read config {}: file is neither valid UTF-8 nor GBK/GB18030",
                    path.display()
                )));
            }
            Ok((decoded.into_owned(), true))
        }
    }
}

/// 锁文件独立于被原子替换的配置文件。离线调用方在读取前加锁，使用同一 guard 保存。
pub struct ConfigFileLock {
    path: PathBuf,
    #[cfg(unix)]
    _lock: nix::fcntl::Flock<std::fs::File>,
    #[cfg(not(unix))]
    _lock: std::fs::File,
}

impl ConfigFileLock {
    pub fn acquire(path: &Path) -> NetResult<Self> {
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
        #[cfg(not(any(unix, windows)))]
        options.create_new(true);
        let file = options.open(lock_path)?;
        #[cfg(unix)]
        let file = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, err)| NetError::Config(format!("cannot lock config: {err}")))?;
        Ok(Self {
            path: path.to_owned(),
            _lock: file,
        })
    }

    pub fn save_atomic(&self, config: &ZnetConfig) -> NetResult<()> {
        self.save_checked(config, None)
    }

    pub(crate) fn save_checked(
        &self,
        config: &ZnetConfig,
        expected: Option<&[u8]>,
    ) -> NetResult<()> {
        let text = toml::to_string_pretty(config)
            .map_err(|err| NetError::Config(format!("cannot serialize config: {err}")))?;
        write_checked(
            &self.path,
            &text,
            !config.daemon.remote_control.is_default()
                || !config.daemon.mobile_gateway.is_default(),
            expected,
        )
    }
}

#[cfg(not(any(unix, windows)))]
impl Drop for ConfigFileLock {
    fn drop(&mut self) {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".lock");
        let _ = std::fs::remove_file(path);
    }
}

/// 原子写入配置文本（通过同目录临时文件 + sync + rename，敏感配置强制私有权限）。
///
/// Windows 上自动添加 UTF-8 BOM，避免 PowerShell 5.1 或旧版记事本将无 BOM UTF-8
/// 误判为系统默认 GBK（CP936）导致再次保存时中文乱码。
pub fn write_private_state(path: &Path, text: &str) -> NetResult<()> {
    write_text_atomic_mode(path, text, true)
}

fn write_text_atomic_mode(path: &Path, text: &str, force_private_mode: bool) -> NetResult<()> {
    write_checked(path, text, force_private_mode, None)
}
fn write_checked(
    path: &Path,
    text: &str,
    force_private_mode: bool,
    expected: Option<&[u8]>,
) -> NetResult<()> {
    use std::io::Write;
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let filename = path
        .file_name()
        .ok_or_else(|| NetError::Config("config path has no filename".into()))?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    for nonce in 0..100 {
        let temporary = directory.join(format!(
            ".{}.{}.{}.tmp",
            filename.to_string_lossy(),
            std::process::id(),
            nonce
        ));
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        let file = if force_private_mode {
            znet_platform::windows::create_private_file(&temporary)
        } else {
            options.write(true).create_new(true).open(&temporary)
        };
        #[cfg(not(windows))]
        let file = options.write(true).create_new(true).open(&temporary);
        let mut file = match file {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(NetError::Config(format!(
                    "cannot create temporary config: {err}"
                )))
            }
        };
        let permissions = std::fs::metadata(path)
            .ok()
            .filter(|_| !force_private_mode)
            .map(|metadata| metadata.permissions());
        #[cfg(unix)]
        let permissions = permissions.or_else(|| {
            use std::os::unix::fs::PermissionsExt;
            Some(std::fs::Permissions::from_mode(0o600))
        });
        if let Some(permissions) = permissions {
            if let Err(err) = file.set_permissions(permissions) {
                let _ = std::fs::remove_file(&temporary);
                return Err(NetError::Config(format!(
                    "cannot preserve config permissions: {err}"
                )));
            }
        }
        let result = (|| -> std::io::Result<()> {
            #[cfg(windows)]
            file.write_all(b"\xEF\xBB\xBF")?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
            drop(file);
            if let Some(old) = expected {
                if std::fs::read(path)? != old {
                    return Err(std::io::Error::other("配置已变化，请重新比较"));
                }
            }
            std::fs::rename(&temporary, path)?;
            if let Ok(directory_file) = std::fs::File::open(directory) {
                let _ = directory_file.sync_all();
            }
            Ok(())
        })();
        if let Err(err) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(NetError::Config(format!(
                "cannot write config {}: {err}",
                path.display()
            )));
        }
        return Ok(());
    }
    Err(NetError::Config(
        "cannot allocate temporary config filename".into(),
    ))
}

impl ZnetConfig {
    /// Write a complete configuration through a temporary file in the same directory.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> NetResult<()> {
        ConfigFileLock::acquire(path.as_ref())?.save_atomic(self)
    }

    /// 从文件读取并解析（不做校验；自动兼容 UTF-8 BOM 与 GBK/GB18030）。
    pub fn load(path: impl AsRef<Path>) -> NetResult<Self> {
        let path = path.as_ref();
        let (text, _) = read_config_text(path)?;
        let mut config = Self::parse(&text)
            .map_err(|err| NetError::Config(format!("invalid config {}: {err}", path.display())))?;
        config.source_path = Some(path.to_path_buf());
        Ok(config)
    }

    /// 解析 TOML 文本（不做校验；自动忽略开头的 UTF-8 BOM）。
    pub fn parse(text: &str) -> NetResult<Self> {
        let text = text.trim_start_matches('\u{feff}');
        toml::from_str(text).map_err(|err| NetError::Config(format!("toml parse error: {err}")))
    }

    /// 从文件读取、解析并校验（纯读，不改写原文件）。
    pub fn load_validated(path: impl AsRef<Path>) -> NetResult<Self> {
        let config = Self::load(path)?;
        config.validate()?;
        Ok(config)
    }

    /// 从文件读取、解析并校验；若原文件为 GBK/GB18030，校验通过后自动原子重写为 UTF-8（保留注释与排版）。
    ///
    /// 返回 `(配置, 是否已从 GBK/GB18030 转换为 UTF-8)`。
    pub fn load_validated_and_normalize_encoding(
        path: impl AsRef<Path>,
    ) -> NetResult<(Self, bool)> {
        let path = path.as_ref();
        let (text, converted_from_gbk) = read_config_text(path)?;
        let mut config = Self::parse(&text)
            .map_err(|err| NetError::Config(format!("invalid config {}: {err}", path.display())))?;
        config.source_path = Some(path.to_path_buf());
        config.validate()?;
        if converted_from_gbk {
            let rewrite = ConfigFileLock::acquire(path).and_then(|_lock| {
                if read_config_text(path)? != (text.clone(), true) {
                    return Err(NetError::Config("config changed during conversion".into()));
                }
                write_text_atomic_mode(path, &text, !config.daemon.remote_control.is_default())
            });
            if let Err(err) = rewrite {
                eprintln!(
                    "warn: config {} was decoded from GBK/GB18030 but could not be rewritten as UTF-8: {err}",
                    path.display()
                );
                return Ok((config, false));
            }
        }
        Ok((config, converted_from_gbk))
    }

    /// 全量校验。任何一条不合格都返回 `NetError::Config`。
    pub fn validate(&self) -> NetResult<()> {
        self.update.validate().map_err(NetError::Config)?;
        self.network.validate()?;
        let mut sub_ids = std::collections::HashSet::new();
        for sub in &self.subscriptions {
            sub.validate()?;
            if !sub_ids.insert(&sub.id) {
                return Err(NetError::Config(format!(
                    "duplicate subscription id {:?}",
                    sub.id
                )));
            }
        }
        if self.outbounds.iter().any(|o| o.name().starts_with("sub:"))
            || self.urltest.iter().any(|g| g.name.starts_with("sub:"))
        {
            return Err(NetError::Config(
                "sub: namespace is reserved for subscriptions".into(),
            ));
        }

        // 1) 线路名唯一且非空。
        let mut names: Vec<&str> = Vec::with_capacity(self.outbounds.len());
        for outbound in &self.outbounds {
            let name = outbound.name().trim();
            if name.is_empty() {
                return Err(NetError::Config("outbound name must not be empty".into()));
            }
            if names.contains(&name) {
                return Err(NetError::Config(format!(
                    "duplicate outbound name {name:?}"
                )));
            }
            outbound.to_outbound()?;
            names.push(name);
        }
        if names.is_empty() {
            return Err(NetError::Config(
                "at least one [[outbounds]] entry is required".into(),
            ));
        }

        // 2) 场景规则组必须引用已存在的线路。
        let mut scene_ids: Vec<&str> = Vec::with_capacity(self.scenes.len());
        for scene in &self.scenes {
            if scene.id.trim().is_empty() {
                return Err(NetError::Config("scene id must not be empty".into()));
            }
            if scene_ids.contains(&scene.id.as_str()) {
                return Err(NetError::Config(format!(
                    "duplicate scene id {:?}",
                    scene.id
                )));
            }
            scene_ids.push(&scene.id);
            // 目标线路的合法性在 URLTest 组名收集完成后统一校验：场景可以指向
            // 普通线路，也可以指向 URLTest 节点组。
        }

        // 3) URLTest 节点组：至少一个节点，且全部是已配置线路。
        let mut group_names: Vec<&str> = Vec::with_capacity(self.urltest.len());
        for group in &self.urltest {
            if group.name.trim().is_empty() {
                return Err(NetError::Config(
                    "urltest group name must not be empty".into(),
                ));
            }
            if group_names.contains(&group.name.as_str()) {
                return Err(NetError::Config(format!(
                    "duplicate urltest group name {:?}",
                    group.name
                )));
            }
            group_names.push(&group.name);
            if group.nodes.is_empty() {
                return Err(NetError::Config(format!(
                    "urltest group {:?} needs at least 1 node, got {}",
                    group.name,
                    group.nodes.len()
                )));
            }
            for node in &group.nodes {
                if !names.contains(&node.as_str()) {
                    return Err(NetError::Config(format!(
                        "urltest group {:?} references unknown outbound {node:?}",
                        group.name
                    )));
                }
            }
            group.validate()?;
        }

        // URLTest 组名不能与线路名冲突：两者共用同一份「线路」寻址空间。
        for group in &self.urltest {
            if names.contains(&group.name.as_str()) {
                return Err(NetError::Config(format!(
                    "urltest group {:?} collides with an outbound of the same name",
                    group.name
                )));
            }
        }

        let targets = self.all_node_names();
        for scene in &self.scenes {
            let target = &scene.outbound;
            if !targets.contains(target) {
                return Err(NetError::Config(format!(
                    "scene {:?} references unknown outbound/urltest group {target:?}",
                    scene.id
                )));
            }
        }
        if self
            .scene_groups
            .iter()
            .filter(|group| group.is_subscription() && group.enabled)
            .count()
            > 1
        {
            return Err(NetError::Config(
                "only one subscription scene group may be enabled".into(),
            ));
        }
        let mut scene_group_ids = std::collections::HashSet::new();
        for group in &self.scene_groups {
            if group.id.trim().is_empty() || !scene_group_ids.insert(&group.id) {
                return Err(NetError::Config(format!(
                    "empty or duplicate scene group ID {:?}",
                    group.id
                )));
            }
            if let Some(id) = group.subscription_id() {
                if group.id != format!("sub:{id}")
                    || !self
                        .subscriptions
                        .iter()
                        .any(|sub| sub.id == id && sub.enabled && sub.import_rules)
                {
                    return Err(NetError::Config(format!(
                        "invalid subscription scene group {:?}",
                        group.id
                    )));
                }
            }
            let mut child_ids = std::collections::HashSet::new();
            for scene in &group.scenes {
                if scene.id.trim().is_empty() || !child_ids.insert(&scene.id) {
                    return Err(NetError::Config(format!(
                        "empty or duplicate scene ID {:?} in group {:?}",
                        scene.id, group.id
                    )));
                }
                let target = &scene.outbound;
                if !(targets.contains(target) || group.is_subscription() && target == "direct") {
                    return Err(NetError::Config(format!(
                        "scene {}/{} references unknown outbound {target:?}",
                        group.id, scene.id
                    )));
                }
            }
            znet_proxy::rules::RuleTable::compile(&group.scenes, None)?;
        }

        self.dns.validate()?;
        self.bypass.validate()?;
        crate::desktop_links::validate(self)?;
        self.sharing.validate(&names)?;
        self.daemon
            .validate_targets(&self.outbounds, &self.subscription_names(), &self.urltest)?;
        if let Some(target) = &self.daemon.default_exit {
            if !targets.contains(target) {
                return Err(NetError::Config(format!("unknown default exit {target:?}")));
            }
        }
        Ok(())
    }

    pub fn subscription_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for sub in self.subscriptions.iter().filter(|s| s.enabled) {
            names.push(format!("sub:{}", sub.id));
            if sub.region_groups {
                for (code, _) in znet_sub::REGIONS {
                    names.push(format!("sub:{}:{code}", sub.id));
                }
            }
        }
        names
    }
    pub fn subscription_target(&self, name: &str) -> bool {
        self.subscription_names().iter().any(|n| n == name)
    }
    pub fn subscription_cache_dir(&self) -> PathBuf {
        self.source_path
            .as_deref()
            .map(|p| p.parent().unwrap_or(Path::new(".")).join("subscriptions"))
            .unwrap_or_else(|| std::env::temp_dir().join("z-net").join("subscriptions"))
    }
    /// 转成 `znet-core` 的线路表。
    pub fn outbounds(&self) -> NetResult<Vec<Outbound>> {
        self.outbounds
            .iter()
            .map(OutboundConfig::to_outbound)
            .collect()
    }

    /// 场景规则组（与文件顺序一致）。
    pub fn scenes(&self) -> Vec<SceneRuleGroup> {
        self.scenes.clone()
    }

    /// 默认出口名：优先 `[daemon].default_exit`，否则取第一条非 URLTest 线路。
    pub fn default_exit(&self) -> Option<String> {
        if let Some(name) = &self.daemon.default_exit {
            return Some(name.clone());
        }
        self.outbounds
            .first()
            .map(|outbound| outbound.name().to_owned())
    }

    /// 可用于场景和默认出口的线路、组及已启用订阅的缓存节点。
    pub fn all_node_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .outbounds
            .iter()
            .map(|outbound| outbound.name().to_owned())
            .collect();
        names.extend(self.urltest.iter().map(|group| group.name.clone()));
        names.extend(self.subscription_names());
        let cache_dir = self.subscription_cache_dir();
        for sub in self.subscriptions.iter().filter(|sub| sub.enabled) {
            let Ok(cache) =
                znet_sub::SubscriptionCache::load(cache_dir.join(format!("{}.json", sub.id)))
            else {
                continue;
            };
            if cache.id == sub.id && cache.nodes.len() <= znet_sub::MAX_NODES {
                let prefix = format!("sub:{}/", sub.id);
                names.extend(cache.nodes.into_iter().filter_map(|node| {
                    (node.outbound_name.starts_with(&prefix)
                        && node.outbound.name() == node.outbound_name)
                        .then_some(node.outbound_name)
                }));
            }
        }
        names
    }

    /// 供 `validate` 子命令展示的摘要（脱敏：不输出任何密码）。
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "network": {
                "network_name": self.network.network_name,
                "instance_name": self.network.instance_name,
                "virtual_ipv4": self.network.virtual_ipv4.to_string(),
                "no_tun": false,
                "peers": self.network.peers.len(),
            },
            "outbounds": self.outbounds.iter().map(|outbound| serde_json::json!({
                "name": outbound.name(),
                "type": outbound.kind(),
            })).collect::<Vec<_>>(),
            "urltest": self.urltest.iter().map(|group| serde_json::json!({
                "name": group.name,
                "nodes": group.nodes,
                "url": group.url,
                "interval_secs": group.interval().as_secs(),
            })).collect::<Vec<_>>(),
            "scenes": self.scenes.iter().map(|scene| serde_json::json!({
                "id": scene.id,
                "name": scene.name,
                "enabled": scene.enabled,
                "outbound": scene.outbound,
                "rules": scene.rules.len(),
            })).collect::<Vec<_>>(),
            "dns": {
                "enabled": self.dns.enabled,
                "listen": self.dns.listen,
                "fake_ip_range": self.dns.fake_ip_range.to_string(),
                "ttl_secs": self.dns.ttl_secs,
                "fake_ip_filter": self.dns.fake_ip_filter.len(),
            },
            "bypass": {
                "cidrs": self.bypass.cidrs,
                "no_resolve": self.bypass.no_resolve,
            },
            "sharing": {
                "enabled": self.sharing.enabled,
                "vip": self.sharing.vip.map(|ip| ip.to_string()),
                "ports": self.sharing.lines.iter().map(|line| line.port).collect::<Vec<_>>(),
                "acl_peers": self.sharing.acl.peers,
            },
        })
    }
}

/// EasyTier 组网配置。
///
/// 字段与 [`EasyTierConfig`] 一一对应，但全部用「人写 TOML 友好」的字符串，
/// 转换时再解析；默认以完整原生 TUN 模式（`no_tun = false`、`bind_device = true`）运行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Whether the EasyTier mesh should be connected.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 本机实例名。
    pub instance_name: String,
    /// 网络名（组网的「房间号」）。
    pub network_name: String,
    /// 网络密钥；空串表示开放网络。
    #[serde(default)]
    pub network_secret: String,
    /// 本机虚拟 IP / 前缀（`10.144.0.10/24`）；开启 `dhcp = true` 时可忽略。
    pub virtual_ipv4: IpNet,
    /// 是否启用 EasyTier DHCP 自动分配 VIP。
    #[serde(default)]
    pub dhcp: bool,
    /// 静态对端（`tcp://router.lan:11010`）。
    #[serde(default)]
    pub peers: Vec<String>,
    /// 本机监听地址；缺省使用 EasyTier 官方标准 `11010`。
    #[serde(default = "default_network_listeners")]
    pub listeners: Vec<String>,
    /// RPC 监听地址，必须是回环（缺省 `127.0.0.1:15888`）。
    #[serde(default = "default_rpc_portal")]
    pub rpc_portal: String,
    /// 指定 EasyTier 虚拟网卡名（如 Windows 下的 `et0`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_name: Option<String>,
    /// 绑定物理网卡防环路（默认 `true`）。
    #[serde(default = "default_true")]
    pub bind_device: bool,
    /// 允许其它节点经本机访问本机物理子网。
    #[serde(default)]
    pub proxy_network: bool,
    /// 本机作为 L3 出口节点。
    #[serde(default)]
    pub enable_exit_node: bool,
    /// 向组网内发布的子网。
    #[serde(default)]
    pub subnets: Vec<IpNet>,
    /// 虚拟网 MTU。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// 默认传输协议（`tcp` / `udp` / `quic` / `wg` / `ws` / `wss`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_protocol: Option<String>,
    /// 禁用 P2P 打洞。
    #[serde(default)]
    pub disable_p2p: bool,
    /// 禁用 EasyTier 对称 NAT 打洞。
    #[serde(default = "default_true")]
    pub disable_sym_hole_punching: bool,
    /// 延迟优先模式。
    #[serde(default)]
    pub latency_first: bool,
    /// 开启 KCP 代理加速。
    #[serde(default)]
    pub enable_kcp_proxy: bool,
    /// 开启 QUIC 代理加速。
    #[serde(default)]
    pub enable_quic_proxy: bool,
    /// 私有模式。
    #[serde(default)]
    pub private_mode: bool,
    /// 启用 EasyTier MagicDNS（由 z-net 内置 DNS 按后缀桥接转发，不修改宿主机 DNS）。
    #[serde(default)]
    pub enable_magic_dns: bool,
    /// MagicDNS 顶级域后缀（默认 `et.net`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tld_dns_zone: Option<String>,
    /// 额外原生 EasyTier TOML 片段透传。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_toml: Option<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            instance_name: "znet-node".into(),
            network_name: "znet".into(),
            network_secret: String::new(),
            virtual_ipv4: "10.144.0.10/24".parse().expect("static cidr is valid"),
            dhcp: false,
            peers: Vec::new(),
            listeners: default_network_listeners(),
            rpc_portal: default_rpc_portal(),
            dev_name: default_easytier_dev_name(),
            bind_device: true,
            proxy_network: false,
            enable_exit_node: false,
            subnets: Vec::new(),
            mtu: default_mtu(),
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
        }
    }
}

fn default_easytier_dev_name() -> Option<String> {
    if cfg!(windows) {
        Some("et0".to_owned())
    } else {
        None
    }
}

impl NetworkConfig {
    /// 实际生效的监听地址：显式配置为空时回落到 EasyTier 官方标准端口（11010）。
    pub fn effective_listeners(&self) -> Vec<String> {
        if self.listeners.is_empty() {
            default_network_listeners()
        } else {
            self.listeners.clone()
        }
    }

    /// 实际生效的 RPC 门户：显式配置为空时回落到 `127.0.0.1:15888`。
    pub fn effective_rpc_portal(&self) -> String {
        if self.rpc_portal.trim().is_empty() {
            default_rpc_portal()
        } else {
            self.rpc_portal.clone()
        }
    }

    /// Use the same adapter identity for sidecar startup and live VIP checks.
    pub fn effective_dev_name(&self) -> Option<String> {
        self.dev_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .or_else(default_easytier_dev_name)
    }

    /// 校验并转成 EasyTier 配置（完整原生 TUN 模式，`no_tun = false`）。
    pub fn to_easytier(&self) -> NetResult<EasyTierConfig> {
        self.validate()?;
        let mut peers = Vec::with_capacity(self.peers.len());
        for peer in &self.peers {
            peers.push(PeerUri::parse(peer)?);
        }
        Ok(EasyTierConfig {
            instance_name: self.instance_name.clone(),
            network_name: self.network_name.clone(),
            network_secret: self.network_secret.clone(),
            ipv4: self.virtual_ipv4,
            dhcp: self.dhcp,
            peers,
            listeners: self.effective_listeners(),
            rpc_portal: self.effective_rpc_portal(),
            no_tun: false,
            dev_name: self.effective_dev_name(),
            bind_device: self.bind_device,
            underlay_index: None,
            underlay_dns: Vec::new(),
            proxy_network: self.proxy_network,
            enable_exit_node: self.enable_exit_node,
            subnets: self.subnets.clone(),
            mtu: self.mtu,
            default_protocol: self.default_protocol.clone(),
            disable_p2p: self.disable_p2p,
            disable_sym_hole_punching: self.disable_sym_hole_punching,
            latency_first: self.latency_first,
            enable_kcp_proxy: self.enable_kcp_proxy,
            enable_quic_proxy: self.enable_quic_proxy,
            private_mode: self.private_mode,
            enable_magic_dns: self.enable_magic_dns,
            tld_dns_zone: self.tld_dns_zone.clone(),
            raw_toml: self.raw_toml.clone(),
            socks5: None,
        })
    }

    /// Convert to an EasyTier config for the embedded, single-TUN data plane.
    pub fn to_easytier_no_tun(&self) -> NetResult<EasyTierConfig> {
        let mut config = self.to_easytier()?;
        config.no_tun = true;
        Ok(config)
    }

    /// 字段校验；最终仍由 [`EasyTierConfig::validate`] 兜底。
    pub fn validate(&self) -> NetResult<()> {
        if self.instance_name.trim().is_empty() {
            return Err(NetError::Config(
                "network.instance_name must not be empty".into(),
            ));
        }
        if !self.dhcp && self.virtual_ipv4.prefix_len() == 0 {
            return Err(NetError::Config(
                "network.virtual_ipv4 must carry the virtual network prefix (e.g. 10.144.0.10/24)"
                    .into(),
            ));
        }
        if self.mtu < 576 {
            return Err(NetError::Config(format!(
                "network.mtu too small: {}",
                self.mtu
            )));
        }
        let rpc_portal = self.effective_rpc_portal();
        let rpc = rpc_portal
            .parse::<SocketAddr>()
            .map_err(|_| NetError::Config(format!("bad rpc_portal: {rpc_portal:?}")))?;
        if !rpc.ip().is_loopback() {
            return Err(NetError::Config(format!(
                "rpc_portal must be loopback, got {rpc}"
            )));
        }
        for peer in &self.peers {
            PeerUri::parse(peer)?;
        }
        for listener in self.effective_listeners() {
            PeerUri::parse(&listener)?;
        }
        self.to_easytier_unchecked().validate()
    }

    /// 不递归的自检路径：只做 EasyTier 侧的校验。
    fn to_easytier_unchecked(&self) -> EasyTierConfig {
        EasyTierConfig {
            instance_name: self.instance_name.clone(),
            network_name: self.network_name.clone(),
            network_secret: self.network_secret.clone(),
            ipv4: self.virtual_ipv4,
            dhcp: self.dhcp,
            peers: Vec::new(),
            listeners: Vec::new(),
            rpc_portal: self.effective_rpc_portal(),
            no_tun: false,
            dev_name: self.dev_name.clone(),
            bind_device: self.bind_device,
            underlay_index: None,
            underlay_dns: Vec::new(),
            proxy_network: self.proxy_network,
            enable_exit_node: self.enable_exit_node,
            subnets: Vec::new(),
            mtu: self.mtu,
            default_protocol: self.default_protocol.clone(),
            disable_p2p: self.disable_p2p,
            disable_sym_hole_punching: self.disable_sym_hole_punching,
            latency_first: self.latency_first,
            enable_kcp_proxy: self.enable_kcp_proxy,
            enable_quic_proxy: self.enable_quic_proxy,
            private_mode: self.private_mode,
            enable_magic_dns: self.enable_magic_dns,
            tld_dns_zone: self.tld_dns_zone.clone(),
            raw_toml: self.raw_toml.clone(),
            socks5: None,
        }
    }
}

/// 线路承载方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportKind {
    /// 物理网卡 / 回环。
    #[default]
    Direct,
    /// EasyTier 虚拟 Socket。
    Overlay,
}

/// 一条命名线路的配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum OutboundConfig {
    /// Strict desktop binding is a distinct tag. A legacy reader must refuse
    /// it, even if it knows the old (advisory) bind_interface property.
    DirectInterface { name: String, interface_id: String },
    /// Automatic physical path. Legacy bind_interface values are advisory.
    Direct {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind_interface: Option<String>,
        #[serde(default)]
        no_resolve: bool,
    },
    /// SOCKS5 出口（本机 `docker-atrust` / 对端共享端口）。
    Socks5 {
        name: String,
        /// `host:port`。
        server: String,
        #[serde(default)]
        transport: TransportKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default = "default_true")]
        udp_associate: bool,
    },
    /// HTTP CONNECT 出口（旁路由 OpenClash）。
    Http {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        tls: bool,
    },
    /// AnyTLS 出口（TCP + UoT UDP）。
    AnyTls {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        password: String,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// Shadowsocks AEAD 出口（SIP004）。
    Shadowsocks {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        /// AEAD 密码方法名（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` / SS2022）。
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// Trojan 出口（TLS 承载）。
    Trojan {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default)]
        alpn: Vec<String>,
        /// 可选的 WebSocket 承载。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// VMess 出口（AEAD，`alterId = 0`）。
    Vmess {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        uuid: String,
        /// `auto` / `aes-128-gcm` / `chacha20-poly1305`。
        #[serde(default = "default_vmess_security")]
        security: String,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// VLESS 出口（支持 TLS / WebSocket / `xtls-rprx-vision`）。
    Vless {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        uuid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alpn: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ws_host: Option<String>,
        #[serde(default = "default_true")]
        udp: bool,
    },
    /// Hysteria 2 出口（QUIC + HTTP/3）。
    Hysteria2 {
        name: String,
        server: String,
        #[serde(default)]
        transport: TransportKind,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        #[serde(default)]
        skip_cert_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
    },
    /// 组网内对端出口（经 EasyTier 到对端映射端口）。
    PeerExit {
        name: String,
        /// 出口机 VIP。
        peer: IpAddr,
        #[serde(
            default = "default_peer_exit_port",
            deserialize_with = "deserialize_peer_exit_port"
        )]
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
}

fn default_peer_exit_port() -> u16 {
    DEFAULT_PEER_EXIT_PORT
}

fn deserialize_peer_exit_port<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let port = u16::deserialize(deserializer)?;
    Ok(if port == 0 {
        DEFAULT_PEER_EXIT_PORT
    } else {
        port
    })
}

impl OutboundConfig {
    /// 线路名。
    pub fn name(&self) -> &str {
        match self {
            OutboundConfig::DirectInterface { name, .. }
            | OutboundConfig::Direct { name, .. }
            | OutboundConfig::Socks5 { name, .. }
            | OutboundConfig::Http { name, .. }
            | OutboundConfig::AnyTls { name, .. }
            | OutboundConfig::Shadowsocks { name, .. }
            | OutboundConfig::Trojan { name, .. }
            | OutboundConfig::Vmess { name, .. }
            | OutboundConfig::Vless { name, .. }
            | OutboundConfig::Hysteria2 { name, .. }
            | OutboundConfig::PeerExit { name, .. } => name,
        }
    }

    /// 线路类型标签。
    pub fn kind(&self) -> &'static str {
        match self {
            OutboundConfig::DirectInterface { .. } => "direct-interface",
            OutboundConfig::Direct { .. } => "direct",
            OutboundConfig::Socks5 { .. } => "socks5",
            OutboundConfig::Http { .. } => "http",
            OutboundConfig::AnyTls { .. } => "anytls",
            OutboundConfig::Shadowsocks { .. } => "ss",
            OutboundConfig::Trojan { .. } => "trojan",
            OutboundConfig::Vmess { .. } => "vmess",
            OutboundConfig::Vless { .. } => "vless",
            OutboundConfig::Hysteria2 { .. } => "hysteria2",
            OutboundConfig::PeerExit { .. } => "peer-exit",
        }
    }

    /// 是否经 EasyTier。
    pub fn is_overlay(&self) -> bool {
        match self {
            OutboundConfig::Direct { .. } | OutboundConfig::DirectInterface { .. } => false,
            OutboundConfig::Socks5 { transport, .. }
            | OutboundConfig::Http { transport, .. }
            | OutboundConfig::AnyTls { transport, .. }
            | OutboundConfig::Shadowsocks { transport, .. }
            | OutboundConfig::Trojan { transport, .. }
            | OutboundConfig::Vmess { transport, .. }
            | OutboundConfig::Vless { transport, .. }
            | OutboundConfig::Hysteria2 { transport, .. } => *transport == TransportKind::Overlay,
            OutboundConfig::PeerExit { .. } => true,
        }
    }

    /// 转成 `znet-core` 的线路类型。
    pub fn to_outbound(&self) -> NetResult<Outbound> {
        let name = self.name().trim();
        if name.is_empty() {
            return Err(NetError::Config("outbound name must not be empty".into()));
        }
        Ok(match self {
            OutboundConfig::DirectInterface { name, interface_id } => {
                Outbound::Direct(DirectOutbound {
                    name: name.clone(),
                    bind_interface: Some(interface_id.clone()),
                    no_resolve: false,
                })
            }
            OutboundConfig::Direct {
                name,
                bind_interface,
                no_resolve,
            } => Outbound::Direct(DirectOutbound {
                name: name.clone(),
                bind_interface: bind_interface.clone(),
                no_resolve: *no_resolve,
            }),
            OutboundConfig::Socks5 {
                name,
                server,
                transport,
                username,
                password,
                udp_associate,
            } => Outbound::Socks5(Socks5Outbound {
                name: name.clone(),
                server: endpoint_of(*transport, server)?,
                username: username.clone(),
                password: password.clone(),
                udp_associate: *udp_associate,
            }),
            OutboundConfig::Http {
                name,
                server,
                transport,
                username,
                password,
                tls,
            } => Outbound::Http(HttpOutbound {
                name: name.clone(),
                server: endpoint_of(*transport, server)?,
                username: username.clone(),
                password: password.clone(),
                tls: *tls,
            }),
            OutboundConfig::AnyTls {
                name,
                server,
                transport,
                sni,
                password,
                skip_cert_verify,
                udp,
            } => {
                if password.is_empty() {
                    return Err(NetError::Config(format!(
                        "anytls outbound {name:?} requires a password"
                    )));
                }
                Outbound::AnyTls(AnyTlsOutbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    sni: sni.clone(),
                    password: password.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    alpn: Vec::new(),
                    udp: *udp,
                })
            }
            OutboundConfig::Shadowsocks {
                name,
                server,
                transport,
                cipher,
                password,
                udp,
            } => {
                if password.is_empty() {
                    return Err(NetError::Config(format!(
                        "shadowsocks outbound {name:?} requires a password"
                    )));
                }
                if !matches!(
                    cipher.trim().to_ascii_lowercase().as_str(),
                    "aes-128-gcm"
                        | "aes-256-gcm"
                        | "chacha20-ietf-poly1305"
                        | "chacha20-poly1305"
                        | "2022-blake3-aes-128-gcm"
                        | "2022-blake3-aes-256-gcm"
                ) {
                    return Err(NetError::Unsupported(format!(
                        "shadowsocks outbound {name:?} cipher {cipher:?}"
                    )));
                }
                Outbound::Shadowsocks(ShadowsocksOutbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    cipher: cipher.clone(),
                    password: password.clone(),
                    udp: *udp,
                })
            }
            OutboundConfig::Trojan {
                name,
                server,
                transport,
                password,
                sni,
                skip_cert_verify,
                alpn,
                ws_path,
                ws_host,
                udp,
            } => {
                if password.is_empty() {
                    return Err(NetError::Config(format!(
                        "trojan outbound {name:?} requires a password"
                    )));
                }
                Outbound::Trojan(TrojanOutbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    password: password.clone(),
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    alpn: alpn.clone(),
                    ws_path: ws_path.clone(),
                    ws_host: ws_host.clone(),
                    udp: *udp,
                })
            }
            OutboundConfig::Vmess {
                name,
                server,
                transport,
                uuid,
                security,
                tls,
                sni,
                skip_cert_verify,
                ws_path,
                ws_host,
                udp,
            } => {
                if uuid.trim().is_empty() {
                    return Err(NetError::Config(format!(
                        "vmess outbound {name:?} requires a uuid"
                    )));
                }
                Outbound::Vmess(VmessOutbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    uuid: uuid.clone(),
                    security: security.clone(),
                    tls: *tls,
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    ws_path: ws_path.clone(),
                    ws_host: ws_host.clone(),
                    udp: *udp,
                })
            }
            OutboundConfig::Vless {
                name,
                server,
                transport,
                uuid,
                flow,
                tls,
                sni,
                skip_cert_verify,
                alpn,
                ws_path,
                ws_host,
                udp,
            } => {
                if uuid.trim().is_empty() {
                    return Err(NetError::Config(format!(
                        "vless outbound {name:?} requires a uuid"
                    )));
                }
                Outbound::Vless(VlessOutbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    uuid: uuid.clone(),
                    flow: flow.clone(),
                    tls: *tls,
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    alpn: alpn.clone(),
                    ws_path: ws_path.clone(),
                    ws_host: ws_host.clone(),
                    udp: *udp,
                })
            }
            OutboundConfig::Hysteria2 {
                name,
                server,
                transport,
                password,
                sni,
                skip_cert_verify,
                obfs,
                obfs_password,
                up_mbps,
                down_mbps,
            } => {
                if password.is_empty() {
                    return Err(NetError::Config(format!(
                        "hysteria2 outbound {name:?} requires a password"
                    )));
                }
                Outbound::Hysteria2(Hysteria2Outbound {
                    name: name.clone(),
                    server: endpoint_of(*transport, server)?,
                    password: password.clone(),
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    obfs: obfs.clone(),
                    obfs_password: obfs_password.clone(),
                    up_mbps: *up_mbps,
                    down_mbps: *down_mbps,
                })
            }
            OutboundConfig::PeerExit {
                name,
                peer,
                port,
                username,
                password,
            } => {
                if *port == 0 {
                    return Err(NetError::Config(format!(
                        "peer-exit outbound {name:?} has port 0"
                    )));
                }
                Outbound::PeerExit(PeerExitOutbound {
                    name: name.clone(),
                    peer: *peer,
                    port: *port,
                    username: username.clone(),
                    password: password.clone(),
                })
            }
        })
    }
}

/// URLTest 节点组。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlTestGroupConfig {
    /// 组名；场景可以直接指向它。
    pub name: String,
    /// 参与测速的线路名（至少两个）。
    pub nodes: Vec<String>,
    /// 探测 URL；仅用于日志与诊断（`TransportProber` 测的是建连 RTT）。
    #[serde(default = "default_urltest_url")]
    pub url: String,
    /// 两轮探测间隔。
    #[serde(default = "default_urltest_interval")]
    pub interval_secs: u64,
    /// 单节点超时。
    #[serde(default = "default_urltest_timeout")]
    pub timeout_millis: u64,
    /// 连续失败剔除阈值。
    #[serde(default = "default_urltest_max_failures")]
    pub max_failures: u32,
}

impl UrlTestGroupConfig {
    /// 探测间隔。
    pub fn interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.interval_secs.max(1))
    }

    /// 单节点超时。
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.timeout_millis.max(1))
    }

    /// 字段校验。
    pub fn validate(&self) -> NetResult<()> {
        if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
            return Err(NetError::Config(format!(
                "urltest group {:?} url must be http(s), got {:?}",
                self.name, self.url
            )));
        }
        if self.timeout_millis == 0 {
            return Err(NetError::Config(format!(
                "urltest group {:?} timeout_millis must be > 0",
                self.name
            )));
        }
        if self.max_failures == 0 {
            return Err(NetError::Config(format!(
                "urltest group {:?} max_failures must be > 0",
                self.name
            )));
        }
        Ok(())
    }
}

/// 内置 fake-ip DNS 配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// 是否启用内置 DNS。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 本机监听地址（TUN 侧把 53 端口流量重定向到这里）。
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    /// fake-ip 网段。
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: IpNet,
    /// 短 TTL（秒），会被收敛到 1~5。
    #[serde(default = "default_ttl")]
    pub ttl_secs: u8,
    /// `fake-ip-filter` 白名单（域名后缀 / 关键字 / 正则前缀）。
    ///
    /// 命中即返回真实 IP，不分配假 IP——避免假 IP 误伤 EasyTier 中继、
    /// aTrust 登录认证、`.local`、NTP/STUN 等必须拿到真实地址的域名。
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
    /// 是否合并内置的 Fake-IP 白名单。
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub include_default_fake_ip_filter: bool,
    /// 上游 DNS（`Bypass` 的查询转发目标）。
    #[serde(default = "default_dns_upstreams")]
    pub upstreams: Vec<String>,
    /// 上游查询超时。
    #[serde(default = "default_dns_upstream_timeout")]
    pub upstream_timeout_millis: u64,
    /// 缓存上限（LRU）。
    #[serde(default = "default_dns_capacity")]
    pub capacity: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_dns_listen(),
            fake_ip_range: default_fake_ip_range(),
            ttl_secs: default_ttl(),
            fake_ip_filter: Vec::new(),
            include_default_fake_ip_filter: true,
            upstreams: default_dns_upstreams(),
            upstream_timeout_millis: default_dns_upstream_timeout(),
            capacity: default_dns_capacity(),
        }
    }
}

impl DnsConfig {
    /// 生效的白名单，默认项在前，去重且保持稳定顺序。
    pub fn effective_fake_ip_filter(&self) -> Vec<String> {
        let mut patterns = if self.include_default_fake_ip_filter {
            default_fake_ip_filter()
        } else {
            Vec::new()
        };
        for pattern in &self.fake_ip_filter {
            if !patterns.contains(pattern) {
                patterns.push(pattern.clone());
            }
        }
        patterns
    }

    /// 监听地址。
    pub fn listen_addr(&self) -> NetResult<SocketAddr> {
        self.listen
            .parse()
            .map_err(|_| NetError::Config(format!("bad dns.listen {:?}", self.listen)))
    }

    /// 解析后的上游地址。
    pub fn upstream_addrs(&self) -> NetResult<Vec<SocketAddr>> {
        let mut out = Vec::with_capacity(self.upstreams.len());
        for upstream in &self.upstreams {
            let addr: SocketAddr = upstream
                .parse()
                .map_err(|_| NetError::Config(format!("bad dns.upstreams entry {upstream:?}")))?;
            out.push(addr);
        }
        Ok(out)
    }

    /// 字段校验。
    pub fn validate(&self) -> NetResult<()> {
        if !self.enabled {
            return Ok(());
        }
        self.listen_addr()?;
        self.upstream_addrs()?;
        if !self.fake_ip_range.contains(&IpAddr::from([198, 18, 0, 1]))
            && self.fake_ip_range.prefix_len() > 15
        {
            return Err(NetError::Config(format!(
                "dns.fake_ip_range {} leaves no room for fake IPs",
                self.fake_ip_range
            )));
        }
        if self.capacity == 0 {
            return Err(NetError::Config("dns.capacity must be > 0".into()));
        }
        if self.upstream_timeout_millis == 0 {
            return Err(NetError::Config(
                "dns.upstream_timeout_millis must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// 旁路清单配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BypassConfig {
    /// 额外旁路 CIDR（在默认 docker `vpnkit` / aTrust 网关之外追加）。
    #[serde(default)]
    pub cidrs: Vec<IpNet>,
    /// 是否包含默认旁路（`192.168.65.0/24`、`100.64.0.0/10` 等）。
    #[serde(default = "default_true")]
    pub include_defaults: bool,
    /// 是否对这些地址 `no-resolve`（不发 DNS，直接用 IP）。
    #[serde(default = "default_true")]
    pub no_resolve: bool,
}

impl Default for BypassConfig {
    fn default() -> Self {
        Self {
            cidrs: Vec::new(),
            include_defaults: true,
            no_resolve: true,
        }
    }
}

impl BypassConfig {
    /// 校验。
    pub fn validate(&self) -> NetResult<()> {
        Ok(())
    }

    /// CIDR 列表（含默认项，去重且保持稳定顺序）。
    pub fn effective_cidrs(&self) -> Vec<IpNet> {
        let mut out = self.default_cidrs();
        for cidr in &self.cidrs {
            if !out.contains(cidr) {
                out.push(*cidr);
            }
        }
        out
    }

    /// 启用的内置旁路网段。
    pub fn default_cidrs(&self) -> Vec<IpNet> {
        if self.include_defaults {
            znet_core_bypass_defaults()
        } else {
            Vec::new()
        }
    }
}

/// 默认旁路网段（与 [`crate::bypass`] 的默认清单保持一致）。
fn znet_core_bypass_defaults() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.168.65.0/24", // docker vpnkit
        "100.64.0.0/10",   // aTrust 容器隧道网关
        "127.0.0.0/8",
        "10.144.0.0/24",  // 虚拟网自身
        "169.254.0.0/16", // 链路本地
        "224.0.0.0/4",    // 组播
        "255.255.255.255/32",
    ]
    .iter()
    .filter_map(|cidr| cidr.parse().ok())
    .collect()
}

/// 单机多端口共享配置。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingConfig {
    /// 是否共享本机线路。
    #[serde(default)]
    pub enabled: bool,
    /// 本机 EasyTier VIP；启用共享时必填。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip: Option<IpAddr>,
    /// 每条可共享线路映射到的虚拟端口。
    #[serde(default)]
    pub lines: Vec<SharedLineConfig>,
    /// 准入控制（对端白名单 + 凭据）。
    #[serde(default)]
    pub acl: ExitAclConfig,
}

impl SharingConfig {
    /// 校验；`known` 是已配置线路名，用于校验桥接上游引用。
    pub fn validate(&self, known: &[&str]) -> NetResult<()> {
        self.acl.validate()?;
        if !self.enabled {
            return Ok(());
        }
        if self.vip.is_none() {
            return Err(NetError::Config(
                "sharing.enabled = true requires sharing.vip".into(),
            ));
        }
        if self.lines.is_empty() {
            return Err(NetError::Config(
                "sharing.enabled = true requires at least one [[sharing.lines]]".into(),
            ));
        }
        let mut ports: Vec<u16> = Vec::with_capacity(self.lines.len());
        for line in &self.lines {
            line.validate()?;
            if ports.contains(&line.port) {
                return Err(NetError::Config(format!(
                    "shared port {} is used by more than one line",
                    line.port
                )));
            }
            ports.push(line.port);
            if let Some(upstream) = &line.upstream_outbound {
                if !known.contains(&upstream.as_str()) {
                    return Err(NetError::Config(format!(
                        "shared line {:?} bridges unknown outbound {upstream:?}",
                        line.name
                    )));
                }
            }
        }
        Ok(())
    }
}

/// 一条共享线路。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedLineConfig {
    /// 线路名（客户端的 `peer-exit` 线路引用它）。
    pub name: String,
    /// 虚拟端口（`vip:<port>`）。
    pub port: u16,
    /// 对端使用的协议。
    #[serde(default)]
    pub protocol: SharedProtocol,
    /// 桥接本机的某条已配置线路（例如 `atrust`）。
    ///
    /// 为空表示这条共享线路直接按目标出网。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_outbound: Option<String>,
}

impl SharedLineConfig {
    /// 校验。
    pub fn validate(&self) -> NetResult<()> {
        if self.name.trim().is_empty() {
            return Err(NetError::Config(
                "shared line name must not be empty".into(),
            ));
        }
        if self.port == 0 {
            return Err(NetError::Config(format!(
                "shared line {:?} has port 0",
                self.name
            )));
        }
        Ok(())
    }
}

/// 共享线路对外协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SharedProtocol {
    /// 标准 SOCKS5。
    #[default]
    Socks5,
    /// HTTP CONNECT。
    HttpConnect,
}

/// 出口准入控制。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitAclConfig {
    /// 允许任意对端（仅限完全可信的私有网络）。
    #[serde(default)]
    pub allow_any: bool,
    /// 允许本机回环（默认开，便于本机调试）。
    #[serde(default = "default_true")]
    pub allow_loopback: bool,
    /// 对端虚拟 IP / CIDR 白名单。
    #[serde(default)]
    pub peers: Vec<String>,
    /// 组网内共享用的隐藏凭据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl Default for ExitAclConfig {
    fn default() -> Self {
        Self {
            allow_any: false,
            allow_loopback: true,
            peers: Vec::new(),
            username: None,
            password: None,
        }
    }
}

impl ExitAclConfig {
    /// 校验。
    pub fn validate(&self) -> NetResult<()> {
        for peer in &self.peers {
            if peer.trim().is_empty() {
                return Err(NetError::Config(
                    "sharing.acl.peers has an empty entry".into(),
                ));
            }
            if peer.contains('/') {
                IpNet::from_str_strict(peer)?;
            } else {
                peer.parse::<IpAddr>().map_err(|_| {
                    NetError::Config(format!("invalid sharing.acl.peers entry {peer:?}"))
                })?;
            }
        }
        match (&self.username, &self.password) {
            (Some(user), Some(pass)) => {
                if user.len() > 255 || pass.len() > 255 {
                    return Err(NetError::Config(
                        "sharing.acl username and password must each be at most 255 UTF-8 bytes"
                            .into(),
                    ));
                }
                if user.trim().is_empty() || pass.is_empty() {
                    return Err(NetError::Config(
                        "sharing.acl username/password must not be empty".into(),
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(NetError::Config(
                    "sharing.acl requires both username and password".into(),
                ))
            }
        }
        Ok(())
    }

    /// 转成 `znet-proxy` 的 ACL。
    pub fn to_exit_acl(&self) -> NetResult<znet_proxy::exit::ExitAcl> {
        self.validate()?;
        let mut acl = if self.allow_any {
            znet_proxy::exit::ExitAcl::allow_any()
        } else if self.allow_loopback {
            znet_proxy::exit::ExitAcl::loopback_only()
        } else {
            znet_proxy::exit::ExitAcl::deny_all()
        };
        for peer in &self.peers {
            acl.push_peer(peer)?;
        }
        if let (Some(user), Some(pass)) = (&self.username, &self.password) {
            acl = acl.with_credential(user.clone(), pass.clone());
        }
        Ok(acl)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedExitConfig {
    pub id: String,
    pub name: String,
    pub outbound: String,
    pub port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_peers: Vec<IpAddr>,
}

pub struct SecretToken(String);

impl std::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl SecretToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteControlConfig {
    pub enabled: bool,
    pub port: u16,
    pub secret: String,
    pub allowed_peers: Vec<IpNet>,
    pub max_sharing_peers: Vec<IpNet>,
}

impl std::fmt::Debug for RemoteControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteControlConfig")
            .field("enabled", &self.enabled)
            .field("port", &self.port)
            .field("secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Default for RemoteControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: znet_core::DEFAULT_REMOTE_CONTROL_PORT,
            secret: String::new(),
            allowed_peers: Vec::new(),
            max_sharing_peers: Vec::new(),
        }
    }
}

impl RemoteControlConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn env_var_name(&self) -> Option<&str> {
        self.secret
            .strip_prefix("env:")
            .filter(|name| !name.is_empty() && !name.contains(['=', '\0']))
    }

    pub fn resolve_secret(&self) -> NetResult<SecretToken> {
        let value = match self.env_var_name() {
            Some(name) => std::env::var(name).map_err(|_| {
                NetError::Config(
                    "daemon.remote_control.secret environment variable unavailable".into(),
                )
            })?,
            None => self.secret.clone(),
        };
        if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetError::Config(
                "daemon.remote_control.secret requires 64 hex digits".into(),
            ));
        }
        Ok(SecretToken(value))
    }

    fn validate(&self) -> NetResult<()> {
        use znet_core::{
            DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT, DEFAULT_SPEEDTEST_PORT,
        };
        if self.port == 0
            || (self.enabled
                && matches!(
                    self.port,
                    DEFAULT_SPEEDTEST_PORT | DEFAULT_EXIT_DISCOVERY_PORT | DEFAULT_PEER_EXIT_PORT
                ))
        {
            return Err(NetError::Config(
                "invalid or reserved daemon.remote_control.port".into(),
            ));
        }
        if self.enabled {
            self.resolve_secret()?;
            if self.allowed_peers.is_empty()
                || self.allowed_peers.iter().any(|net| net.prefix_len() == 0)
            {
                return Err(NetError::Config(
                    "daemon.remote_control.allowed_peers requires explicit peers and forbids /0"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MobileGatewayConfig {
    pub enabled: bool,
    pub interface: String,
    pub listen_ip: Option<IpAddr>,
    pub tunnel_cidr: Option<IpNet>,
    pub control_port: u16,
    pub dns_port: u16,
    pub secret: String,
    pub devices: Vec<MobileDeviceConfig>,
    pub dns_internal_suffixes: Vec<String>,
    pub lan_dns_suffixes: Vec<String>,
    pub magic_dns_upstream: Option<SocketAddr>,
    pub lan_dns_upstreams: Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileDeviceConfig {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub tunnel_ip: IpAddr,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub allow_remote_control: bool,
    #[serde(default)]
    pub allowed_forward_peers: Vec<IpAddr>,
}

impl std::fmt::Debug for MobileGatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileGatewayConfig")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Default for MobileGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "wg-znet0".into(),
            listen_ip: None,
            tunnel_cidr: None,
            control_port: 10797,
            dns_port: 5353,
            secret: String::new(),
            devices: vec![],
            dns_internal_suffixes: vec!["et.net".into()],
            lan_dns_suffixes: vec![],
            magic_dns_upstream: Some(SocketAddr::from(([100, 100, 100, 101], 53))),
            lan_dns_upstreams: vec![],
        }
    }
}

impl MobileGatewayConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
    pub fn env_var_name(&self) -> Option<&str> {
        self.secret
            .strip_prefix("env:")
            .filter(|s| !s.is_empty() && !s.contains(['=', '\0']))
    }
    pub fn resolve_secret(&self) -> NetResult<SecretToken> {
        RemoteControlConfig {
            secret: self.secret.clone(),
            ..Default::default()
        }
        .resolve_secret()
        .map_err(|_| {
            NetError::Config(
                "daemon.mobile_gateway.secret requires 64 hex digits or a valid env reference"
                    .into(),
            )
        })
    }
    pub(crate) fn validate(&self) -> NetResult<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::collections::HashSet;
        if !self.enabled {
            return Ok(());
        }
        let invalid =
            |field: &str| NetError::Config(format!("invalid daemon.mobile_gateway.{field}"));
        if self.interface.is_empty()
            || self.interface.len() > 15
            || !self
                .interface
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        {
            return Err(invalid("interface"));
        }
        let cidr = self.tunnel_cidr.ok_or_else(|| invalid("tunnel_cidr"))?;
        let valid = |ip: IpAddr| cidr.contains(&ip) && !ip.is_unspecified() && !ip.is_multicast();
        if !self.listen_ip.is_some_and(valid) {
            return Err(invalid("listen_ip"));
        }
        if matches!(self.control_port, 0 | 10798..=10801)
            || self.dns_port == 0
            || self.control_port == self.dns_port
        {
            return Err(invalid("ports"));
        }
        self.resolve_secret()?;
        let (mut ids, mut ips, mut keys) = (HashSet::new(), HashSet::new(), HashSet::new());
        for d in &self.devices {
            if d.id.trim().is_empty()
                || !ids.insert(&d.id)
                || !ips.insert(d.tunnel_ip)
                || !keys.insert(&d.public_key)
                || !valid(d.tunnel_ip)
                || Some(d.tunnel_ip) == self.listen_ip
                || !STANDARD
                    .decode(&d.public_key)
                    .is_ok_and(|k| k.len() == 32 && k != [0; 32])
            {
                return Err(invalid("devices"));
            }
        }
        for suffix in self
            .dns_internal_suffixes
            .iter()
            .chain(&self.lan_dns_suffixes)
        {
            if suffix.trim_end_matches('.').split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            }) {
                return Err(invalid("dns_suffixes"));
            }
        }
        Ok(())
    }
}

/// 运行时参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default, skip_serializing_if = "MobileGatewayConfig::is_default")]
    pub mobile_gateway: MobileGatewayConfig,
    #[serde(default, skip_serializing_if = "RemoteControlConfig::is_default")]
    pub remote_control: RemoteControlConfig,
    /// EasyTier core executable; defaults to `easytier-core` on PATH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easytier_bin: Option<PathBuf>,
    /// Local SOCKS5 portal exposed by EasyTier core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easytier_socks5_port: Option<u16>,
    /// 控制 socket 路径；`None` 取默认临时目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// 默认出口名；`None` 取第一条线路。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_exit: Option<String>,
    /// 是否接管互联网（`0.0.0.0/1` + `128.0.0.0/1`）。
    #[serde(default = "default_true")]
    pub capture_internet: bool,
    /// 是否启用进程路径识别（macOS `lsof`）。
    #[serde(default = "default_true")]
    pub process_matching: bool,
    /// 切网 / 唤醒监听的轮询间隔。
    #[serde(default = "default_recovery_poll")]
    pub recovery_poll_millis: u64,
    /// TUN MTU。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// macOS DNS 服务名（`Wi-Fi` / `Ethernet`）。
    #[serde(default = "default_dns_service")]
    pub dns_service: String,
    /// 首次启动是否自动接管系统（默认 `false`，由用户显式打开总开关）。
    #[serde(default)]
    pub auto_takeover: bool,
    #[serde(default)]
    pub shared_exits: Vec<SharedExitConfig>,
    /// 是否开启详细诊断日志（默认关闭，可通过控制面实时开关）。
    #[serde(default)]
    pub debug_logging: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            mobile_gateway: MobileGatewayConfig::default(),
            remote_control: RemoteControlConfig::default(),
            easytier_bin: None,
            easytier_socks5_port: None,
            socket: None,
            default_exit: None,
            capture_internet: true,
            process_matching: true,
            recovery_poll_millis: default_recovery_poll(),
            mtu: default_mtu(),
            dns_service: default_dns_service(),
            auto_takeover: false,
            shared_exits: Vec::new(),
            debug_logging: false,
        }
    }
}

impl DaemonConfig {
    /// 校验。
    pub fn validate(&self, outbounds: &[OutboundConfig]) -> NetResult<()> {
        self.validate_targets(outbounds, &[], &[])
    }

    fn validate_targets(
        &self,
        outbounds: &[OutboundConfig],
        subscription_names: &[String],
        urltest: &[UrlTestGroupConfig],
    ) -> NetResult<()> {
        self.remote_control.validate()?;
        self.mobile_gateway.validate()?;
        if self
            .easytier_bin
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(NetError::Config(
                "daemon.easytier_bin must not be empty".into(),
            ));
        }
        if self.easytier_socks5_port == Some(0) {
            return Err(NetError::Config(
                "daemon.easytier_socks5_port must be nonzero".into(),
            ));
        }
        if self.recovery_poll_millis == 0 {
            return Err(NetError::Config(
                "daemon.recovery_poll_millis must be > 0".into(),
            ));
        }
        if self.mtu < 576 {
            return Err(NetError::Config(format!(
                "daemon.mtu too small: {}",
                self.mtu
            )));
        }
        if self.dns_service.trim().is_empty() {
            return Err(NetError::Config(
                "daemon.dns_service must not be empty".into(),
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut ports = std::collections::HashSet::new();
        for exit in &self.shared_exits {
            if exit.id.trim().is_empty()
                || exit.name.trim().is_empty()
                || exit.outbound.trim().is_empty()
            {
                return Err(NetError::Config(
                    "shared exit id, name and outbound must be nonempty".into(),
                ));
            }
            let group = urltest.iter().find(|group| group.name == exit.outbound);
            if group.is_none()
                && !outbounds.iter().any(|item| item.name() == exit.outbound)
                && !subscription_names.contains(&exit.outbound)
            {
                return Err(NetError::Config(format!(
                    "shared exit {:?} references unknown outbound {:?}",
                    exit.id, exit.outbound
                )));
            }
            if outbounds.iter().any(|item| {
                matches!(item, OutboundConfig::PeerExit { .. })
                    && (item.name() == exit.outbound
                        || group.is_some_and(|group| {
                            group.nodes.iter().any(|node| node == item.name())
                        }))
            }) {
                return Err(NetError::Config(format!(
                    "shared exit {:?} cannot share a peer-exit outbound",
                    exit.id
                )));
            }
            if exit.port == 0
                || exit.port == DEFAULT_EXIT_DISCOVERY_PORT
                || exit.port == DEFAULT_PEER_EXIT_PORT
                || !ports.insert(exit.port)
            {
                return Err(NetError::Config(format!(
                    "invalid or duplicate shared exit port {}",
                    exit.port
                )));
            }
            if !ids.insert(exit.id.as_str()) {
                return Err(NetError::Config(format!(
                    "duplicate shared exit id {:?}",
                    exit.id
                )));
            }
        }
        Ok(())
    }

    /// 恢复轮询间隔。
    pub fn recovery_poll(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.recovery_poll_millis.max(1))
    }

    /// 解析 `easytier-core` 可执行文件路径。
    ///
    /// 顺序：显式配置 -> 与本进程同目录的兄弟二进制 -> `PATH` 里的 `easytier-core`。
    /// 中间这一档让「解压即用」的发布包零配置可用：安装包里 `easytier-core` 就躺在
    /// `znetd` 旁边，用户不需要知道 `PATH` 是什么。
    pub fn resolve_easytier_bin(&self) -> PathBuf {
        resolve_easytier_bin(self.easytier_bin.as_deref())
    }
}

/// 兄弟 EasyTier 二进制的文件名（Windows 带 `.exe`）。
pub const EASYTIER_CORE_NAME: &str = "easytier-core";

/// 按「配置 -> 兄弟二进制 -> PATH」的顺序解析 `easytier-core`。
pub fn resolve_easytier_bin(configured: Option<&Path>) -> PathBuf {
    if let Some(path) = configured {
        if !path.as_os_str().is_empty() {
            return path.to_path_buf();
        }
    }
    let sibling_name = if cfg!(windows) {
        format!("{EASYTIER_CORE_NAME}.exe")
    } else {
        EASYTIER_CORE_NAME.to_owned()
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(&sibling_name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(sibling_name)
}

fn endpoint_of(kind: TransportKind, addr: &str) -> NetResult<znet_core::ServerAddr> {
    match kind {
        TransportKind::Direct => znet_core::ServerAddr::parse_direct(addr.trim()),
        TransportKind::Overlay => znet_core::ServerAddr::parse_overlay(addr.trim()),
    }
    .map_err(|err| NetError::Config(err.to_string()))
}

fn is_true(v: &bool) -> bool {
    *v
}

fn default_true() -> bool {
    true
}

fn default_vmess_security() -> String {
    "auto".to_owned()
}

fn default_mtu() -> u16 {
    znet_overlay::DEFAULT_MTU
}

fn default_rpc_portal() -> String {
    DEFAULT_NETWORK_RPC_PORTAL.to_owned()
}

/// 默认监听地址：TCP + UDP 同一个 11020。
fn default_network_listeners() -> Vec<String> {
    vec![
        format!("tcp://0.0.0.0:{}", DEFAULT_NETWORK_PORT),
        format!("udp://0.0.0.0:{}", DEFAULT_NETWORK_PORT),
    ]
}

fn default_ttl() -> u8 {
    3
}

fn default_dns_listen() -> String {
    DEFAULT_DNS_LISTEN.to_owned()
}

fn default_fake_ip_range() -> IpNet {
    DEFAULT_FAKE_IP_RANGE
        .parse()
        .expect("static fake-ip range is valid")
}

fn default_fake_ip_filter() -> Vec<String> {
    znet_stack::dns::filter::DEFAULT_PATTERNS
        .iter()
        .map(|pattern| (*pattern).to_owned())
        .collect()
}

fn default_dns_upstreams() -> Vec<String> {
    vec![
        "223.5.5.5:53".to_owned(),
        "119.29.29.29:53".to_owned(),
        "1.1.1.1:53".to_owned(),
    ]
}

fn default_dns_upstream_timeout() -> u64 {
    DEFAULT_DNS_UPSTREAM_TIMEOUT_MILLIS
}

fn default_dns_capacity() -> usize {
    znet_stack::dns::pool::DEFAULT_MAX_ENTRIES
}

fn default_urltest_url() -> String {
    "https://www.gstatic.com/generate_204".to_owned()
}

fn default_urltest_interval() -> u64 {
    300
}

fn default_urltest_timeout() -> u64 {
    5_000
}

fn default_urltest_max_failures() -> u32 {
    3
}

fn default_recovery_poll() -> u64 {
    DEFAULT_RECOVERY_POLL_MILLIS
}

fn default_dns_service() -> String {
    znet_platform::DEFAULT_SERVICE.to_owned()
}

trait IpNetParseExt {
    fn from_str_strict(raw: &str) -> NetResult<IpNet>;
}

impl IpNetParseExt for IpNet {
    fn from_str_strict(raw: &str) -> NetResult<IpNet> {
        raw.trim()
            .parse()
            .map_err(|_| NetError::Config(format!("invalid cidr {raw:?}")))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn symmetric_hole_punching_config_migrates_and_round_trips() {
        let legacy_toml = r#"
instance_name = "node"
network_name = "mesh"
virtual_ipv4 = "10.144.0.3/24"
"#;
        let legacy: NetworkConfig = toml::from_str(legacy_toml).unwrap();
        assert!(legacy.disable_sym_hole_punching);
        assert!(legacy.to_easytier().unwrap().disable_sym_hole_punching);
        let embedded = legacy.to_easytier_no_tun().unwrap();
        assert!(embedded.no_tun && embedded.disable_sym_hole_punching);
        let opted_in: NetworkConfig =
            toml::from_str(&format!("{legacy_toml}disable_sym_hole_punching = false")).unwrap();
        assert!(!opted_in.to_easytier().unwrap().disable_sym_hole_punching);
        assert!(
            !opted_in
                .to_easytier_no_tun()
                .unwrap()
                .disable_sym_hole_punching
        );
        let restored: NetworkConfig = toml::from_str(&toml::to_string(&opted_in).unwrap()).unwrap();
        assert_eq!(opted_in, restored);
    }

    #[test]
    fn sharing_credentials_respect_socks5_byte_limit() {
        let limit = "界".repeat(85);
        let oversized = format!("{limit}a");
        let mut acl = ExitAclConfig {
            username: Some(limit.clone()),
            password: Some(limit.clone()),
            ..ExitAclConfig::default()
        };
        assert!(acl.validate().is_ok());
        acl.username = Some(oversized.clone());
        assert!(
            matches!(acl.validate(), Err(NetError::Config(message)) if message.contains("255"))
        );
        acl.username = Some(limit);
        acl.password = Some(oversized);
        assert!(
            matches!(acl.validate(), Err(NetError::Config(message)) if message.contains("255"))
        );
    }

    use super::*;

    #[test]
    fn subscription_scene_groups_are_mutually_exclusive() {
        let mut config = ZnetConfig::parse(&format!(
            r#"{MINIMAL}
[[outbounds]]
name = "direct"
type = "direct"

[[subscriptions]]
id = "one"
[[subscriptions]]
id = "two"

[[scene_groups]]
id = "sub:one"
name = "One"
source = {{ kind = "subscription", subscription_id = "one" }}

[[scene_groups]]
id = "sub:two"
name = "Two"
source = {{ kind = "subscription", subscription_id = "two" }}

[[scene_groups]]
id = "manual-one"
name = "Manual one"
enabled = true

[[scene_groups]]
id = "manual-two"
name = "Manual two"
enabled = true
"#
        ))
        .unwrap();

        config.validate().unwrap();
        config.scene_groups[0].enabled = true;
        config.validate().unwrap();
        config.scene_groups[1].enabled = true;
        assert!(matches!(
            config.validate(),
            Err(NetError::Config(message)) if message == "only one subscription scene group may be enabled"
        ));
    }

    #[test]
    fn example_config_parses_and_validates() {
        let config =
            ZnetConfig::parse(include_str!("../../../examples/znet.example.toml")).unwrap();
        config.validate().unwrap();
        assert_eq!(config.daemon.shared_exits.len(), 2);
        assert!(config
            .sharing
            .acl
            .to_exit_acl()
            .unwrap()
            .credential()
            .is_some());
    }

    #[test]
    fn disabled_sharing_still_validates_acl() {
        let mut config = ZnetConfig::parse(&format!(
            "{MINIMAL}\n[[outbounds]]\nname = 'direct'\ntype = 'direct'\n"
        ))
        .unwrap();
        config.sharing.enabled = false;
        config.validate().unwrap();
        config.sharing.acl.peers.push("192.0.2.0/99".into());
        assert!(config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("invalid cidr"));
    }

    #[test]
    fn shared_exit_urltest_rejects_peer_exit_members() {
        let mut config = ZnetConfig::parse(&format!(
            r#"{MINIMAL}
[[outbounds]]
name = "direct"
type = "direct"

[[outbounds]]
name = "remote"
type = "peer-exit"
peer = "10.144.0.2"

[[urltest]]
name = "fast"
nodes = ["direct"]

[[daemon.shared_exits]]
id = "office"
name = "Office"
outbound = "fast"
port = 10802
"#
        ))
        .unwrap();
        config.validate().unwrap();
        config.urltest[0].nodes.push("remote".into());
        assert!(config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("cannot share a peer-exit"));
    }

    #[test]
    fn shared_exit_rejects_reserved_duplicate_and_unknown_targets() {
        let mut config = ZnetConfig::parse(&format!(
            "{MINIMAL}\n[[outbounds]]\nname = 'direct'\ntype = 'direct'\n"
        ))
        .unwrap();
        let exit = SharedExitConfig {
            id: "office".into(),
            name: "Office".into(),
            outbound: "direct".into(),
            port: 10802,
            enabled: true,
            allowed_peers: Vec::new(),
        };
        config.daemon.shared_exits.push(exit.clone());
        assert!(config.validate().is_ok());
        for port in [0, DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT] {
            config.daemon.shared_exits[0].port = port;
            assert!(config.validate().is_err());
        }
        config.daemon.shared_exits[0] = exit.clone();
        config.daemon.shared_exits.push(SharedExitConfig {
            id: "second".into(),
            ..exit.clone()
        });
        assert!(config.validate().is_err());
        config.daemon.shared_exits.pop();
        config.daemon.shared_exits[0].outbound = "missing".into();
        assert!(config.validate().is_err());
        config.daemon.shared_exits[0] = exit;
        let encoded = toml::to_string(&config).unwrap();
        assert_eq!(
            ZnetConfig::parse(&encoded).unwrap().daemon.shared_exits,
            config.daemon.shared_exits
        );
    }

    #[test]
    fn peer_exit_port_defaults_in_json_and_toml() {
        for raw in [
            r#"{"type":"peer-exit","name":"peer","peer":"10.144.0.2"}"#,
            r#"{"type":"peer-exit","name":"peer","peer":"10.144.0.2","port":0}"#,
        ] {
            let outbound: OutboundConfig = serde_json::from_str(raw).unwrap();
            assert!(matches!(
                outbound,
                OutboundConfig::PeerExit { port: 10801, .. }
            ));
        }
        let outbound: OutboundConfig =
            toml::from_str("type = 'peer-exit'\nname = 'peer'\npeer = '10.144.0.2'").unwrap();
        assert!(matches!(
            outbound,
            OutboundConfig::PeerExit { port: 10801, .. }
        ));
        let outbound: OutboundConfig = serde_json::from_str(
            r#"{"type":"peer-exit","name":"peer","peer":"10.144.0.2","port":7890}"#,
        )
        .unwrap();
        assert!(matches!(
            outbound,
            OutboundConfig::PeerExit { port: 7890, .. }
        ));
    }

    #[test]
    fn legacy_dns_config_merges_new_filter_defaults() {
        let config = ZnetConfig::parse(&format!(
            "{MINIMAL}\n[dns]\nfake_ip_filter = [\"custom.corp\"]"
        ))
        .unwrap();

        assert!(config.dns.include_default_fake_ip_filter);
        let mut expected = default_fake_ip_filter();
        assert!(expected.iter().any(|pattern| pattern == "+weixin.qq.com"));
        expected.push("custom.corp".into());
        assert_eq!(config.dns.effective_fake_ip_filter(), expected);
    }

    #[test]
    fn dns_config_can_use_only_explicit_filter_patterns() {
        let dns: DnsConfig = toml::from_str(
            r#"
include_default_fake_ip_filter = false
fake_ip_filter = ["z.corp", "a.corp", "z.corp"]
"#,
        )
        .unwrap();
        assert_eq!(dns.effective_fake_ip_filter(), ["z.corp", "a.corp"]);

        let dns: DnsConfig = toml::from_str("include_default_fake_ip_filter = false").unwrap();
        assert!(dns.effective_fake_ip_filter().is_empty());
    }

    const MINIMAL: &str = r#"
[network]
instance_name = "node"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
"#;

    fn remote_test_config() -> ZnetConfig {
        ZnetConfig::parse(&format!(
            "{MINIMAL}\n[[outbounds]]\nname = 'direct'\ntype = 'direct'\n"
        ))
        .unwrap()
    }

    #[test]
    fn remote_control_defaults_and_validation() {
        let mut config = remote_test_config();
        assert_eq!(config.daemon.remote_control.port, 10798);
        assert!(!toml::to_string(&config).unwrap().contains("remote_control"));
        config.daemon.remote_control.port = 0;
        assert!(config.validate().is_err());

        let mut remote = RemoteControlConfig {
            secret: "aB".repeat(32),
            allowed_peers: vec!["10.0.0.1/32".parse().unwrap()],
            max_sharing_peers: vec!["10.1.0.0/16".parse().unwrap()],
            ..Default::default()
        };
        config.daemon.remote_control = remote.clone();
        let encoded = toml::to_string(&config).unwrap();
        assert_eq!(
            ZnetConfig::parse(&encoded).unwrap().daemon.remote_control,
            remote
        );
        assert!(!format!("{config:?}").contains(&remote.secret));
        remote.enabled = true;
        let mut check = |candidate| {
            config.daemon.remote_control = candidate;
            config.validate()
        };
        check(remote.clone()).unwrap();
        for port in [0, 10799, 10800, 10801] {
            assert!(check(RemoteControlConfig {
                port,
                ..remote.clone()
            })
            .is_err());
        }
        for secret in [
            "0".repeat(63),
            "0".repeat(65),
            "g".repeat(64),
            "env:".into(),
            "env:ZNET_MISSING_RC_TEST_TOKEN".into(),
        ] {
            assert!(check(RemoteControlConfig {
                secret,
                ..remote.clone()
            })
            .is_err());
        }
        for allowed_peers in [
            vec![],
            vec!["0.0.0.0/0".parse().unwrap()],
            vec![remote.allowed_peers[0], "::/0".parse().unwrap()],
        ] {
            assert!(check(RemoteControlConfig {
                allowed_peers,
                ..remote.clone()
            })
            .is_err());
        }
    }

    #[test]
    fn remote_control_env_roundtrip() {
        const NAME: &str = "ZNET_TEST_PRIVATE_REMOTE_TOKEN";
        let value = "af".repeat(32);
        // Run in a child to avoid modifying the concurrent test process environment.
        if std::env::var_os(NAME).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "config::tests::remote_control_env_roundtrip"])
                .env(NAME, value)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let mut config = remote_test_config();
        let remote = &mut config.daemon.remote_control;
        remote.secret = format!("env:{NAME}");
        remote.enabled = true;
        remote.allowed_peers = vec!["fd00::1/128".parse().unwrap()];
        assert_eq!(remote.env_var_name(), Some(NAME));
        let token = remote.resolve_secret().unwrap();
        assert_eq!(token.as_str(), value);
        assert_eq!(format!("{token:?}"), "[REDACTED]");
        config.daemon.mobile_gateway.secret = format!("env:{NAME}");
        assert_eq!(
            config
                .daemon
                .mobile_gateway
                .resolve_secret()
                .unwrap()
                .as_str(),
            value
        );
        config.validate().unwrap();
        let text = toml::to_string(&config).unwrap();
        assert!(text.contains(&format!("env:{NAME}")));
        assert!(!text.contains(&value));
    }

    #[test]
    fn mobile_gateway_private_save() {
        let path = std::env::temp_dir().join(format!("znet-mobile-{}.toml", std::process::id()));
        let mut config = remote_test_config();
        std::fs::write(&path, MINIMAL).unwrap();
        config.daemon.mobile_gateway.secret = "env:MOBILE_TOKEN".into();
        config.save_atomic(&path).unwrap();
        assert_eq!(
            ZnetConfig::load(&path).unwrap().daemon.mobile_gateway,
            config.daemon.mobile_gateway
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn remote_control_save_locks_across_rename_and_restricts_permissions() {
        let dir = std::env::temp_dir().join(format!("znet-rc-lock-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("znet.toml");
        std::fs::write(&path, MINIMAL).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let guard = ConfigFileLock::acquire(&path).unwrap();
        let mut config = ZnetConfig::load(&path).unwrap();
        config.daemon.remote_control.secret = "env:MY_PRIVATE_TOKEN".into();
        guard.save_atomic(&config).unwrap();
        assert!(config.save_atomic(&path).is_err());
        drop(guard);
        config.save_atomic(&path).unwrap();
        assert_eq!(
            ZnetConfig::load(&path).unwrap().daemon.remote_control,
            config.daemon.remote_control
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn network_enabled_defaults_true_and_round_trips_false() {
        let mut config = ZnetConfig::parse(MINIMAL).unwrap();
        assert!(config.network.enabled);
        config.network.enabled = false;
        let encoded = toml::to_string(&config).unwrap();
        assert!(encoded.contains("enabled = false"));
        assert!(!ZnetConfig::parse(&encoded).unwrap().network.enabled);
    }

    #[test]
    fn network_defaults_use_standard_easytier_ports() {
        let config = ZnetConfig::parse(MINIMAL).unwrap();
        // 使用 EasyTier 官方标准端口 11010 / 15888。
        assert_eq!(config.network.rpc_portal, "127.0.0.1:15888");
        assert_eq!(
            config.network.listeners,
            vec![
                "tcp://0.0.0.0:11010".to_owned(),
                "udp://0.0.0.0:11010".to_owned()
            ]
        );

        let easytier = config.network.to_easytier().unwrap();
        assert_eq!(easytier.rpc_portal, "127.0.0.1:15888");
        assert_eq!(easytier.listeners, config.network.listeners);
        assert!(!easytier.no_tun);
        assert!(easytier.bind_device);
        assert!(easytier.validate().is_ok());
    }

    #[test]
    fn explicit_ports_are_kept_and_empty_ones_fall_back() {
        let config = ZnetConfig::parse(
            r#"
[network]
instance_name = "node"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
listeners = ["tcp://0.0.0.0:21020"]
rpc_portal = "127.0.0.1:26888"
"#,
        )
        .unwrap();
        let easytier = config.network.to_easytier().unwrap();
        assert_eq!(easytier.rpc_portal, "127.0.0.1:26888");
        assert_eq!(easytier.listeners, vec!["tcp://0.0.0.0:21020".to_owned()]);

        // 程序化构造出的空值仍然回落到默认端口 15888 / 11010。
        let empty = NetworkConfig {
            listeners: Vec::new(),
            rpc_portal: String::new(),
            ..NetworkConfig::default()
        };
        assert_eq!(empty.effective_rpc_portal(), "127.0.0.1:15888");
        assert_eq!(empty.effective_listeners().len(), 2);
        assert!(empty.to_easytier().is_ok());
    }

    #[test]
    fn easytier_bin_prefers_config_then_sibling_then_path() {
        let explicit = PathBuf::from("/opt/znet/easytier-core");
        let daemon = DaemonConfig {
            easytier_bin: Some(explicit.clone()),
            ..DaemonConfig::default()
        };
        assert_eq!(daemon.resolve_easytier_bin(), explicit);

        let name = if cfg!(windows) {
            "easytier-core.exe"
        } else {
            "easytier-core"
        };
        let resolved = resolve_easytier_bin(None);
        let sibling = std::env::current_exe()
            .expect("test binary path")
            .parent()
            .expect("test binary dir")
            .join(name);
        if sibling.is_file() {
            assert_eq!(resolved, sibling);
        } else {
            // 没有兄弟二进制时交给 PATH 解析。
            assert_eq!(resolved, PathBuf::from(name));
        }
    }

    /// P3：四种订阅协议都能从 TOML 解析成 `znet-core` 线路。
    #[test]
    fn new_protocol_outbounds_convert_to_core() {
        let cfg = ZnetConfig::parse(
            r#"
[network]
instance_name = "node"
network_name = "net"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "ss1"
type = "shadowsocks"
server = "192.0.2.10:8388"
cipher = "aes-256-gcm"
password = "ss-secret"
[[outbounds]]
name = "tj1"
type = "trojan"
server = "192.0.2.11:443"
password = "tj-secret"
sni = "tj.example"
skip_cert_verify = true
alpn = ["h2"]
ws_path = "/tj"
ws_host = "cdn.example"
[[outbounds]]
name = "vm1"
type = "vmess"
server = "192.0.2.12:443"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
tls = true
sni = "vm.example"
ws_path = "/vm"
[[outbounds]]
name = "hy1"
type = "hysteria2"
server = "192.0.2.13:443"
password = "hy-secret"
sni = "hy.example"
obfs = "salamander"
obfs_password = "obfs-secret"
up_mbps = 50
down_mbps = 100
[[outbounds]]
name = "vl1"
type = "vless"
server = "192.0.2.14:443"
uuid = "0cba6bad-7533-4a49-a150-819f5880b098"
flow = "xtls-rprx-vision"
tls = true
sni = "vl.example"
skip_cert_verify = true
"#,
        )
        .unwrap();

        let outbounds = cfg.outbounds().unwrap();
        assert_eq!(outbounds.len(), 5);

        let ss = &outbounds[0];
        assert_eq!(ss.kind().as_str(), "ss");
        assert_eq!(ss.server().unwrap().port(), 8388);
        let Outbound::Shadowsocks(ss) = ss else {
            panic!()
        };
        assert_eq!(ss.cipher, "aes-256-gcm");
        assert!(ss.udp);

        let Outbound::Trojan(tj) = &outbounds[1] else {
            panic!()
        };
        assert_eq!(tj.sni.as_deref(), Some("tj.example"));
        assert!(tj.skip_cert_verify);
        assert_eq!(tj.alpn, vec!["h2"]);
        assert_eq!(tj.ws_path.as_deref(), Some("/tj"));
        assert_eq!(tj.ws_host.as_deref(), Some("cdn.example"));

        let Outbound::Vmess(vm) = &outbounds[2] else {
            panic!()
        };
        assert_eq!(vm.security, "auto", "default security");
        assert!(vm.tls);
        assert_eq!(vm.ws_path.as_deref(), Some("/vm"));

        let Outbound::Hysteria2(hy) = &outbounds[3] else {
            panic!()
        };
        assert_eq!(hy.obfs.as_deref(), Some("salamander"));
        assert_eq!(hy.up_mbps, Some(50));
        assert_eq!(hy.down_mbps, Some(100));
        assert!(!hy.skip_cert_verify);

        let Outbound::Vless(vl) = &outbounds[4] else {
            panic!()
        };
        assert_eq!(vl.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(vl.tls);
        assert!(vl.skip_cert_verify);
        assert_eq!(vl.sni.as_deref(), Some("vl.example"));
        assert!(vl.udp);

        // 空密码 / 不支持的密码方法必须在配置层被拒绝。
        let bad_ss = OutboundConfig::Shadowsocks {
            name: "bad".into(),
            server: "192.0.2.1:8388".into(),
            transport: TransportKind::Direct,
            cipher: "rc4-md5".into(),
            password: "pw".into(),
            udp: true,
        };
        assert!(bad_ss.to_outbound().is_err());
        let empty_pw = OutboundConfig::Trojan {
            name: "bad".into(),
            server: "192.0.2.1:443".into(),
            transport: TransportKind::Direct,
            password: String::new(),
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
            udp: true,
        };
        assert!(empty_pw.to_outbound().is_err());
    }

    #[test]
    fn parse_strips_utf8_bom() {
        let with_bom = format!("\u{feff}{MINIMAL}");
        let cfg = ZnetConfig::parse(&with_bom).expect("UTF-8 BOM config should parse");
        assert_eq!(cfg.network.instance_name, "node");
    }

    #[test]
    fn load_normalizes_gbk_config_to_utf8_preserving_comments() {
        let unique = format!(
            "znet-gbk-test-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let source = format!(
            "# 中文注释应当被保留\n{MINIMAL}\n\
             [[outbounds]]\n\
             name = \"direct\"\n\
             type = \"direct\"\n\
             \n\
             [[scenes]]\n\
             id = \"lan\"\n\
             name = \"内网\"\n\
             outbound = \"direct\"\n\
             rules = [\"DOMAIN-SUFFIX,corp.internal\"]\n\
             \n\
             [[scenes]]\n\
             id = \"wall\"\n\
             name = \"墙外\"\n\
             outbound = \"direct\"\n\
             rules = [\"DOMAIN-SUFFIX,example.com\"]\n"
        );
        let (gbk_bytes, _, had_unmappable) = encoding_rs::GB18030.encode(&source);
        assert!(!had_unmappable);
        assert!(
            std::str::from_utf8(&gbk_bytes).is_err(),
            "test fixture must be non-UTF-8 GBK bytes"
        );
        std::fs::write(&path, &gbk_bytes).unwrap();

        let (cfg, converted) = ZnetConfig::load_validated_and_normalize_encoding(&path).unwrap();
        assert!(converted, "should report GBK -> UTF-8 conversion");
        assert_eq!(cfg.scenes[0].name, "内网");
        assert_eq!(cfg.scenes[1].name, "墙外");

        // 文件已被重写为合法 UTF-8，且保留注释。
        let rewritten = std::fs::read_to_string(&path).expect("rewritten file must be valid UTF-8");
        assert!(rewritten.contains("# 中文注释应当被保留"));
        assert!(rewritten.contains("name = \"内网\""));
        assert!(rewritten.contains("name = \"墙外\""));

        // 二次加载不再触发转码。
        let (cfg2, converted2) = ZnetConfig::load_validated_and_normalize_encoding(&path).unwrap();
        assert!(!converted2);
        assert_eq!(cfg2.scenes[0].name, "内网");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_does_not_overwrite_invalid_gbk_config() {
        let unique = format!(
            "znet-gbk-invalid-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let source = format!(
            "{MINIMAL}\n\
             [[scenes]]\n\
             id = \"broken\"\n\
             name = \"内网\"\n\
             outbound = \"nonexistent-outbound\"\n\
             rules = [\"DOMAIN-SUFFIX,corp.internal\"]\n"
        );
        let (gbk_bytes, _, _) = encoding_rs::GB18030.encode(&source);
        std::fs::write(&path, &gbk_bytes).unwrap();

        assert!(ZnetConfig::load_validated_and_normalize_encoding(&path).is_err());
        let after = std::fs::read(&path).unwrap();
        assert_eq!(
            after,
            gbk_bytes.as_ref(),
            "invalid config must not be overwritten"
        );

        let _ = std::fs::remove_file(&path);
    }
}
