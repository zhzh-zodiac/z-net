//! Portable, credential-free configuration snapshots.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use znet_core::{NetError, NetResult, SceneGroup, SceneRuleGroup};

use crate::config::{BypassConfig, OutboundConfig, TransportKind, UrlTestGroupConfig, ZnetConfig};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSnapshot {
    pub version: u32,
    pub outbounds: Vec<OutboundConfig>,
    pub urltest: Vec<UrlTestGroupConfig>,
    pub scenes: Vec<SceneRuleGroup>,
    #[serde(default)]
    pub scene_groups: Vec<SceneGroup>,
    pub fake_ip_filter: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_default_fake_ip_filter: Option<bool>,
    pub bypass: BypassConfig,
    /// Advertised application exits. Credentials and local bridge details are excluded.
    pub shared_lines: Vec<SharedLineMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedLineMetadata {
    pub name: String,
    pub vip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    Merge,
    Replace,
}

impl ConfigSnapshot {
    pub fn export(config: &ZnetConfig) -> Self {
        let mut outbounds: Vec<_> = config
            .outbounds
            .iter()
            .filter_map(sanitize_outbound)
            .collect();
        let shared_lines: Vec<SharedLineMetadata> = config
            .sharing
            .vip
            .filter(|_| config.sharing.enabled)
            .map(|vip| {
                config
                    .sharing
                    .lines
                    .iter()
                    .filter(|line| line.protocol == crate::config::SharedProtocol::Socks5)
                    .map(|line| SharedLineMetadata {
                        name: line.name.clone(),
                        vip,
                        port: line.port,
                    })
                    .collect()
            })
            .unwrap_or_default();
        for line in &shared_lines {
            if !outbounds.iter().any(|o| o.name() == line.name) {
                outbounds.push(OutboundConfig::PeerExit {
                    name: line.name.clone(),
                    peer: line.vip,
                    port: line.port,
                    username: None,
                    password: None,
                });
            }
        }
        let names: Vec<_> = outbounds.iter().map(OutboundConfig::name).collect();
        let urltest: Vec<_> = config
            .urltest
            .iter()
            .filter(|group| group.nodes.iter().all(|n| names.contains(&n.as_str())))
            .map(|group| {
                let mut safe = group.clone();
                safe.url = "https://www.gstatic.com/generate_204".into();
                safe
            })
            .collect();
        let groups: Vec<_> = urltest.iter().map(|g| g.name.as_str()).collect();
        let portable_scenes = |scenes: &[SceneRuleGroup]| {
            scenes
                .iter()
                .filter(|s| {
                    names.contains(&s.outbound.as_str()) || groups.contains(&s.outbound.as_str())
                })
                .map(|s| {
                    let mut scene = s.clone();
                    scene.rules.retain(|rule| !local_process_rule(rule));
                    scene
                })
                .filter(|s| !s.rules.is_empty())
                .collect::<Vec<_>>()
        };
        let scenes = portable_scenes(&config.scenes);
        let scene_groups = config
            .scene_groups
            .iter()
            .filter(|group| !group.is_subscription())
            .filter_map(|group| {
                let scenes = portable_scenes(&group.scenes);
                (!scenes.is_empty()).then(|| SceneGroup {
                    scenes,
                    ..group.clone()
                })
            })
            .collect();
        Self {
            version: 1,
            outbounds,
            urltest,
            scenes,
            scene_groups,
            fake_ip_filter: config.dns.fake_ip_filter.clone(),
            include_default_fake_ip_filter: (!config.dns.include_default_fake_ip_filter)
                .then_some(false),
            bypass: config.bypass.clone(),
            shared_lines,
        }
    }

    pub fn apply(&self, local: &ZnetConfig, mode: ImportMode) -> NetResult<ZnetConfig> {
        if self.version != 1 {
            return Err(NetError::Config(format!(
                "unsupported snapshot version {}",
                self.version
            )));
        }
        // Reject crafted snapshots carrying credentials, local paths or direct physical proxy endpoints.
        if self
            .outbounds
            .iter()
            .any(|o| sanitize_outbound(o).as_ref() != Some(o))
        {
            return Err(NetError::Config(
                "snapshot contains a private or local outbound".into(),
            ));
        }
        if self.scene_groups.iter().any(|group| {
            group.is_subscription()
                || local
                    .scene_groups
                    .iter()
                    .any(|existing| existing.is_subscription() && existing.id == group.id)
        }) {
            return Err(NetError::Config(
                "snapshot conflicts with subscription-managed scene groups".into(),
            ));
        }
        if self
            .scenes
            .iter()
            .chain(self.scene_groups.iter().flat_map(|group| &group.scenes))
            .any(|s| s.rules.iter().any(|r| local_process_rule(r)))
        {
            return Err(NetError::Config(
                "snapshot contains a local process path".into(),
            ));
        }
        if self
            .urltest
            .iter()
            .any(|group| group.url != "https://www.gstatic.com/generate_204")
        {
            return Err(NetError::Config(
                "snapshot contains a private URLTest target".into(),
            ));
        }
        if self
            .shared_lines
            .iter()
            .any(|line| line.name.trim().is_empty() || line.port == 0)
        {
            return Err(NetError::Config(
                "snapshot contains invalid shared line metadata".into(),
            ));
        }
        for outbound in &self.outbounds {
            if local.outbounds.iter().any(|existing| {
                existing.name() == outbound.name() && sanitize_outbound(existing).is_none()
            }) {
                return Err(NetError::Config(format!(
                    "snapshot outbound {:?} conflicts with a private local line",
                    outbound.name()
                )));
            }
        }
        let mut next = local.clone();
        if mode == ImportMode::Replace {
            next.outbounds.retain(|o| sanitize_outbound(o).is_none());
            next.urltest.clear();
            next.scenes.clear();
            next.scene_groups.retain(SceneGroup::is_subscription);
            next.dns.fake_ip_filter.clear();
            next.dns.include_default_fake_ip_filter =
                self.include_default_fake_ip_filter.unwrap_or(true);
            next.bypass = BypassConfig::default();
        } else if let Some(include_defaults) = self.include_default_fake_ip_filter {
            next.dns.include_default_fake_ip_filter = include_defaults;
        }
        for outbound in &self.outbounds {
            upsert(&mut next.outbounds, outbound.clone(), |o| {
                o.name().to_owned()
            });
        }
        for group in &self.urltest {
            upsert(&mut next.urltest, group.clone(), |g| g.name.clone());
        }
        for scene in &self.scenes {
            upsert(&mut next.scenes, scene.clone(), |s| s.id.clone());
        }
        for group in &self.scene_groups {
            upsert(&mut next.scene_groups, group.clone(), |g| g.id.clone());
        }
        for filter in &self.fake_ip_filter {
            if !next.dns.fake_ip_filter.contains(filter) {
                next.dns.fake_ip_filter.push(filter.clone());
            }
        }
        for cidr in &self.bypass.cidrs {
            if !next.bypass.cidrs.contains(cidr) {
                next.bypass.cidrs.push(*cidr);
            }
        }
        next.bypass.include_defaults = self.bypass.include_defaults;
        next.bypass.no_resolve = self.bypass.no_resolve;
        // A remote default exit may have been removed in replace mode.
        if next
            .daemon
            .default_exit
            .as_ref()
            .is_some_and(|name| !next.all_node_names().contains(name))
        {
            next.daemon.default_exit = None;
        }
        next.validate()?;
        Ok(next)
    }
}

fn upsert<T>(items: &mut Vec<T>, value: T, name: impl Fn(&T) -> String) {
    if let Some(index) = items.iter().position(|item| name(item) == name(&value)) {
        items[index] = value;
    } else {
        items.push(value);
    }
}

fn sanitize_outbound(outbound: &OutboundConfig) -> Option<OutboundConfig> {
    match outbound {
        OutboundConfig::Direct {
            name, no_resolve, ..
        } => Some(OutboundConfig::Direct {
            name: name.clone(),
            bind_interface: None,
            no_resolve: *no_resolve,
        }),
        OutboundConfig::Socks5 {
            name,
            server,
            transport: TransportKind::Overlay,
            udp_associate,
            ..
        } => Some(OutboundConfig::Socks5 {
            name: name.clone(),
            server: server.clone(),
            transport: TransportKind::Overlay,
            username: None,
            password: None,
            udp_associate: *udp_associate,
        }),
        OutboundConfig::Http {
            name,
            server,
            transport: TransportKind::Overlay,
            tls,
            ..
        } => Some(OutboundConfig::Http {
            name: name.clone(),
            server: server.clone(),
            transport: TransportKind::Overlay,
            username: None,
            password: None,
            tls: *tls,
        }),
        OutboundConfig::PeerExit {
            name, peer, port, ..
        } => Some(OutboundConfig::PeerExit {
            name: name.clone(),
            peer: *peer,
            port: *port,
            username: None,
            password: None,
        }),
        // 订阅节点（SS / Trojan / VMess / Hysteria2 / AnyTLS）的凭据无法脱敏后仍然可用：
        // 密码本身就是认证材料。快照既不能携带它们，导入侧也按「私有线路」拒绝
        // （见 `apply` 的 `sanitize_outbound(o).as_ref() != Some(o)` 检查），
        // 这样既不会泄漏密钥，也不会把无凭据的空壳线路写进别人的配置。
        OutboundConfig::AnyTls { .. }
        | OutboundConfig::Shadowsocks { .. }
        | OutboundConfig::Trojan { .. }
        | OutboundConfig::Vmess { .. }
        | OutboundConfig::Vless { .. }
        | OutboundConfig::Hysteria2 { .. } => None,
        // 物理承载的 SOCKS5 / HTTP 是本机私有出口，快照里同样不出现。
        OutboundConfig::DirectInterface { .. }
        | OutboundConfig::Socks5 { .. }
        | OutboundConfig::Http { .. } => None,
    }
}

fn local_process_rule(rule: &str) -> bool {
    rule.split_once(',').is_some_and(|(kind, _)| {
        kind.trim().eq_ignore_ascii_case("PROCESS-PATH")
            || kind.trim().eq_ignore_ascii_case("PROCESS-PATH-REGEX")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::{handle, Request},
        runtime::Runtime,
        DaemonState,
    };
    use std::sync::Arc;
    use znet_transport::{MockTransport, Transport};

    fn config(instance: &str) -> ZnetConfig {
        ZnetConfig::parse(&format!(
            r#"
[network]
instance_name = "{instance}"
network_name = "mesh"
network_secret = "private-network-key"
virtual_ipv4 = "10.144.0.3/24"
[daemon]
easytier_bin = "/secret/easytier-core"
default_exit = "local"
[[outbounds]]
name = "local"
type = "socks5"
server = "127.0.0.1:1080"
username = "alice"
password = "local-password"
[[outbounds]]
name = "remote"
type = "peer-exit"
peer = "10.144.0.4"
port = 1080
password = "remote-password"
[[scenes]]
id = "remote-scene"
name = "Remote"
enabled = true
outbound = "remote"
rules = ["DOMAIN-SUFFIX,example.com", "PROCESS-PATH,/Users/alice/private.app"]
[dns]
fake_ip_filter = ["login.example.com"]
[bypass]
cidrs = ["192.168.9.0/24"]
"#
        ))
        .unwrap()
    }

    #[test]
    fn remote_control_is_host_only() {
        let mut source = config("source");
        source.daemon.mobile_gateway.secret = "cd".repeat(32);
        source.daemon.remote_control.secret = "ab".repeat(32);
        source.daemon.remote_control.allowed_peers = vec!["10.1.1.7/32".parse().unwrap()];
        let snapshot = ConfigSnapshot::export(&source);
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains("mobile_gateway"));
        assert!(!json.contains(&source.daemon.mobile_gateway.secret));
        assert!(!json.contains("remote_control"));
        assert!(!json.contains(&source.daemon.remote_control.secret));
        assert!(!json.contains("10.1.1.7"));
        let mut local = config("local");
        local.daemon.remote_control.secret = "env:LOCAL".into();
        for mode in [ImportMode::Merge, ImportMode::Replace] {
            let result = snapshot.apply(&local, mode).unwrap();
            assert_eq!(result.daemon.remote_control, local.daemon.remote_control);
        }
    }

    #[test]
    fn export_strips_credentials_paths_and_local_line() {
        let snap = ConfigSnapshot::export(&config("old"));
        let json = serde_json::to_string(&snap).unwrap();
        for private in [
            "private-network-key",
            "local-password",
            "remote-password",
            "/secret/",
            "/Users/alice",
            "127.0.0.1:1080",
        ] {
            assert!(!json.contains(private), "leaked {private}");
        }
        assert_eq!(snap.outbounds.len(), 1);
        assert_eq!(snap.scenes[0].rules.len(), 1);
        assert_eq!(snap.fake_ip_filter, ["login.example.com"]);
        assert_eq!(snap.bypass.cidrs.len(), 1);
    }

    #[test]
    fn default_fake_ip_filter_setting_is_omitted_from_json_and_toml() {
        let source = config("old");
        let snapshot = ConfigSnapshot::export(&source);
        for serialized in [
            serde_json::to_string(&source.dns).unwrap(),
            toml::to_string(&source.dns).unwrap(),
            serde_json::to_string(&snapshot).unwrap(),
            toml::to_string(&snapshot).unwrap(),
        ] {
            assert!(!serialized.contains("include_default_fake_ip_filter"));
        }
    }

    #[test]
    fn snapshot_preserves_fake_ip_filter_opt_out() {
        let mut source = config("old");
        source.dns.include_default_fake_ip_filter = false;
        let mut json = serde_json::to_value(ConfigSnapshot::export(&source)).unwrap();
        let snapshot: ConfigSnapshot = serde_json::from_value(json.clone()).unwrap();

        let imported = snapshot.apply(&config("new"), ImportMode::Replace).unwrap();
        assert_eq!(
            imported.dns.effective_fake_ip_filter(),
            ["login.example.com"]
        );

        json.as_object_mut()
            .unwrap()
            .remove("include_default_fake_ip_filter");
        let legacy: ConfigSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(legacy.include_default_fake_ip_filter, None);
        let merged = legacy.apply(&source, ImportMode::Merge).unwrap();
        assert!(!merged.dns.include_default_fake_ip_filter);
        let replaced = legacy.apply(&source, ImportMode::Replace).unwrap();
        assert!(replaced.dns.include_default_fake_ip_filter);
    }

    #[test]
    fn import_on_new_device_hot_reloads_and_preserves_local_identity() {
        let source = config("old");
        let mut target = config("new");
        target.outbounds.retain(|o| o.name() == "local");
        target.scenes.clear();
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let runtime = Arc::new(Runtime::build(target.clone(), transport).unwrap());
        let state = DaemonState::new().with_runtime(runtime);
        let snap = ConfigSnapshot::export(&source);
        let response = handle(
            &state,
            &Request::ImportSnapshot {
                snapshot: snap,
                replace: false,
            },
        );
        assert!(response.ok, "{:?}", response.error);
        let current = state.runtime().unwrap();
        assert_eq!(current.config().network.instance_name, "new");
        assert_eq!(
            current.config().network.network_secret,
            "private-network-key"
        );
        assert!(current
            .config()
            .outbounds
            .iter()
            .any(|o| o.name() == "remote"));
        assert_eq!(current.config().scenes.len(), 1);
        assert_eq!(state.epoch(), 1);
    }

    #[test]
    fn shared_local_line_becomes_portable_peer_exit() {
        let mut source = config("source");
        source.sharing.enabled = true;
        source.sharing.vip = Some("10.144.0.3".parse().unwrap());
        source.sharing.lines.push(crate::config::SharedLineConfig {
            name: "local".into(),
            port: 1081,
            protocol: crate::config::SharedProtocol::Socks5,
            upstream_outbound: Some("local".into()),
        });
        let snap = ConfigSnapshot::export(&source);
        assert_eq!(snap.shared_lines.len(), 1);
        assert!(
            matches!(&snap.outbounds[1], OutboundConfig::PeerExit { name, port: 1081, .. } if name == "local")
        );
        assert!(!serde_json::to_string(&snap)
            .unwrap()
            .contains("local-password"));
    }

    /// P3：新协议节点的凭据不得出现在快照里，且导入侧把它们当私有线路拒绝。
    #[test]
    fn subscription_protocols_are_excluded_from_snapshots() {
        let mut source = config("source");
        source.outbounds.extend([
            OutboundConfig::Shadowsocks {
                name: "ss1".into(),
                server: "192.0.2.10:8388".into(),
                transport: TransportKind::Direct,
                cipher: "aes-256-gcm".into(),
                password: "ss-credential".into(),
                udp: true,
            },
            OutboundConfig::Trojan {
                name: "tj1".into(),
                server: "192.0.2.11:443".into(),
                transport: TransportKind::Direct,
                password: "tj-credential".into(),
                sni: Some("tj.example".into()),
                skip_cert_verify: false,
                alpn: Vec::new(),
                ws_path: None,
                ws_host: None,
                udp: true,
            },
            OutboundConfig::Vmess {
                name: "vm1".into(),
                server: "192.0.2.12:443".into(),
                transport: TransportKind::Direct,
                uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                security: "auto".into(),
                tls: true,
                sni: None,
                skip_cert_verify: false,
                ws_path: None,
                ws_host: None,
                udp: true,
            },
            OutboundConfig::Hysteria2 {
                name: "hy1".into(),
                server: "192.0.2.13:443".into(),
                transport: TransportKind::Direct,
                password: "hy-credential".into(),
                sni: Some("hy.example".into()),
                skip_cert_verify: false,
                obfs: None,
                obfs_password: None,
                up_mbps: None,
                down_mbps: None,
            },
            OutboundConfig::Vless {
                name: "vl1".into(),
                server: "192.0.2.14:443".into(),
                transport: TransportKind::Direct,
                uuid: "0cba6bad-7533-4a49-a150-819f5880b098".into(),
                flow: Some("xtls-rprx-vision".into()),
                tls: true,
                sni: Some("vl.example".into()),
                skip_cert_verify: true,
                alpn: Vec::new(),
                ws_path: None,
                ws_host: None,
                udp: true,
            },
        ]);

        let snap = ConfigSnapshot::export(&source);
        let json = serde_json::to_string(&snap).unwrap();
        for secret in [
            "ss-credential",
            "tj-credential",
            "hy-credential",
            "0cba6bad-7533-4a49-a150-819f5880b098",
            "192.0.2.10:8388",
            "192.0.2.11:443",
            "192.0.2.12:443",
            "192.0.2.13:443",
            "192.0.2.14:443",
        ] {
            assert!(!json.contains(secret), "{secret} must not be exported");
        }
        assert!(snap.outbounds.iter().all(|o| {
            o.kind() != "ss"
                && o.kind() != "trojan"
                && o.kind() != "vmess"
                && o.kind() != "vless"
                && o.kind() != "hysteria2"
        }));

        // 导入侧：携带这些线路的快照必须整体被拒（它们是私有线路）。
        let mut crafted = snap.clone();
        crafted.outbounds.push(OutboundConfig::Trojan {
            name: "evil".into(),
            server: "192.0.2.99:443".into(),
            transport: TransportKind::Direct,
            password: "stolen".into(),
            sni: None,
            skip_cert_verify: false,
            alpn: Vec::new(),
            ws_path: None,
            ws_host: None,
            udp: true,
        });
        assert!(crafted.apply(&source, ImportMode::Merge).is_err());
    }
}
