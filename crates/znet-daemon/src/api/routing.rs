//! 场景、线路与共享出口的查询和配置变更。

use serde_json::{json, Value};
use znet_core::{NetError, SceneGroup, SceneRuleGroup, DEFAULT_SPEEDTEST_PORT};

use super::handlers::mutation_response;
use super::Response;
use crate::config::{ExitAclConfig, OutboundConfig, SharedExitConfig};
use crate::state::DaemonState;

pub(super) fn toggle_scene_group(state: &DaemonState, id: &str, enabled: Option<bool>) -> Response {
    mutation_response(state.update_config(None, |config| {
        let groups = &mut config.scene_groups;
        let index = groups
            .iter()
            .position(|group| group.id == id)
            .or_else(|| groups.iter().position(|group| group.name == id))
            .ok_or_else(|| NetError::Config(format!("unknown scene group {id:?}")))?;
        let enabled = enabled.unwrap_or(!groups[index].enabled);
        if enabled && groups[index].is_subscription() {
            for group in groups.iter_mut().filter(|group| group.is_subscription()) {
                group.enabled = false;
            }
        }
        groups[index].enabled = enabled;
        Ok(())
    }))
}

pub(super) fn toggle_sub_scene(
    state: &DaemonState,
    group_id: &str,
    scene_id: &str,
    enabled: Option<bool>,
) -> Response {
    mutation_response(state.update_config(None, |config| {
        let scene = config
            .scene_groups
            .iter_mut()
            .find(|group| group.id == group_id)
            .and_then(|group| group.scenes.iter_mut().find(|scene| scene.id == scene_id))
            .ok_or_else(|| NetError::Config(format!("unknown scene {group_id}/{scene_id}")))?;
        scene.enabled = enabled.unwrap_or(!scene.enabled);
        Ok(())
    }))
}

pub(super) fn update_sub_scene(
    state: &DaemonState,
    group_id: &str,
    scene_id: &str,
    name: Option<&str>,
    enabled: Option<bool>,
    outbound: Option<&String>,
    rules: Option<&Vec<String>>,
) -> Response {
    mutation_response(state.update_config(None, |config| {
        let scene = config
            .scene_groups
            .iter_mut()
            .find(|group| group.id == group_id)
            .and_then(|group| group.scenes.iter_mut().find(|scene| scene.id == scene_id))
            .ok_or_else(|| NetError::Config(format!("unknown scene {group_id}/{scene_id}")))?;
        if let Some(name) = name {
            let name = name.trim();
            if name.is_empty() {
                return Err(NetError::Config("scene name must not be empty".into()));
            }
            scene.name = name.to_owned();
        }
        if let Some(enabled) = enabled {
            scene.enabled = enabled;
        }
        if let Some(outbound) = outbound {
            scene.outbound.clone_from(outbound);
        }
        if let Some(rules) = rules {
            scene.rules.clone_from(rules);
        }
        Ok(())
    }))
}

pub(super) fn upsert_scene_group(state: &DaemonState, group: &SceneGroup) -> Response {
    mutation_response(state.update_config(None, |config| {
        let existing = config
            .scene_groups
            .iter_mut()
            .find(|existing| existing.id == group.id);
        if group.is_subscription()
            || existing
                .as_ref()
                .is_some_and(|existing| existing.is_subscription())
        {
            return Err(NetError::Config(
                "cannot edit a subscription-managed scene group".into(),
            ));
        }
        if let Some(existing) = existing {
            *existing = group.clone();
        } else {
            config.scene_groups.push(group.clone());
        }
        Ok(())
    }))
}

pub(super) fn delete_scene_group(state: &DaemonState, id: &str) -> Response {
    mutation_response(state.update_config(None, |config| {
        let index = config
            .scene_groups
            .iter()
            .position(|group| group.id == id)
            .ok_or_else(|| NetError::Config(format!("unknown scene group {id:?}")))?;
        if config.scene_groups[index].is_subscription() {
            return Err(NetError::Config(
                "remove the subscription or disable its rule import".into(),
            ));
        }
        config.scene_groups.remove(index);
        Ok(())
    }))
}

pub(super) fn list_outbounds(state: &DaemonState) -> Response {
    match state.runtime() {
        Some(runtime) => Response::ok(Value::Array(
            runtime
                .config()
                .outbounds
                .iter()
                .map(|o| {
                    let mut view = outbound_view(o);
                    if let OutboundConfig::DirectInterface { interface_id, .. } = o {
                        match runtime.links().get(interface_id) {
                            Ok(p) => {
                                view["interface"] = json!(p.interface);
                                if p.interface.dns.is_empty() {
                                    view["binding_error"] =
                                        json!("该网卡没有可用 DNS，仅可访问真实 IPv4 地址");
                                }
                            }
                            Err(_) => {
                                view["binding_error"] =
                                    json!("网卡不可用，线路已暂停。更换设备后请重新选择")
                            }
                        }
                    }
                    view
                })
                .chain(
                    runtime
                        .config()
                        .subscriptions
                        .iter()
                        .filter(|s| s.enabled)
                        .flat_map(|s| {
                            let mut groups = vec![json!({
                                "name": format!("sub:{}", s.id),
                                "type": "subscription",
                                "subscription_id": s.id
                            })];
                            if s.region_groups {
                                if let Some(cache) = runtime.subscriptions().get(&s.id) {
                                    groups.extend(cache.regions.iter().map(|r| {
                                        json!({
                                            "name": r.group_name,
                                            "type": "subscription",
                                            "subscription_id": s.id,
                                            "region": r.code
                                        })
                                    }));
                                }
                            }
                            groups
                        }),
                )
                .collect(),
        )),
        None => Response::err("outbound list requires a runtime"),
    }
}

pub(super) fn set_sharing_acl(
    state: &DaemonState,
    acl: &ExitAclConfig,
    keep_password: bool,
    scope: super::ControlScope,
) -> Response {
    mutation_response(state.update_config(None, |config| {
        let mut next = acl.clone();
        if keep_password && next.username.is_some() && next.password.is_none() {
            next.password = config.sharing.acl.password.clone();
        }
        next.validate()?;
        if scope == super::ControlScope::Remote {
            let old = &config.sharing.acl;
            if next.allow_any
                || (old.password.is_some() && next.password.is_none())
                || (next.allow_loopback && !old.allow_loopback)
            {
                return Err(NetError::Config("remote ACL expansion forbidden".into()));
            }
            check_peers(
                &peer_nets(&next.peers)?,
                &config.daemon.remote_control.max_sharing_peers,
                &peer_nets(&old.peers)?,
                old.allow_any,
            )?;
        }
        config.sharing.acl = next;
        Ok(())
    }))
}

fn peer_nets(peers: &[String]) -> Result<Vec<ipnet::IpNet>, NetError> {
    peers
        .iter()
        .map(|s| {
            s.trim()
                .parse()
                .or_else(|_| s.trim().parse::<std::net::IpAddr>().map(Into::into))
                .map_err(|_| NetError::Config("invalid sharing peer".into()))
        })
        .collect()
}
fn check_peers(
    next: &[ipnet::IpNet],
    max: &[ipnet::IpNet],
    old: &[ipnet::IpNet],
    any: bool,
) -> Result<(), NetError> {
    if max.is_empty() && any {
        return Ok(());
    }
    let ceiling = if max.is_empty() { old } else { max };
    if next.iter().all(|n| ceiling.iter().any(|c| c.contains(n))) {
        Ok(())
    } else {
        Err(NetError::Config("sharing peers exceed local limit".into()))
    }
}
pub(super) fn upsert_shared_exit(
    state: &DaemonState,
    exit: &SharedExitConfig,
    scope: super::ControlScope,
) -> Response {
    mutation_response(state.update_config(None, |config| {
        let existing = config
            .daemon
            .shared_exits
            .iter_mut()
            .find(|item| item.id == exit.id);
        if scope == super::ControlScope::Remote {
            let remote = &config.daemon.remote_control;
            if exit.enabled
                && [znet_core::DEFAULT_REMOTE_CONTROL_PORT, remote.port].contains(&exit.port)
                && existing
                    .as_ref()
                    .is_none_or(|e| !e.enabled || e.port != exit.port)
            {
                return Err(NetError::Config("remote control port conflict".into()));
            }
            let global = &config.sharing.acl;
            let effective = |ips: &[std::net::IpAddr]| {
                if ips.is_empty() {
                    peer_nets(&global.peers)
                } else {
                    Ok(ips.iter().copied().map(Into::into).collect())
                }
            };
            let previous = existing
                .as_ref()
                .map_or(&[][..], |e| e.allowed_peers.as_slice());
            if exit.allowed_peers.is_empty()
                && global.allow_any
                && (!remote.max_sharing_peers.is_empty() || !previous.is_empty())
            {
                return Err(NetError::Config("unrestricted inherited ACL".into()));
            }
            check_peers(
                &effective(&exit.allowed_peers)?,
                &remote.max_sharing_peers,
                &effective(previous)?,
                previous.is_empty() && global.allow_any,
            )?;
        }
        if exit.port == DEFAULT_SPEEDTEST_PORT
            && existing.as_ref().is_none_or(|item| item.port != exit.port)
        {
            return Err(NetError::Config(format!(
                "端口 {DEFAULT_SPEEDTEST_PORT} 保留用于组网测速"
            )));
        }
        if let Some(existing) = existing {
            *existing = exit.clone();
        } else {
            config.daemon.shared_exits.push(exit.clone());
        }
        Ok(())
    }))
}

pub(super) fn delete_shared_exit(state: &DaemonState, id: &str) -> Response {
    mutation_response(state.update_config(None, |config| {
        let before = config.daemon.shared_exits.len();
        config.daemon.shared_exits.retain(|item| item.id != id);
        if before == config.daemon.shared_exits.len() {
            return Err(NetError::Config(format!("unknown shared exit {id:?}")));
        }
        Ok(())
    }))
}

pub(super) fn save_outbound(
    state: &DaemonState,
    outbound: &OutboundConfig,
    create_only: bool,
) -> Response {
    mutation_response(state.update_config(None, |config| {
        // 在配置写锁内检查，避免两个客户端拿到同一份旧清单后互相覆盖。
        let name = outbound.name().trim();
        if create_only
            && (config.outbounds.iter().any(|line| line.name().trim() == name)
                || config.urltest.iter().any(|group| group.name.trim() == name))
        {
            return Err(NetError::Config(format!("线路名称已存在，请更换名称「{name}」")));
        }
        if let OutboundConfig::PeerExit { peer, .. } = outbound {
            let local_vip = config.network.virtual_ipv4.addr();
            state.check_peer_exit_address(*peer)?;
            if *peer == local_vip {
                return Err(NetError::Config(format!(
                    "peer-exit target {peer} matches this device's own virtual IP ({local_vip}); cannot point a peer exit to yourself"
                )));
            }
        }
        if let Some(existing) = config
            .outbounds
            .iter_mut()
            .find(|item| item.name() == outbound.name())
        {
            *existing = outbound.clone();
        } else {
            config.outbounds.push(outbound.clone());
        }
        Ok(())
    }))
}

pub(super) fn delete_outbound(state: &DaemonState, name: &str) -> Response {
    mutation_response(state.update_config(None, |config| {
        let index = config
            .outbounds
            .iter()
            .position(|item| item.name() == name)
            .ok_or_else(|| NetError::Config(format!("unknown outbound {name:?}")))?;
        if name == "direct" && matches!(config.outbounds[index], OutboundConfig::Direct { .. }) {
            return Err(NetError::Config(format!(
                "cannot delete direct outbound {name:?}"
            )));
        }
        if config.default_exit().as_deref() == Some(name) {
            return Err(NetError::Config(format!(
                "outbound {name:?} is referenced by default_exit"
            )));
        }
        if let Some(scene) = config.scenes.iter().find(|scene| scene.outbound == name) {
            return Err(NetError::Config(format!(
                "outbound {name:?} is referenced by scene {:?}",
                scene.id
            )));
        }
        if let Some((group, scene)) = config.scene_groups.iter().find_map(|group| {
            group
                .scenes
                .iter()
                .find(|scene| scene.outbound == name)
                .map(|scene| (group, scene))
        }) {
            return Err(NetError::Config(format!(
                "outbound {name:?} is referenced by scene group {}/{}",
                group.id, scene.id
            )));
        }
        if let Some(group) = config
            .urltest
            .iter()
            .find(|group| group.nodes.iter().any(|node| node == name))
        {
            return Err(NetError::Config(format!(
                "outbound {name:?} is referenced by urltest {:?}",
                group.name
            )));
        }
        if config
            .daemon
            .shared_exits
            .iter()
            .any(|exit| exit.outbound == name)
        {
            return Err(NetError::Config(format!(
                "outbound {name:?} is referenced by a shared exit"
            )));
        }
        config.outbounds.remove(index);
        Ok(())
    }))
}

pub(super) fn upsert_scene(state: &DaemonState, scene: &SceneRuleGroup) -> Response {
    // A newly enabled rule can redirect connections that previously had no scene.
    let existing = state.scenes().iter().any(|item| item.id == scene.id);
    let scope = existing.then_some(scene.id.as_str());
    mutation_response(state.update_config(scope, |config| {
        if let Some(existing) = config.scenes.iter_mut().find(|item| item.id == scene.id) {
            *existing = scene.clone();
        } else {
            config.scenes.push(scene.clone());
        }
        Ok(())
    }))
}

pub(super) fn delete_scene(state: &DaemonState, id: &str) -> Response {
    mutation_response(state.update_config(Some(id), |config| {
        let index = config
            .scenes
            .iter()
            .position(|scene| scene.id == id)
            .ok_or_else(|| NetError::Config(format!("unknown scene {id:?}")))?;
        config.scenes.remove(index);
        Ok(())
    }))
}

fn outbound_view(outbound: &OutboundConfig) -> Value {
    match outbound {
        OutboundConfig::DirectInterface { name, interface_id } => {
            json!({"name":name,"type":"direct-interface","interface_id":interface_id,"has_auth":false})
        }
        OutboundConfig::Direct {
            name,
            bind_interface,
            ..
        } => {
            json!({"name": name, "type": "direct", "legacy_interface":bind_interface,"server": null, "peer": null, "port": null, "sni": null, "skip_cert_verify": false, "has_auth": false})
        }
        OutboundConfig::Socks5 {
            name,
            server,
            username,
            password,
            ..
        }
        | OutboundConfig::Http {
            name,
            server,
            username,
            password,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": username.is_some() || password.is_some()})
        }
        OutboundConfig::AnyTls {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::PeerExit {
            name,
            peer,
            port,
            username,
            password,
        } => {
            json!({"name": name, "type": outbound.kind(), "server": null, "peer": peer, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": username.is_some() || password.is_some()})
        }
        OutboundConfig::Shadowsocks {
            name,
            server,
            cipher,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": null, "skip_cert_verify": false, "has_auth": true, "cipher": cipher})
        }
        OutboundConfig::Trojan {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::Vmess {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        }
        | OutboundConfig::Vless {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
        OutboundConfig::Hysteria2 {
            name,
            server,
            sni,
            skip_cert_verify,
            ..
        } => {
            let port = server
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            json!({"name": name, "type": outbound.kind(), "server": server, "peer": null, "port": port, "sni": sni, "skip_cert_verify": skip_cert_verify, "has_auth": true})
        }
    }
}
