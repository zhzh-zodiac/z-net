//! Subscription control-plane operations. Network I/O runs outside the mutation lock.
use crate::{
    api::{Request, Response},
    state::{subscription_matches, DaemonState},
};
use serde_json::json;
use znet_core::{NetError, NetResult};
use znet_sub::{parse_subscription, SelectMode, SubscriptionCache, SubscriptionConfig};

pub(crate) fn public_destination(ip: std::net::IpAddr, blocked: &[ipnet::IpNet]) -> NetResult<()> {
    use std::net::IpAddr;
    let ip = ip.to_canonical();
    let private = match ip {
        IpAddr::V4(v) => {
            let [a, b, ..] = v.octets();
            v.is_private()
                || v.is_link_local()
                || v.is_loopback()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(v) => {
            v.segments()[0] & 0xe000 != 0x2000
                || matches!(v.segments()[0], 0x2002)
                || v.segments()[..2] == [0x2001, 0]
        }
    };
    if private || blocked.iter().any(|n| n.contains(&ip)) {
        return Err(NetError::Config(
            "non-public subscription destination".into(),
        ));
    }
    Ok(())
}
pub(crate) fn validate_url(raw: &str, network: &crate::config::NetworkConfig) -> NetResult<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let bad = || NetError::Config("invalid subscription URL".into());
    let url = url::Url::parse(raw).map_err(|_| bad())?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(bad());
    }
    let host = url
        .host_str()
        .ok_or_else(bad)?
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err(bad());
    }
    if let Ok(ip) = host.parse() {
        let mut blocked = network.subnets.clone();
        blocked.push(network.virtual_ipv4);
        public_destination(ip, &blocked)?;
    }
    Ok(())
}

fn missing() -> NetError {
    NetError::Config("subscriptions require a runtime".into())
}
fn result(r: NetResult<crate::state::ReloadOutcome>) -> Response {
    match r {
        Ok(o) => Response::ok(serde_json::to_value(o).expect("serializable outcome")),
        Err(e) => Response::err(e.to_string()),
    }
}
fn upsert(config: &mut crate::config::ZnetConfig, sub: SubscriptionConfig) {
    if let Some(s) = config.subscriptions.iter_mut().find(|s| s.id == sub.id) {
        *s = sub;
    } else {
        config.subscriptions.push(sub);
    }
}

pub(crate) fn sync_scene_group(
    config: &mut crate::config::ZnetConfig,
    id: &str,
    cache: Option<&SubscriptionCache>,
) -> NetResult<()> {
    use znet_core::{SceneGroup, SceneGroupSource, SceneRuleGroup};
    let previous_index = config
        .scene_groups
        .iter()
        .position(|group| group.subscription_id() == Some(id));
    let sub = config.subscriptions.iter().find(|sub| sub.id == id);
    let Some(sub) = sub.filter(|sub| sub.enabled && sub.import_rules) else {
        if let Some(index) = previous_index {
            config.scene_groups.remove(index);
        }
        return Ok(());
    };
    let Some(cache) = cache else {
        return Ok(());
    };
    let rules = &cache.rules;
    if rules.direct.is_empty() && rules.proxy.is_empty() {
        if let Some(index) = previous_index {
            config.scene_groups.remove(index);
        }
        return Ok(());
    }
    let group_id = format!("sub:{id}");
    if config
        .scene_groups
        .iter()
        .any(|group| group.id == group_id && !group.is_subscription())
    {
        return Err(NetError::Config(format!(
            "manual scene group conflicts with {group_id:?}"
        )));
    }
    let previous = previous_index.map(|index| &config.scene_groups[index]);
    let scenes = [
        ("direct", "直连规则", "direct", &rules.direct),
        ("proxy", "代理规则", group_id.as_str(), &rules.proxy),
    ]
    .into_iter()
    .filter(|(_, _, _, rules)| !rules.is_empty())
    .map(|(id, name, outbound, rules)| {
        let mut scene = SceneRuleGroup::enabled(id, name, outbound).with_rules(rules.clone());
        if let Some(old) =
            previous.and_then(|group| group.scenes.iter().find(|scene| scene.id == id))
        {
            scene.enabled = old.enabled;
            if id == "proxy" && config.all_node_names().contains(&old.outbound) {
                scene.outbound.clone_from(&old.outbound);
            }
        }
        scene
    })
    .collect();
    let name = if sub.name.trim().is_empty() {
        id
    } else {
        &sub.name
    };
    let group = SceneGroup {
        id: group_id,
        name: format!("{name} 分流规则"),
        enabled: previous.is_some_and(|group| group.enabled),
        source: SceneGroupSource::Subscription {
            subscription_id: id.into(),
        },
        scenes,
        skipped_rule_count: rules.skipped_count + rules.rejected_count,
    };
    if let Some(index) = previous_index {
        config.scene_groups[index] = group;
    } else {
        config.scene_groups.push(group);
    }
    Ok(())
}

pub(crate) fn fallback_removed_nodes(
    config: &mut crate::config::ZnetConfig,
    cache: &SubscriptionCache,
) {
    if !config
        .subscriptions
        .iter()
        .any(|sub| sub.id == cache.id && sub.enabled)
    {
        return;
    }
    let group = format!("sub:{}", cache.id);
    let prefix = format!("{group}/");
    let nodes: std::collections::HashSet<_> = cache
        .nodes
        .iter()
        .map(|node| node.outbound_name.as_str())
        .collect();
    let targets = config.daemon.default_exit.iter_mut().chain(
        config
            .scenes
            .iter_mut()
            .chain(
                config
                    .scene_groups
                    .iter_mut()
                    .flat_map(|group| &mut group.scenes),
            )
            .map(|scene| &mut scene.outbound),
    );
    for target in targets {
        if target.starts_with(&prefix) && !nodes.contains(target.as_str()) {
            target.clone_from(&group);
        }
    }
}

/// 订阅不再贡献节点时，把指向它的默认出口回落到 `direct`。
///
/// 停用 / 删除订阅后它的节点全部消失，`default_exit` 若仍指向该订阅的组或
/// 节点，后续 `config.validate()` 会直接失败；回落规则与
/// `SubscriptionDelete` 保持一致。
fn fallback_default_exit(config: &mut crate::config::ZnetConfig, id: &str) {
    if !config
        .daemon
        .default_exit
        .as_ref()
        .is_some_and(|s| subscription_matches(s, id))
    {
        return;
    }
    config.daemon.default_exit = config
        .outbounds
        .iter()
        .find(|o| matches!(o, crate::config::OutboundConfig::Direct { .. }))
        .or_else(|| config.outbounds.first())
        .map(|o| o.name().to_owned());
}
pub(crate) fn handle_scoped(
    state: &DaemonState,
    request: &Request,
    scope: crate::api::ControlScope,
) -> Response {
    match request {
        Request::SubscriptionList => {
            let Some(runtime) = state.runtime() else {
                return Response::err(missing().to_string());
            };
            let subs=runtime.config().subscriptions.iter().map(|sub|{
                let cache=runtime.subscriptions().get(&sub.id);
                let mut view=serde_json::to_value(sub).expect("serializable subscription");
                view.as_object_mut().unwrap().remove("url");
                view["url_masked"]=json!(if sub.url.is_empty(){String::new()}else{znet_sub::redact_url(&sub.url)});
                view["fetched_at_millis"]=json!(cache.map(|c|c.fetched_at_millis));
                view["node_count"]=json!(cache.map_or(0,|c|c.nodes.len()));
                view["skipped_count"]=json!(cache.map_or(0,|c|c.skipped.len()));
                view["direct_rule_count"]=json!(cache.filter(|_| sub.import_rules).map_or(0,|c|c.rules.direct.len()));
                view["proxy_rule_count"]=json!(cache.filter(|_| sub.import_rules).map_or(0,|c|c.rules.proxy.len()));
                view["userinfo"]=json!(cache.and_then(|c|c.userinfo.as_ref()));
                view["profile_title"]=json!(cache.and_then(|c|c.profile_title.as_ref()));
                view["update_interval_hours"]=json!(cache.and_then(|c|c.update_interval_hours));
                view["regions"]=json!(cache.map(|c|&c.regions).cloned().unwrap_or_default());
                view["skipped"]=json!(cache.map(|c|&c.skipped).cloned().unwrap_or_default());
                view["nodes"]=json!(cache.map(|c|c.nodes.iter().map(|n|{
                    let latency=runtime.latency_cache().get(&n.outbound_name);
                    json!({"raw_name":n.raw_name,"outbound_name":n.outbound_name,"region_code":n.region_code,"region_label":n.region_label,"protocol":n.outbound.kind(),"latency_ms":latency.as_ref().and_then(|l|l.latency_ms),"available":latency.as_ref().is_some_and(|l|l.available),"tested_at_millis":latency.map(|l|l.tested_at_millis)})
                }).collect::<Vec<_>>()).unwrap_or_default());view
            }).collect::<Vec<_>>();
            Response::ok(json!({"subscriptions":subs}))
        }
        Request::SubscriptionUpsert {
            subscription,
            refresh: false,
        } => result(state.update_subscriptions_scoped(
            scope,
            std::slice::from_ref(&subscription.id),
            |config| {
                subscription.validate()?;
                upsert(config, subscription.clone());
                // 停用的订阅不再贡献任何节点：若默认出口正指向它，必须回落到
                // direct（与 `SubscriptionDelete` 一致），否则配置校验会失败。
                if !subscription.enabled {
                    fallback_default_exit(config, &subscription.id);
                }
                Ok(vec![])
            },
        )),
        Request::SubscriptionDelete { id } => {
            let outcome =
                state.update_subscriptions_scoped(scope, std::slice::from_ref(id), |config| {
                    if !config.subscriptions.iter().any(|s| s.id == *id) {
                        return Err(NetError::Config("unknown subscription".into()));
                    }
                    config
                        .scene_groups
                        .retain(|group| group.subscription_id() != Some(id));
                    if let Some(scene) = config
                        .scenes
                        .iter()
                        .chain(config.scene_groups.iter().flat_map(|group| &group.scenes))
                        .find(|s| subscription_matches(&s.outbound, id))
                    {
                        return Err(NetError::Config(format!(
                            "订阅正在被场景「{}」使用，请先修改该场景的出口线路",
                            scene.name
                        )));
                    }
                    if let Some(exit) = config
                        .daemon
                        .shared_exits
                        .iter()
                        .find(|s| subscription_matches(&s.outbound, id))
                    {
                        return Err(NetError::Config(format!(
                            "订阅正在被共享出口「{}」使用，请先修改或删除该共享出口",
                            exit.name
                        )));
                    }
                    if let Some(line) = config.sharing.lines.iter().find(|s| {
                        s.upstream_outbound
                            .as_ref()
                            .is_some_and(|n| subscription_matches(n, id))
                    }) {
                        return Err(NetError::Config(format!(
                            "订阅正在被共享线路「{}」使用，请先修改该共享线路",
                            line.name
                        )));
                    }
                    if config
                        .daemon
                        .default_exit
                        .as_ref()
                        .is_some_and(|s| subscription_matches(s, id))
                    {
                        let fallback = config
                            .outbounds
                            .iter()
                            .find(|o| matches!(o, crate::config::OutboundConfig::Direct { .. }))
                            .or_else(|| config.outbounds.first())
                            .map(|o| o.name().to_owned());
                        config.daemon.default_exit = fallback;
                    }
                    config.subscriptions.retain(|s| s.id != *id);
                    Ok(vec![])
                });
            result(outcome)
        }
        Request::SubscriptionSelect {
            id,
            region,
            mode,
            node,
        } => result(
            state.update_subscriptions_scoped(scope, std::slice::from_ref(id), |config| {
                let sub = config
                    .subscriptions
                    .iter_mut()
                    .find(|s| s.id == *id)
                    .ok_or_else(|| NetError::Config("unknown subscription".into()))?;
                if let Some(region) = region {
                    if !sub.region_groups
                        || !znet_sub::REGIONS.iter().any(|(code, _)| *code == region)
                    {
                        return Err(NetError::Config(
                            "unknown or disabled subscription region".into(),
                        ));
                    }
                }
                let cache = SubscriptionCache::load(config_cache_path(state, id)?)?;
                let members = cache
                    .nodes
                    .iter()
                    .filter(|n| region.as_ref().is_none_or(|r| n.region_code == *r))
                    .map(|n| n.outbound_name.clone())
                    .collect::<Vec<_>>();
                let selected = if *mode == SelectMode::ManualSelect {
                    let selected = node
                        .clone()
                        .or_else(|| {
                            if let Some(r) = region {
                                sub.region_selections.get(r).cloned()
                            } else {
                                sub.selected_node.clone()
                            }
                        })
                        .or_else(|| members.first().cloned())
                        .ok_or_else(|| {
                            NetError::Config("subscription group has no nodes".into())
                        })?;
                    if !members.contains(&selected) {
                        return Err(NetError::Config(
                            "selected node is not a member of this subscription group".into(),
                        ));
                    }
                    Some(selected)
                } else {
                    None
                };
                if let Some(region) = region {
                    if let Some(selected) = selected {
                        sub.region_selections.insert(region.clone(), selected);
                    } else {
                        sub.region_selections.remove(region);
                    }
                } else {
                    sub.select_mode = *mode;
                    sub.selected_node = selected;
                }
                Ok(vec![])
            }),
        ),
        Request::SubscriptionSetImportRules { id, enabled } => result(
            state.update_subscriptions_scoped(scope, std::slice::from_ref(id), |config| {
                let sub = config
                    .subscriptions
                    .iter_mut()
                    .find(|sub| sub.id == *id)
                    .ok_or_else(|| NetError::Config("unknown subscription".into()))?;
                sub.import_rules = *enabled;
                Ok(vec![])
            }),
        ),
        Request::SubscriptionImportText {
            id,
            name,
            content,
            import_rules,
        } => result(
            state.update_subscriptions_scoped(scope, std::slice::from_ref(id), |config| {
                let mut sub = config
                    .subscriptions
                    .iter()
                    .find(|s| s.id == *id)
                    .cloned()
                    .unwrap_or_else(|| SubscriptionConfig {
                        id: id.clone(),
                        name: name.clone().unwrap_or_else(|| id.clone()),
                        ..Default::default()
                    });
                if let Some(name) = name {
                    sub.name = name.clone();
                }
                if let Some(import_rules) = import_rules {
                    sub.import_rules = *import_rules;
                }
                let cache = parse_subscription(&sub, content)?;
                upsert(config, sub);
                Ok(vec![cache])
            }),
        ),
        _ => Response::err("subscription refresh requires the async API"),
    }
}
fn config_cache_path(state: &DaemonState, id: &str) -> NetResult<std::path::PathBuf> {
    let runtime = state.runtime().ok_or_else(missing)?;
    Ok(runtime
        .config()
        .subscription_cache_dir()
        .join(format!("{id}.json")))
}
pub(crate) async fn refresh_scoped(
    state: &DaemonState,
    request: &Request,
    scope: crate::api::ControlScope,
) -> Response {
    let Some(runtime) = state.runtime() else {
        return Response::err(missing().to_string());
    };
    let (subs, upsert_sub) = match request {
        Request::SubscriptionRefresh { id } => {
            let mut subs = runtime
                .config()
                .subscriptions
                .iter()
                .filter(|s| s.enabled && id.as_ref().is_none_or(|id| s.id == *id))
                .cloned()
                .collect::<Vec<_>>();
            if id.is_some() {
                if subs.is_empty() {
                    return Response::err("unknown or disabled subscription");
                }
            } else {
                // 批量刷新：离线（文本导入、`url` 为空）的订阅没有远端可拉，
                // 跳过它们而不是让整批失败。
                subs.retain(|s| !s.url.is_empty());
                if subs.is_empty() {
                    return Response::ok(json!({"refreshed": [], "failures": []}));
                }
            }
            (subs, None)
        }
        Request::SubscriptionUpsert {
            subscription,
            refresh: true,
        } => (vec![subscription.clone()], Some(subscription.clone())),
        _ => return handle_scoped(state, request, scope),
    };
    let mut caches = Vec::new();
    let mut refreshed = Vec::new();
    let mut failures = Vec::new();
    let fetcher = runtime.subscription_fetcher(state.overlay_routes());
    // Leave time for persistence and the reply within the client's batch timeout.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    for sub in &subs {
        let fetched = if tokio::time::Instant::now() >= deadline {
            Err(NetError::Timeout("batch refresh deadline reached".into()))
        } else {
            match tokio::time::timeout_at(deadline, fetcher.fetch(sub)).await {
                Ok(response) => response.and_then(|response| response.parse(sub)),
                Err(_) => Err(NetError::Timeout("batch refresh deadline reached".into())),
            }
        };
        match fetched {
            Ok(cache) => {
                refreshed.push(sub.id.clone());
                caches.push(cache);
            }
            Err(e) => {
                let message = format!("subscription {} refresh failed: {e}", sub.id);
                if upsert_sub.is_some() {
                    return Response::err(message);
                }
                failures.push((sub.id.clone(), message));
            }
        }
    }
    if caches.is_empty() {
        return Response::err(
            failures
                .iter()
                .map(|(_, message)| message.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        );
    }
    let ids = refreshed.clone();
    let outcome = state.update_subscriptions_scoped(scope, &ids, |config| {
        // Do not overwrite edits made while an HTTP request was in flight.
        for sub in &subs {
            if !refreshed.contains(&sub.id) {
                continue;
            }
            let before = runtime
                .config()
                .subscriptions
                .iter()
                .find(|s| s.id == sub.id);
            let now = config.subscriptions.iter().find(|s| s.id == sub.id);
            if before != now {
                return Err(NetError::Config(
                    "subscription changed during fetch; retry refresh".into(),
                ));
            }
        }
        if let Some(mut sub) = upsert_sub {
            if !sub.enabled {
                fallback_default_exit(config, &sub.id);
            }
            if sub.name.trim().is_empty() || sub.name == sub.id {
                if let Some(title) = caches
                    .iter()
                    .find(|c| c.id == sub.id)
                    .and_then(|c| c.profile_title.as_deref())
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    sub.name = title.to_owned();
                } else if sub.name.trim().is_empty() {
                    sub.name = sub.id.clone();
                }
            }
            upsert(config, sub);
        } else {
            for cache in &caches {
                if let Some(title) = cache
                    .profile_title
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    if let Some(existing) =
                        config.subscriptions.iter_mut().find(|s| s.id == cache.id)
                    {
                        if existing.name.trim().is_empty() || existing.name == existing.id {
                            existing.name = title.to_owned();
                        }
                    }
                }
            }
        }
        Ok(caches)
    });
    let mut response = result(outcome);
    if let Some(data) = response.data.as_mut() {
        data["refreshed"] = json!(refreshed);
        data["failures"] = json!(failures
            .into_iter()
            .map(|(id, error)| json!({ "id": id, "error": error }))
            .collect::<Vec<_>>());
    }
    response
}

/// Checks current runtime snapshots, so reloads and subscription edits take effect immediately.
/// Each subscription is retried at most once per five minutes, independently of other failures.
pub async fn scheduled_refresh(state: std::sync::Arc<DaemonState>) {
    use std::{
        collections::HashMap,
        time::{Duration, Instant},
    };
    let mut attempts = HashMap::<String, Instant>::new();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Some(runtime) = state.runtime() else {
            continue;
        };
        attempts.retain(|id, _| runtime.config().subscriptions.iter().any(|s| &s.id == id));
        for sub in &runtime.config().subscriptions {
            if !refresh_due(
                sub,
                runtime
                    .subscriptions()
                    .get(&sub.id)
                    .map(|c| c.fetched_at_millis),
                crate::pipeline::now_millis(),
            ) {
                continue;
            }
            if attempts
                .get(&sub.id)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(300))
            {
                continue;
            }
            attempts.insert(sub.id.clone(), Instant::now());
            let response = refresh_scoped(
                &state,
                &Request::SubscriptionRefresh {
                    id: Some(sub.id.clone()),
                },
                crate::api::ControlScope::Local,
            )
            .await;
            if !response.is_ok() {
                eprintln!(
                    "znetd: scheduled subscription refresh: {}",
                    response.error.unwrap_or_default()
                );
            }
        }
    }
}

fn refresh_due(sub: &SubscriptionConfig, fetched: Option<i64>, now: i64) -> bool {
    sub.enabled
        && !sub.url.is_empty()
        && sub.update_interval_secs > 0
        && fetched.is_none_or(|at| {
            now.saturating_sub(at).max(0) as u64 >= sub.update_interval_secs.saturating_mul(1000)
        })
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    #[test]
    fn refresh_deadlines_and_offline_subscriptions() {
        let mut sub = SubscriptionConfig {
            url: "https://example.com/sub".into(),
            update_interval_secs: 60,
            ..Default::default()
        };
        assert!(refresh_due(&sub, None, 100));
        assert!(!refresh_due(&sub, Some(1000), 60999));
        assert!(refresh_due(&sub, Some(1000), 61000));
        assert!(!refresh_due(&sub, Some(100000), 1000));
        sub.enabled = false;
        assert!(!refresh_due(&sub, None, 100));
        sub.enabled = true;
        sub.update_interval_secs = 0;
        assert!(!refresh_due(&sub, None, 100));
        sub.update_interval_secs = 60;
        sub.url.clear();
        assert!(!refresh_due(&sub, None, 100));
    }
}
