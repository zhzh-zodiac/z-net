//! 同步命令、异步调度和变更审计。

use serde_json::json;
use znet_core::NetError;

use super::handlers::{
    dispatch_speedtest, handle_speedtest, mutation_response, to_response, update_config,
    update_response, urltest_json,
};
use super::network::{apply_net_join, reset_network, reset_network_async, JoinRequest};
use super::{remote, routing, ControlScope, Request, Response};
use crate::state::DaemonState;

/// Web metrics keeps its previous projection, including no mesh capability.
pub(crate) fn status_response(state: &DaemonState, include_mesh: bool) -> Response {
    let snapshot = state.status();
    let mut value = serde_json::to_value(&snapshot).unwrap_or_default();
    value["instance_id"] = json!(state.instance_id);
    value["pid"] = json!(std::process::id());
    value["launch_mode"] = json!(state.launch_mode);
    value["capabilities"] = json!(["retry-restore", "underlay-v1", "sync-v2"]);
    if cfg!(any(target_os = "macos", windows)) {
        value["capabilities"].as_array_mut().unwrap().extend([
            json!("direct-interface"),
            json!("client-update"),
            json!("upgrade-handoff"),
        ]);
    };
    if include_mesh {
        if let Some(session) = snapshot.mesh_session {
            value["mesh_session"] = json!(session);
            value["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!("mesh-peer-center"));
            if let Some(id) = snapshot.local_peer_id {
                value["local_peer_id"] = json!(id.to_string());
            }
        }
        if let Some(rows) = value
            .get_mut("peers")
            .and_then(serde_json::Value::as_array_mut)
        {
            for (row, peer) in rows.iter_mut().zip(&snapshot.peers) {
                use znet_overlay::MeshRoute;
                row["peer_id_text"] = json!(peer.peer_id.to_string());
                let (kind, hop) = match peer.mesh_route {
                    MeshRoute::Direct => ("direct", Some(peer.peer_id)),
                    MeshRoute::Relay(next) => ("relay", next),
                    MeshRoute::Unknown => ("unknown", None),
                };
                row["route_kind"] = json!(kind);
                if let Some(id) = hop {
                    row["route_next_hop_id"] = json!(id.to_string());
                }
            }
        }
    }
    value["service_rollback_pending"] = json!(state.rollback_pending());
    value["service_handoff_pending"] = json!(state.service_handoff_pending());
    value["network_verified"] = json!(state.network_verified());
    value["waiting_network"] = json!(state.waiting_network());
    value["version"] = json!(znet_updater::VERSION);
    value["git_sha"] = json!(znet_updater::GIT_SHA);
    value["build_target"] = json!(znet_updater::BUILD_TARGET);
    Response::ok(value)
}

/// 处理一条请求。
///
/// 永不 panic：所有失败都转成 `ok=false` 的响应，因为 daemon 不能因为一条
/// 畸形命令就崩掉整条隧道。
pub fn handle(state: &DaemonState, request: &Request) -> Response {
    handle_scoped(state, request, ControlScope::Local)
}
fn handle_scoped(state: &DaemonState, request: &Request, scope: ControlScope) -> Response {
    match request {
        Request::RemoteControlInit { .. } | Request::RemoteControlSet { .. } => {
            remote::configure(state, request)
        }
        Request::RemoteControlExchange { .. } => Response::err("exchange requires async dispatch"),
        Request::UpdateApply => remote::apply(state),
        Request::Status if scope == ControlScope::Remote => Response::ok(state.remote_status()),
        Request::SubscriptionList
        | Request::SubscriptionUpsert { .. }
        | Request::SubscriptionDelete { .. }
        | Request::SubscriptionRefresh { .. }
        | Request::SubscriptionSelect { .. }
        | Request::SubscriptionSetImportRules { .. }
        | Request::SubscriptionImportText { .. } => {
            crate::subscriptions::handle_scoped(state, request, scope)
        }
        Request::Status => status_response(state, true),
        Request::MeshPeerCenter => Response::err("mesh-peer-center requires async dispatch"),
        Request::UpdateStatus => update_response(state),
        Request::UpdateCancel => {
            state.updater.cancel();
            update_response(state)
        }
        Request::UpdateIgnore { version } => {
            mutation_response(state.update_config(None, |config| {
                if let Some(v) = version {
                    v.parse::<znet_updater::Version>()
                        .map_err(NetError::Config)?;
                }
                config.update.ignored_version = version.clone();
                Ok(())
            }))
        }
        Request::UpdateConfigSet { config } => {
            if let Err(e) = config.validate() {
                return Response::err(e);
            }
            match state.updater.configure(|| {
                state
                    .update_config(None, |current| {
                        current.update = config.clone();
                        Ok(())
                    })
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }) {
                Ok(()) => update_response(state),
                Err(e) => Response::err(e),
            }
        }
        Request::UpdateCheck
        | Request::ClientUpdateDownload { .. }
        | Request::UpdateDownload { .. } => {
            Response::err("update operation requires async dispatch")
        }
        Request::Diagnostics { limit, alert_id } => to_response(serde_json::to_value(
            state.diagnostics.details(*limit, alert_id.as_deref()),
        )),
        Request::AddFakeIpFilter { pattern } => match state.add_fake_ip_filter(pattern) {
            Ok((pattern, added)) => {
                to_response(Ok(serde_json::json!({"pattern": pattern, "added": added})))
            }
            Err(error) => Response::err(error.to_string()),
        },
        Request::NetSpeedtest { .. } => Response::err("测速需要异步控制接口"),
        Request::NetRoutes => to_response(serde_json::to_value(state.route_entries())),
        Request::SceneList => to_response(serde_json::to_value(state.scenes())),
        Request::SceneGroupList { include_rules } => to_response(serde_json::to_value(
            state.scene_groups(*include_rules, true),
        )),
        Request::SceneGroupToggle { id, enabled } => {
            routing::toggle_scene_group(state, id, *enabled)
        }
        Request::SceneGroupSubToggle {
            group_id,
            scene_id,
            enabled,
        } => routing::toggle_sub_scene(state, group_id, scene_id, *enabled),
        Request::SceneGroupSubUpdate {
            group_id,
            scene_id,
            name,
            enabled,
            outbound,
            rules,
        } => routing::update_sub_scene(
            state,
            group_id,
            scene_id,
            name.as_deref(),
            *enabled,
            outbound.as_ref(),
            rules.as_ref(),
        ),
        Request::UpsertSceneGroup { group } => routing::upsert_scene_group(state, group),
        Request::DeleteSceneGroup { id } => routing::delete_scene_group(state, id),
        Request::OutboundList => {
            let mut result = routing::list_outbounds(state);
            if scope == ControlScope::Remote {
                if let Some(rows) = result.data.as_mut().and_then(|v| v.as_array_mut()) {
                    for row in rows.iter_mut().filter_map(|v| v.as_object_mut()) {
                        for field in [
                            "interface",
                            "interface_id",
                            "legacy_interface",
                            "binding_error",
                        ] {
                            row.remove(field);
                        }
                    }
                }
            }
            result
        }
        Request::SharingAclSet { acl, keep_password } => {
            routing::set_sharing_acl(state, acl, *keep_password, scope)
        }
        Request::SharedExitUpsert { exit } => routing::upsert_shared_exit(state, exit, scope),
        Request::SharedExitDelete { id } => routing::delete_shared_exit(state, id),
        Request::PeerExitsDiscover { peer } => Response::ok(json!({"peer": peer, "exits": []})),
        Request::CreateOutbound { outbound } => routing::save_outbound(state, outbound, true),
        Request::UpsertOutbound { outbound } => routing::save_outbound(state, outbound, false),
        Request::DeleteOutbound { name } => routing::delete_outbound(state, name),
        Request::UpsertScene { scene } => routing::upsert_scene(state, scene),
        Request::DeleteScene { id } => routing::delete_scene(state, id),
        Request::Conns => {
            let mut rows = state.connections_snapshot();
            if scope == ControlScope::Remote {
                for row in &mut rows {
                    row.interface = None;
                }
            }
            to_response(serde_json::to_value(rows))
        }
        Request::ExitSet { outbound } => match state.set_exit_persisted(outbound) {
            Ok(()) => Response::ok(json!({
                "exit": outbound,
                "epoch": state.epoch(),
                "connections": state.connections(),
            })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::SceneToggle { id, enabled } => match state.toggle_scene_persisted(id, *enabled) {
            Ok(outcome) => to_response(serde_json::to_value(outcome)),
            Err(err) => Response::err(err.to_string()),
        },
        Request::NetJoin {
            instance_name,
            network_name,
            virtual_ipv4,
            peers,
            network_secret,
            subnets,
            enable_exit_node,
        } => match JoinRequest::parse(network_name, virtual_ipv4, peers, subnets.as_deref())
            .and_then(|joined| {
                apply_net_join(
                    state,
                    joined,
                    instance_name.as_deref(),
                    network_secret.as_deref(),
                    *enable_exit_node,
                )
            }) {
            Ok(value) => Response::ok(value),
            Err(err) => Response::err(err.to_string()),
        },
        Request::Bench { rounds } => Response::ok(json!({
            "rounds": rounds,
            "accepted": true,
        })),
        // 同步路径只返回缓存快照；真正触发探测走 [`handle_async`]。
        Request::UrlTest {
            nodes: Some(nodes), ..
        } if !nodes.is_empty() => Response::err("node probing requires async dispatch"),
        Request::UrlTest { group, .. } => match state.runtime() {
            Some(runtime) => {
                let names = match group {
                    Some(name) => vec![name.clone()],
                    None => runtime.urltest_names(),
                };
                let mut views = Vec::with_capacity(names.len());
                for name in names {
                    match runtime.urltest_view(&name) {
                        Some(view) => views.push(urltest_json(&view)),
                        None => {
                            return Response::err(format!(
                                "unknown urltest group {name:?}; available: {:?}",
                                runtime.urltest_names()
                            ))
                        }
                    }
                }
                Response::ok(json!({ "triggered": false, "groups": views }))
            }
            None => Response::err("urltest requires a runtime (start znetd with --config)"),
        },
        Request::Reload { config } => match config {
            Some(text) => match crate::config::ZnetConfig::parse(text) {
                Ok(config) => match state.reload_config(&config) {
                    Ok(outcome) => to_response(serde_json::to_value(outcome)),
                    Err(err) => Response::err(err.to_string()),
                },
                Err(err) => Response::err(err.to_string()),
            },
            None => Response::err(
                "reload requires the config text (use znet-cli reload --config <path>)",
            ),
        },
        Request::ExportSnapshot => match state.runtime() {
            Some(runtime) => to_response(serde_json::to_value(
                crate::snapshot::ConfigSnapshot::export(runtime.config()),
            )),
            None => Response::err("snapshot export requires a runtime"),
        },
        Request::ImportSnapshot { snapshot, replace } => {
            let mode = if *replace {
                crate::snapshot::ImportMode::Replace
            } else {
                crate::snapshot::ImportMode::Merge
            };
            match state.update_config(None, |current| {
                *current = snapshot.apply(current, mode)?;
                Ok(())
            }) {
                Ok(outcome) => to_response(serde_json::to_value(outcome)),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::Ping => Response::ok(json!({ "pong": true })),
        Request::SyncGrant {
            peer,
            peer_id,
            session,
            selection,
            confirmed,
        } => sync_response(state.sync_grant(*peer, *peer_id, session, selection, confirmed)),
        Request::SyncRevoke { id } => sync_response(state.sync_revoke(id)),
        Request::SyncPull { .. } => Response::err("sync_direct_connection_required"),
        Request::SyncCatalog => sync_response(state.sync_catalog()),
        Request::SyncExport { selection } => sync_response(state.sync_export(selection)),
        Request::SyncPreview { bundle, choices } => {
            sync_response(state.sync_preview(Some(bundle), choices, None))
        }
        Request::SyncApply { id } => sync_response(state.sync_apply(id)),
        Request::SyncUndo { id } => {
            sync_response(state.sync_preview(None, &Default::default(), Some(id)))
        }
        Request::SyncResult { id } => sync_response(state.sync_result(id)),
        Request::ListInterfaces => match crate::desktop_links::discover() {
            Ok(rows) => Response::ok(json!(rows)),
            Err(e) => Response::err(e.to_string()),
        },
        Request::UpgradeStatus => sync_response(state.upgrade_status()),
        Request::UpgradePrepare { id, mode, version } => {
            sync_response(state.prepare_upgrade(id, mode, version))
        }
        Request::UpgradeFinish { id, cancel } => sync_response(state.finish_upgrade(id, *cancel)),
        Request::RetryRestore => match state.request_restore_retry() {
            Ok(()) => Response::ok(json!({"pending": true})),
            Err(err) => Response::err(err.to_string()),
        },
        Request::PauseTakeover => {
            state.pause_takeover();
            Response::ok(json!({ "enabled": false, "phase": state.phase().as_str() }))
        }
        Request::SetTakeover { enabled } => match state.set_takeover_persisted(*enabled) {
            Ok(phase) => Response::ok(json!({ "enabled": enabled, "phase": phase.as_str() })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::SetOverlay { enabled } => {
            let result = state.update_config(None, |config| {
                config.network.enabled = *enabled;
                Ok(())
            });
            match result {
                Ok(_) => {
                    if let Some(runtime) = state.runtime() {
                        let network = &runtime.config().network;
                        state.set_network_config(
                            network.network_name.clone(),
                            Some(network.virtual_ipv4),
                            network.peers.clone(),
                            network.subnets.iter().map(ToString::to_string).collect(),
                        );
                        if !enabled {
                            state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
                        }
                    }
                    Response::ok(json!({ "enabled": enabled }))
                }
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetSymHolePunching { enabled } => {
            match state.update_config(None, |config| {
                config.network.disable_sym_hole_punching = !enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"disable_sym_hole_punching": !enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetLatencyFirst { enabled } => {
            match state.update_config(None, |config| {
                config.network.latency_first = *enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"latency_first": *enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetKcpProxy { enabled } => {
            match state.update_config(None, |config| {
                config.network.enable_kcp_proxy = *enabled;
                Ok(())
            }) {
                Ok(_) => Response::ok(json!({"enable_kcp_proxy": *enabled})),
                Err(err) => Response::err(err.to_string()),
            }
        }
        Request::SetLogging { enabled } => {
            crate::logging::set_enabled(*enabled);
            if state.runtime().is_some() {
                if let Err(err) = state.update_config(None, |config| {
                    config.daemon.debug_logging = *enabled;
                    Ok(())
                }) {
                    return Response {
                        ok: false,
                        data: Some(
                            json!({"runtime_changed": true, "persisted": false, "enabled": enabled}),
                        ),
                        error: Some(format!(
                            "logging switched at runtime but persistence failed: {err}"
                        )),
                    };
                }
            }
            Response::ok(json!({
                "enabled": crate::logging::is_enabled(),
                "log_path": crate::logging::log_path().map(|p| p.display().to_string()),
            }))
        }
        Request::Logs { limit, clear } => {
            if *clear && !crate::logging::clear() {
                return Response::err("log writer queue full");
            }
            let lines = crate::logging::recent(*limit);
            let (dropped, write_failures) = crate::logging::write_counters();
            Response::ok(json!({
                "enabled": crate::logging::is_enabled(),
                "log_path": crate::logging::log_path().map(|p| p.display().to_string()),
                "lines": lines,
                "dropped": dropped,
                "write_failures": write_failures,
            }))
        }
        Request::Shutdown => {
            state.set_phase(crate::state::Phase::Stopping);
            Response::ok(json!({ "shutdown": true }))
        }
        Request::ResetNetwork => reset_network(state),
        Request::MetricsOverview { series_secs } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let secs = series_secs
                .unwrap_or(60)
                .clamp(1, crate::metrics::DEFAULT_SPEED_RING_LEN);
            let snapshot = state.metrics().overview(now_ts, secs, state.connections());
            to_response(serde_json::to_value(snapshot))
        }
        Request::MetricsBreakdown {
            dim,
            range,
            origin,
            outbound,
            limit,
            sort,
        } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let outbound_filter = outbound.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let origin_filter = crate::metrics::TrafficOrigin::parse_filter(origin.as_deref());
            let active = state.active_dim_counts_filtered(outbound_filter, origin_filter);
            let query = crate::metrics::BreakdownQuery {
                dim: *dim,
                range: *range,
                origin: origin_filter,
                outbound: outbound_filter.map(str::to_owned),
                limit: limit.unwrap_or(50),
                sort: *sort,
            };
            let resp = state.metrics().breakdown(&query, now_ts, &active);
            to_response(serde_json::to_value(resp))
        }
        Request::MetricsHistory {
            scope_type,
            scope_key,
            range,
        } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            let query = crate::metrics::HistoryQuery {
                scope_type: scope_type.clone(),
                scope_key: scope_key.clone().unwrap_or_else(|| "all".to_owned()),
                range: *range,
            };
            let resp = state.metrics().history(&query, now_ts);
            to_response(serde_json::to_value(resp))
        }
        Request::MetricsReset { target, key } => {
            let now_ts = crate::metrics::engine::now_unix_secs();
            match state.metrics().reset(*target, key.as_deref(), now_ts) {
                Ok(report) => to_response(serde_json::to_value(report)),
                Err(err) => Response::err(err),
            }
        }
        Request::MetricsConfigSet {
            enabled,
            record_domains,
            record_processes,
            minutely_retention_hours,
            hourly_retention_days,
            daily_retention_days,
            max_db_size_mb,
        } => {
            let mut next_cfg = state.metrics().config();
            if let Some(v) = enabled {
                next_cfg.enabled = *v;
            }
            if let Some(v) = record_domains {
                next_cfg.record_domains = *v;
            }
            if let Some(v) = record_processes {
                next_cfg.record_processes = *v;
            }
            if let Some(v) = minutely_retention_hours {
                next_cfg.minutely_retention_hours = (*v).clamp(1, 24 * 7);
            }
            if let Some(v) = hourly_retention_days {
                next_cfg.hourly_retention_days = (*v).clamp(1, 365);
            }
            if let Some(v) = daily_retention_days {
                next_cfg.daily_retention_days = (*v).clamp(7, 3650);
            }
            if let Some(v) = max_db_size_mb {
                next_cfg.max_db_size_mb = (*v).clamp(5, 1024);
            }
            state.metrics().update_config(next_cfg.clone());
            if state.runtime().is_some() {
                if let Err(err) = state.update_config(None, |config| {
                    config.metrics = next_cfg.clone();
                    Ok(())
                }) {
                    return Response::err(err.to_string());
                }
            }
            to_response(serde_json::to_value(next_cfg))
        }
        Request::ClosedConns { limit } => {
            let items = state.closed_connections(limit.unwrap_or(200).min(1000));
            to_response(serde_json::to_value(items))
        }
        Request::DiscoverActive => {
            let snapshot = crate::discover::discover_active_targets(state);
            to_response(serde_json::to_value(snapshot))
        }
    }
}

/// 异步处理一条请求：`urlTest` 会真正触发并发探测。
///
/// `server` 用这个入口；其它命令仍然走同步的 [`handle`]，保持既有行为不变。
pub async fn handle_async(state: &DaemonState, request: &Request) -> Response {
    handle_async_scoped(state, request, ControlScope::Local).await
}
async fn handle_async_scoped(
    state: &DaemonState,
    request: &Request,
    scope: ControlScope,
) -> Response {
    if matches!(request, Request::MeshPeerCenter) {
        if scope != ControlScope::Local {
            return Response::err("remote_denied");
        }
        return match state.mesh_peer_center().await {
            Ok(data) => Response::ok(data),
            Err(NetError::Unsupported(_)) => Response::err("mesh_unsupported"),
            Err(NetError::Timeout(_)) => Response::err("mesh_timeout"),
            // No subprocess stderr, command arguments or source JSON on the wire.
            Err(_) => Response::err("mesh_query_failed"),
        };
    }
    if let Request::RemoteControlExchange { .. } = request {
        return remote::exchange(state, request).await;
    }
    if matches!(request, Request::NetSpeedtest { .. }) {
        return handle_speedtest(state, request).await;
    }
    if matches!(
        request,
        Request::SubscriptionRefresh { .. } | Request::SubscriptionUpsert { refresh: true, .. }
    ) {
        return crate::subscriptions::refresh_scoped(state, request, scope).await;
    }
    if let Request::PeerExitsDiscover { peer } = request {
        if !state.status().overlay_running {
            return Response::ok(json!({"peer":peer,"exits":[]}));
        }
        let Some(transport) = state.overlay_transport() else {
            return Response::err("overlay transport unavailable");
        };
        let session = state.sync_session();
        let Some(owner) = state.unique_sync_peer(*peer) else {
            return Response::err("设备地址不可用或存在冲突");
        };
        let catalog = match crate::exit_server::discover_peer_exits(
            transport.as_ref(),
            *peer,
            std::time::Duration::from_secs(5),
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return Response::err(format!("peer discovery failed: {e}")),
        };
        if session != state.sync_session() || state.unique_sync_peer(*peer) != Some(owner) {
            return Response::err("组网设备已变化，请刷新");
        }
        if scope == ControlScope::Local {
            state.remember_sync_exits(*peer, owner, session, &catalog.exits);
        }
        let mut data = json!({"peer":peer,"exits":catalog.exits});
        if let Some(port) = catalog.remote_control_port {
            data["remote_control_port"] = json!(port)
        }
        return Response::ok(data);
    }
    if let Request::UrlTest { group, nodes } = request {
        let Some(runtime) = state.runtime() else {
            return Response::err("urltest requires a runtime (start znetd with --config)");
        };
        return match runtime
            .run_urltest_selected(group.as_deref(), nodes.as_deref())
            .await
        {
            Ok(views) => Response::ok(json!({
                "triggered": true,
                "groups": views.iter().map(urltest_json).collect::<Vec<_>>(),
            })),
            Err(err) => Response::err(err.to_string()),
        };
    }
    handle_scoped(state, request, scope)
}

/// 供 `server` 入口使用：异步命令直接执行，同步命令（含可能持锁写盘/编译规则的配置变更）
/// 统一调度到 `tokio::task::spawn_blocking`，避免阻塞 Tokio 异步 worker 线程。
pub async fn handle_async_shared(state: std::sync::Arc<DaemonState>, request: Request) -> Response {
    handle_with_audit(state, request, |line| crate::logging::audit("audit", line)).await
}

pub(super) async fn handle_with_audit(
    state: std::sync::Arc<DaemonState>,
    request: Request,
    write_audit: impl FnOnce(String),
) -> Response {
    audited(state, request, ControlScope::Local, write_audit).await
}
pub(crate) async fn scoped(
    state: std::sync::Arc<DaemonState>,
    mut request: Request,
    scope: ControlScope,
) -> Response {
    if scope == ControlScope::Local {
        return handle_async_shared(state, request).await;
    }
    let update = matches!(
        request,
        Request::UpdateStatus
            | Request::UpdateCheck
            | Request::UpdateDownload { .. }
            | Request::UpdateCancel
    );
    if let Request::UpdateDownload { platform } = &mut request {
        *platform = None
    }
    if let Request::SubscriptionImportText { import_rules, .. } = &mut request {
        *import_rules = Some(false)
    }
    let mut result = audited(state.clone(), request, scope, |line| {
        crate::logging::audit("remote", line)
    })
    .await;
    if update && result.ok {
        return Response::ok(state.remote_update_status());
    }
    if let Some(serde_json::Value::Object(map)) = &mut result.data {
        map.remove("log_path");
    }
    result
}
async fn audited(
    state: std::sync::Arc<DaemonState>,
    request: Request,
    scope: ControlScope,
    write_audit: impl FnOnce(String),
) -> Response {
    let Some((cmd, parameter)) = audit_request(&request) else {
        return dispatch_shared(state, request, scope).await;
    };
    let start = std::time::Instant::now();
    let response = dispatch_shared(state, request, scope).await;
    let mut event = json!({
        "cmd": cmd,
        "result": if response.ok { "ok" } else { "err" },
        "elapsed_ms": start.elapsed().as_millis() as u64,
    });
    if let Some((name, value)) = parameter {
        event[name] = json!(value);
    }
    if !response.ok {
        let persisted_logging_failed = cmd == "set-logging"
            && response
                .data
                .as_ref()
                .is_some_and(|data| data["runtime_changed"] == true);
        event["error_code"] = json!(if persisted_logging_failed {
            "runtime_changed_persist_failed"
        } else {
            "command_failed"
        });
    }
    write_audit(event.to_string());
    response
}

async fn dispatch_shared(
    state: std::sync::Arc<DaemonState>,
    request: Request,
    scope: ControlScope,
) -> Response {
    if matches!(
        request,
        Request::UpdateCheck
            | Request::ClientUpdateDownload { .. }
            | Request::UpdateDownload { .. }
    ) {
        let config = update_config(&state);
        if !config.enabled {
            return Response::err("updates disabled");
        }
        if let Request::UpdateDownload {
            platform: Some(ref key),
        }
        | Request::ClientUpdateDownload {
            platform: Some(ref key),
            ..
        } = request
        {
            if znet_updater::manifest::platform(
                std::env::consts::OS,
                std::env::consts::ARCH,
                key.ends_with("installer"),
            )
            .ok()
                != Some(key.as_str())
            {
                return Response::err("unsupported platform");
            }
        }
        let result = match request {
            Request::UpdateCheck => state.updater.start_check(config),
            Request::UpdateDownload { platform } => state.updater.start_download(platform),
            Request::ClientUpdateDownload { version, platform } if scope == ControlScope::Local => {
                state.updater.start_client_download(platform, version)
            }
            Request::ClientUpdateDownload { .. } => return Response::err("remote_denied"),
            _ => unreachable!(),
        };
        return match result {
            Ok(()) => update_response(&state),
            Err(e) => Response::err(e),
        };
    }
    if matches!(request, Request::ResetNetwork) {
        return reset_network_async(state).await;
    }

    if matches!(request, Request::NetSpeedtest { .. }) {
        return dispatch_speedtest(state, request).await;
    }

    let is_async_cmd = matches!(
        request,
        Request::RemoteControlExchange { .. }
            | Request::MeshPeerCenter
            | Request::SubscriptionRefresh { .. }
            | Request::SubscriptionUpsert { refresh: true, .. }
            | Request::PeerExitsDiscover { .. }
            | Request::UrlTest { .. }
    );
    if is_async_cmd {
        return handle_async_scoped(&state, &request, scope).await;
    }
    tokio::task::spawn_blocking(move || handle_scoped(&state, &request, scope))
        .await
        .unwrap_or_else(|err| Response::err(format!("control command task failed: {err}")))
}

fn sync_response(value: znet_core::NetResult<serde_json::Value>) -> Response {
    match value {
        Ok(value) => Response::ok(value),
        Err(e) => Response::err(e.to_string()),
    }
}

type AuditParameter = (&'static str, bool);

fn audit_request(request: &Request) -> Option<(&'static str, Option<AuditParameter>)> {
    match request {
        Request::RemoteControlInit { .. } => Some(("remote-control-init", None)),
        Request::RemoteControlSet { .. } => Some(("remote-control-set", None)),
        Request::RemoteControlExchange { .. } => Some(("remote-control-exchange", None)),
        Request::UpdateApply => Some(("update-apply", None)),
        Request::UpdateCheck | Request::UpdateStatus => None,
        Request::ClientUpdateDownload { .. } | Request::UpdateDownload { .. } => {
            Some(("update-download", None))
        }
        Request::UpdateCancel => Some(("update-cancel", None)),
        Request::UpdateIgnore { .. } => Some(("update-ignore", None)),
        Request::UpdateConfigSet { .. } => Some(("update-config-set", None)),
        Request::ExitSet { .. } => Some(("exit-set", None)),
        Request::UpsertSceneGroup { .. } => Some(("upsert-scene-group", None)),
        Request::DeleteSceneGroup { .. } => Some(("delete-scene-group", None)),
        Request::UpsertScene { .. } => Some(("upsert-scene", None)),
        Request::DeleteScene { .. } => Some(("delete-scene", None)),
        Request::AddFakeIpFilter { .. } => Some(("add-fake-ip-filter", None)),
        Request::CreateOutbound { .. } => Some(("create-outbound", None)),
        Request::UpsertOutbound { .. } => Some(("upsert-outbound", None)),
        Request::DeleteOutbound { .. } => Some(("delete-outbound", None)),
        Request::SharingAclSet { keep_password, .. } => {
            Some(("sharing-acl-set", Some(("keep_password", *keep_password))))
        }
        Request::SharedExitUpsert { .. } => Some(("shared-exit-upsert", None)),
        Request::SharedExitDelete { .. } => Some(("shared-exit-delete", None)),
        Request::NetJoin {
            enable_exit_node, ..
        } => Some((
            "net-join",
            enable_exit_node.map(|value| ("enable_exit_node", value)),
        )),
        Request::Reload { .. } => Some(("reload", None)),
        Request::ImportSnapshot { replace, .. } => {
            Some(("import-snapshot", Some(("replace", *replace))))
        }
        Request::ResetNetwork => Some(("reset-network", None)),
        Request::Shutdown => Some(("shutdown", None)),
        Request::SyncGrant { .. } => Some(("sync-grant", None)),
        Request::SyncRevoke { .. } => Some(("sync-revoke", None)),
        Request::SyncPull { .. } => None,
        Request::SyncApply { .. } => Some(("sync-apply", None)),
        Request::SyncUndo { .. } => Some(("sync-undo", None)),
        Request::SyncCatalog
        | Request::SyncExport { .. }
        | Request::SyncPreview { .. }
        | Request::SyncResult { .. } => None,
        Request::ListInterfaces => None,
        Request::UpgradeStatus => None,
        Request::UpgradePrepare { .. } => Some(("upgrade-prepare", None)),
        Request::UpgradeFinish { .. } => Some(("upgrade-finish", None)),
        Request::RetryRestore => Some(("retry-restore", None)),
        Request::PauseTakeover => Some(("pause-takeover", None)),
        Request::MetricsReset { .. } => Some(("metrics-reset", None)),
        Request::SubscriptionUpsert { refresh, .. } => {
            Some(("subscription-upsert", Some(("refresh", *refresh))))
        }
        Request::SubscriptionDelete { .. } => Some(("subscription-delete", None)),
        Request::SubscriptionRefresh { .. } => Some(("subscription-refresh", None)),
        Request::SubscriptionSelect { .. } => Some(("subscription-select", None)),
        Request::SubscriptionImportText { .. } => Some(("subscription-import-text", None)),
        Request::SetTakeover { enabled, .. } => Some(("set-takeover", Some(("enabled", *enabled)))),
        Request::SetOverlay { enabled, .. } => Some(("set-overlay", Some(("enabled", *enabled)))),
        Request::SetLogging { enabled, .. } => Some(("set-logging", Some(("enabled", *enabled)))),
        Request::SetSymHolePunching { enabled, .. } => {
            Some(("set-sym-hole-punching", Some(("enabled", *enabled))))
        }
        Request::SetLatencyFirst { enabled, .. } => {
            Some(("set-latency-first", Some(("enabled", *enabled))))
        }
        Request::SetKcpProxy { enabled, .. } => {
            Some(("set-kcp-proxy", Some(("enabled", *enabled))))
        }
        Request::SubscriptionSetImportRules { enabled, .. } => {
            Some(("subscription-set-import-rules", Some(("enabled", *enabled))))
        }
        Request::SceneToggle { enabled, .. } => {
            Some(("scene-toggle", enabled.map(|value| ("enabled", value))))
        }
        Request::SceneGroupToggle { enabled, .. } => Some((
            "scene-group-toggle",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::SceneGroupSubToggle { enabled, .. } => Some((
            "scene-group-sub-toggle",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::SceneGroupSubUpdate { enabled, .. } => Some((
            "scene-group-sub-update",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::MetricsConfigSet { enabled, .. } => Some((
            "metrics-config-set",
            enabled.map(|value| ("enabled", value)),
        )),
        Request::Logs { clear: true, .. } => Some(("logs-clear", Some(("clear", true)))),
        Request::Status
        | Request::MeshPeerCenter
        | Request::Diagnostics { .. }
        | Request::NetRoutes
        | Request::NetSpeedtest { .. }
        | Request::SceneList
        | Request::SceneGroupList { .. }
        | Request::OutboundList
        | Request::Conns
        | Request::ClosedConns { .. }
        | Request::PeerExitsDiscover { .. }
        | Request::Bench { .. }
        | Request::UrlTest { .. }
        | Request::ExportSnapshot
        | Request::Ping
        | Request::MetricsOverview { .. }
        | Request::MetricsBreakdown { .. }
        | Request::MetricsHistory { .. }
        | Request::DiscoverActive
        | Request::SubscriptionList
        | Request::Logs { clear: false, .. } => None,
    }
}
