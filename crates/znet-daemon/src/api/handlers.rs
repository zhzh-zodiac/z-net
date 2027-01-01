//! 测速、更新和控制面响应视图。

use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use serde::Serialize;
use serde_json::{json, Value};
use znet_core::{NetResult, DEFAULT_SPEEDTEST_PORT};

use super::{Request, Response, SPEEDTEST_DURATION_ERROR, SPEEDTEST_STREAMS_ERROR};
use crate::speedtest::{self, SpeedtestMode, SpeedtestOptions, SpeedtestReport, TopologySnapshot};
use crate::state::{DaemonState, StatusReport};

pub(super) fn to_response(result: serde_json::Result<Value>) -> Response {
    match result {
        Ok(value) => Response::ok(value),
        Err(err) => Response::err(format!("serialize error: {err}")),
    }
}

pub(super) fn mutation_response(result: NetResult<crate::state::ReloadOutcome>) -> Response {
    match result {
        Ok(outcome) => to_response(serde_json::to_value(outcome)),
        Err(err) => Response::err(err.to_string()),
    }
}

pub(super) fn urltest_json(view: &crate::runtime::UrlTestView) -> Value {
    json!({
        "name": view.name,
        "fastest": view.fastest,
        "tested_at_millis": view.tested_at_millis,
        "nodes": view.nodes.iter().map(|node| json!({
            "name": node.name,
            "tested_at_millis": node.tested_at_millis,
            "latency_ms": node.latency_ms,
            "available": node.available,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Serialize)]
struct SpeedtestResponse {
    target_vip: IpAddr,
    hostname: Option<String>,
    mode: SpeedtestMode,
    duration_secs: u8,
    streams: u8,
    #[serde(flatten)]
    report: SpeedtestReport,
}

pub(super) fn speedtest_target<'a>(
    status: &'a StatusReport,
    target: &str,
) -> Result<(IpAddr, Option<&'a znet_overlay::PeerInfo>), &'static str> {
    let (vip, peer) = if let Ok(vip) = target.parse::<IpAddr>() {
        (vip, status.peers.iter().find(|peer| peer.vip == Some(vip)))
    } else {
        let mut matches = status
            .peers
            .iter()
            .filter(|peer| peer.hostname.eq_ignore_ascii_case(target));
        let peer = matches.next().ok_or("未找到在线节点")?;
        if matches.next().is_some() {
            return Err("找到多个同名节点，请传入具体虚拟 IP");
        }
        (peer.vip.ok_or("在线节点没有虚拟 IP")?, Some(peer))
    };
    let local = status.virtual_ipv4.as_deref().and_then(|value| {
        value
            .parse::<IpNet>()
            .ok()
            .map(|net| net.addr())
            .or_else(|| value.parse().ok())
    });
    if local == Some(vip) {
        return Err("不能对本机执行测速");
    }
    if status.peers.iter().filter(|p| p.vip == Some(vip)).count() > 1 {
        return Err("多台设备使用相同虚拟 IP，无法确认测速目标");
    }
    Ok((vip, peer))
}

pub async fn dispatch_speedtest(state: Arc<DaemonState>, request: Request) -> Response {
    handle_speedtest(&state, &request).await
}

pub(super) async fn handle_speedtest(state: &DaemonState, request: &Request) -> Response {
    let Request::NetSpeedtest {
        target,
        duration_secs,
        streams,
        mode,
    } = request
    else {
        return Response::err("需要 net-speedtest 请求");
    };
    let Ok(_permit) = state.speedtest_lock().try_acquire_owned() else {
        return Response::err("本机已有测速正在进行中，请稍候");
    };
    let target = target.trim();
    if target.is_empty() {
        return Response::err("测速目标不能为空，请传入虚拟 IP 或节点名");
    }
    if !(1..=15).contains(duration_secs) {
        return Response::err(SPEEDTEST_DURATION_ERROR);
    }
    if !(1..=8).contains(streams) {
        return Response::err(SPEEDTEST_STREAMS_ERROR);
    }

    // The public mesh token is absent without a peer-center provider. The
    // internal session still changes even when a restarted instance reuses
    // the same peer ID, name and address.
    let session = state.overlay_session();
    let status = state.status();
    let (target_vip, peer) = match speedtest_target(&status, target) {
        Ok(target) => target,
        Err(err) => return Response::err(err),
    };
    if !status.overlay_running {
        return Response::err("组网尚未启动，无法测速");
    }
    let Some(transport) = state.overlay_transport() else {
        return Response::err("组网传输尚未就绪，无法测速");
    };
    if !status.overlay_snapshot_fresh || session != state.overlay_session() {
        return Response::err("组网设备信息已过期，请刷新");
    }
    let topology_snapshot = peer.map_or_else(TopologySnapshot::default, |peer| TopologySnapshot {
        route_cost: match peer.mesh_route {
            znet_overlay::MeshRoute::Direct => Some("p2p".into()),
            znet_overlay::MeshRoute::Relay(_) => Some("relay".into()),
            znet_overlay::MeshRoute::Unknown => None,
        },
        next_hop: match peer.mesh_route {
            znet_overlay::MeshRoute::Relay(Some(id)) => Some(id.to_string()),
            _ => None,
        },
        tunnel_proto: peer.tunnel_proto.clone(),
    });
    let options = SpeedtestOptions {
        mode: *mode,
        duration_secs: *duration_secs,
        streams: *streams,
    };
    // run_speedtest applies deadline_for to the complete network operation.
    match speedtest::run_speedtest(
        transport.as_ref(),
        target_vip,
        DEFAULT_SPEEDTEST_PORT,
        options,
    )
    .await
    {
        Ok(mut report) => {
            if status.mesh_session != state.status().mesh_session
                || !state.remote_snapshot_valid()
                || peer.is_some_and(|p| state.unique_sync_peer(target_vip) != Some(p.peer_id))
                || session != state.overlay_session()
            {
                return Response::err("测速期间组网设备已变化，请刷新");
            }
            report.topology_snapshot = topology_snapshot;
            to_response(serde_json::to_value(SpeedtestResponse {
                target_vip,
                hostname: peer.map(|peer| peer.hostname.clone()),
                mode: *mode,
                duration_secs: *duration_secs,
                streams: *streams,
                report,
            }))
        }
        Err(err) => Response::err(err),
    }
}

pub(super) fn update_config(state: &DaemonState) -> znet_updater::UpdateConfig {
    // Both update-status and update-check use the stable feed while the
    // client channel picker is hidden. Do not rewrite the user's config on read.
    let Some(runtime) = state.runtime() else {
        return Default::default();
    };
    let saved = &runtime.config().update;
    znet_updater::UpdateConfig {
        enabled: saved.enabled,
        auto_check: saved.auto_check,
        check_interval_hours: saved.check_interval_hours,
        ignored_version: saved.ignored_version.clone(),
        ..Default::default()
    }
}

pub(super) fn update_response(state: &DaemonState) -> Response {
    let mut data = serde_json::to_value(state.updater.snapshot()).unwrap_or_default();
    data["config"] = json!(update_config(state));
    Response::ok(data)
}
