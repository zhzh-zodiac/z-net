//! 组网参数校验、配置落盘和网络重置。

use ipnet::IpNet;
use serde_json::{json, Value};
use znet_core::{NetError, NetResult};
use znet_overlay::{EasyTierConfig, PeerUri};

use super::Response;
use crate::state::DaemonState;

/// `net join` 的已校验参数。
pub(super) struct JoinRequest {
    network_name: String,
    virtual_ipv4: IpNet,
    peers: Vec<String>,
    subnets: Option<Vec<IpNet>>,
}

impl JoinRequest {
    pub(super) fn parse(
        network_name: &str,
        virtual_ipv4: &str,
        peers: &[String],
        subnets: Option<&[String]>,
    ) -> NetResult<Self> {
        if network_name.trim().is_empty() {
            return Err(NetError::Config("network_name must not be empty".into()));
        }
        if virtual_ipv4.trim().is_empty() {
            return Err(NetError::Config(
                "virtual_ipv4 is required (e.g. 10.144.0.3/24)".into(),
            ));
        }
        let virtual_ipv4: IpNet = virtual_ipv4
            .parse()
            .map_err(|_| NetError::Config(format!("bad virtual_ipv4: {virtual_ipv4:?}")))?;

        // 先解析对端，再构造配置：错误信息会更精确。
        let mut parsed = Vec::with_capacity(peers.len());
        for peer in peers {
            parsed.push(PeerUri::parse(peer)?.to_uri());
        }
        let subnets = subnets
            .map(|list| {
                list.iter()
                    .map(|subnet| znet_overlay::parse_cidr(subnet))
                    .collect::<NetResult<Vec<IpNet>>>()
            })
            .transpose()?;

        EasyTierConfig::new("znet-node", network_name, virtual_ipv4).validate()?;
        Ok(Self {
            network_name: network_name.to_owned(),
            virtual_ipv4,
            peers: parsed,
            subnets,
        })
    }
}

/// `net join`：校验 -> 写运行期配置（原子落盘）-> 推进 overlay 世代。
///
/// 落盘走 [`DaemonState::update_config`]，与 `upsert-outbound` / `upsert-scene`
/// 同一条路径（先校验、再重建、最后 `save_atomic`），因此命令返回 `ok` 时
/// `znet.toml` 里已经是新组网配置。
pub(super) fn apply_net_join(
    state: &DaemonState,
    joined: JoinRequest,
    instance_name: Option<&str>,
    network_secret: Option<&str>,
    enable_exit_node: Option<bool>,
) -> NetResult<Value> {
    let instance = instance_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if let Some(name) = &instance {
        EasyTierConfig::new(name.as_str(), &joined.network_name, joined.virtual_ipv4).validate()?;
    }
    // 同一张组网内校验虚拟 IP 是否已被其他在线对端占用，防止 VIP 冲突导致路由抢占和反复掉线；
    // 放行与本机同名的刚重启旧会话残留。
    let snapshot = state.status();
    if snapshot.network_name.as_deref() == Some(joined.network_name.as_str()) {
        let target_ip = joined.virtual_ipv4.addr();
        let effective_instance = instance
            .as_deref()
            .or(snapshot.instance_name.as_deref())
            .unwrap_or("");
        if let Some(conflict) = snapshot.peers.iter().find(|peer| {
            peer.vip.is_some_and(|vip| vip == target_ip)
                && (effective_instance.is_empty()
                    || !peer.hostname.eq_ignore_ascii_case(effective_instance))
        }) {
            return Err(NetError::Config(format!(
                "virtual IP {target_ip} conflicts with online peer {:?}; please choose a unique virtual IP",
                conflict.hostname
            )));
        }
    }
    let secret = network_secret
        .map(str::trim)
        .filter(|secret| !secret.is_empty())
        .map(str::to_owned);

    if state.runtime().is_some() {
        state.update_config(None, |config| {
            if let Some(name) = &instance {
                config.network.instance_name = name.clone();
            }
            config.network.network_name = joined.network_name.clone();
            config.network.virtual_ipv4 = joined.virtual_ipv4;
            config.network.peers = joined.peers.clone();
            // 只有明确给出非空密钥时才覆盖：UI 里「留空 = 不改变」是常见预期，
            // 静默把密钥清掉会让组网里的其它节点全部掉线。
            if let Some(secret) = &secret {
                config.network.network_secret = secret.clone();
            }
            if let Some(subnets) = &joined.subnets {
                config.network.subnets = subnets.clone();
            }
            if let Some(enabled) = enable_exit_node {
                config.network.enable_exit_node = enabled;
            }
            Ok(())
        })?;
    } else if let Some(name) = &instance {
        state.set_instance_name(name.clone());
    }

    let instance_view = state.instance_name();
    let subnets_view: Vec<String> = joined
        .subnets
        .clone()
        .or_else(|| {
            state
                .runtime()
                .map(|runtime| runtime.config().network.subnets.clone())
        })
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();

    // 内存状态 + overlay 世代：后台 supervisor 看到世代变化就热重启 EasyTier。
    state.set_network_config(
        joined.network_name.clone(),
        Some(joined.virtual_ipv4),
        joined.peers.clone(),
        subnets_view.clone(),
    );

    Ok(json!({
        "instance_name": instance_view,
        "network_name": joined.network_name,
        "virtual_ipv4": joined.virtual_ipv4.to_string(),
        "peers": joined.peers,
        "subnets": subnets_view,
        "enable_exit_node": state.runtime().is_some_and(|runtime| runtime.config().network.enable_exit_node),
        "applied": true,
        // 桌面端双 TUN 架构：EasyTier 以完整原生 TUN 运行，且本次变更已在运行期生效。
        "no_tun": false,
        "restart_required": false,
    }))
}

fn disable_takeover_and_overlay(state: &DaemonState) -> Result<(), String> {
    state.set_takeover_desired(false);
    state.set_takeover_error(None);
    state.abort_upgrade_for_reset().map_err(|e| e.to_string())?;
    if state.runtime().is_some() {
        if state.rollback_pending() {
            state
                .reset_during_rollback()
                .map_err(|err| err.to_string())?;
        } else {
            state
                .update_config(None, |config| {
                    config.daemon.auto_takeover = false;
                    config.network.enabled = false;
                    Ok(())
                })
                .map_err(|err| err.to_string())?;
        }
        if let Some(runtime) = state.runtime() {
            let network = &runtime.config().network;
            state.set_network_config(
                network.network_name.clone(),
                Some(network.virtual_ipv4),
                network.peers.clone(),
                network.subnets.iter().map(ToString::to_string).collect(),
            );
            state.update_overlay(Vec::new(), Some(network.virtual_ipv4));
        }
    }
    state.set_overlay_status(false, None);
    state.registry().converge_all();
    Ok(())
}

type ResetReport = znet_platform::NetworkResetReport;

fn run_network_reset(state: &DaemonState) -> Result<ResetReport, String> {
    if state.restore_error().is_some() {
        let restored = crate::state::retry_pending_restore(&state.pending_restore);
        state.set_restore_error(restored.as_ref().err().cloned());
        restored?;
    }
    state
        .run_network_reset()
        .ok_or_else(|| "system reset unavailable".into())
}

fn reset_network_response(state: &DaemonState, report: Result<ResetReport, String>) -> Response {
    let (report, executed) = match report {
        Ok(report) => {
            let executed = !report.executed.is_empty();
            (report, executed)
        }
        Err(error) => (
            ResetReport {
                warnings: vec![error],
                ..ResetReport::default()
            },
            false,
        ),
    };
    let outcome = if report.warnings.is_empty() && report.succeeded > 0 {
        "success"
    } else if report.succeeded > 0 {
        "partial"
    } else {
        "failed"
    };
    let status = state.status();
    Response {
        ok: outcome == "success",
        data: Some(json!({
            "outcome": outcome,
            "takeover_disabled": !state.takeover_desired() && !status.takeover
                && !matches!(status.phase, crate::state::Phase::Starting | crate::state::Phase::Restoring | crate::state::Phase::RestoreFailed),
            "overlay_disabled": !status.overlay_enabled,
            "system_reset_executed": executed,
            "phase": status.phase.as_str(),
            "executed": report.executed,
            "succeeded": report.succeeded,
            "warnings": report.warnings,
        })),
        error: (outcome != "success").then(|| {
            if report.warnings.is_empty() {
                "no system reset commands succeeded".into()
            } else {
                report.warnings.join("; ")
            }
        }),
    }
}

pub(super) fn reset_network(state: &DaemonState) -> Response {
    let Ok(_guard) = state.takeover_lifecycle.try_lock() else {
        return reset_network_response(state, Err("takeover transition is in progress".into()));
    };
    let Some(_reset) = state.begin_reset() else {
        return reset_network_response(state, Err("network reset is already in progress".into()));
    };
    let report = disable_takeover_and_overlay(state).and_then(|()| run_network_reset(state));
    reset_network_response(state, report)
}

pub(super) async fn reset_network_async(state: std::sync::Arc<DaemonState>) -> Response {
    let Some(_reset) = state.begin_reset() else {
        return reset_network_response(&state, Err("network reset is already in progress".into()));
    };
    state.set_takeover_desired(false);
    let lifecycle = std::sync::Arc::clone(&state.takeover_lifecycle);
    let guard = match tokio::time::timeout(
        std::time::Duration::from_secs(45),
        lifecycle.lock_owned(),
    )
    .await
    {
        Ok(guard) => guard,
        Err(_) => {
            return reset_network_response(
                &state,
                Err("timed out waiting for takeover restoration".into()),
            )
        }
    };
    let reset_state = std::sync::Arc::clone(&state);
    let report = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        disable_takeover_and_overlay(&reset_state)?;
        run_network_reset(&reset_state)
    })
    .await
    .unwrap_or_else(|err| Err(format!("network reset task failed: {err}")));
    reset_network_response(&state, report)
}
