//! 本地控制 API（UDS 上的 JSON Lines 协议）。
//!
//! `znet-cli` 与桌面 UI 都通过这份协议驱动 daemon（`ARCHITECTURE.md` §4 的
//! 本地控制 API）。选 JSON Lines 而不是二进制：调试时可以直接 `nc -U` 手打，
//! 出问题时先用 `znet-cli status` 读一眼比翻日志快。
//!
//! 语义约定：
//!
//! - **请求可枚举**：[`Request`] 是完整命令集，未知 `cmd` 反序列化即失败；
//! - **错误不抛出**：处理失败返回 `ok=false` + `error`，连接继续可用；
//! - **`net join` 需要重启**：配置变更涉及 EasyTier 实例重建，因此响应里带
//!   `restart_required`，不假装已经生效。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use znet_core::{NetError, NetResult};
use znet_overlay::{EasyTierConfig, PeerUri};

use crate::state::DaemonState;

/// `bench` 的默认轮数。
pub const DEFAULT_BENCH_ROUNDS: u32 = 10;

fn default_rounds() -> u32 {
    DEFAULT_BENCH_ROUNDS
}

/// 控制请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    /// 状态总览。
    Status,
    /// 覆盖网路由清单。
    NetRoutes,
    /// 场景规则组清单（含开关状态与目标线路）。
    SceneList,
    /// 活跃连接清单（含命中场景 / 线路）。
    Conns,
    /// 加入组网（写配置；生效需要重启实例）。
    NetJoin {
        network_name: String,
        #[serde(default)]
        virtual_ipv4: String,
        #[serde(default)]
        peers: Vec<String>,
    },
    /// 设置默认出口。
    ExitSet { outbound: String },
    /// 场景开关；`enabled` 缺省表示翻转。
    ///
    /// `id` 同时接受场景 ID 与展示名（线上格式也接受 `name` 字段）。
    SceneToggle {
        #[serde(alias = "name")]
        id: String,
        /// `None` 表示翻转——线上格式里直接省略该字段。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
    /// 控制面往返压测（CLI 侧测 RTT）。
    Bench {
        #[serde(default = "default_rounds")]
        rounds: u32,
    },
    /// 存活探测。
    Ping,
    /// URLTest：触发（可选单个组）并返回测速快照。
    UrlTest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<String>,
    },
    /// 热重载配置；`config` 是完整 TOML 文本（CLI 读取文件后发送）。
    Reload {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<String>,
    },
    /// Export portable configuration.
    ExportSnapshot,
    /// Import portable configuration and hot reload.
    ImportSnapshot {
        snapshot: crate::snapshot::ConfigSnapshot,
        #[serde(default)]
        replace: bool,
    },
    /// 请求退出（daemon 进入 `Stopping` 并还原系统状态）。
    Shutdown,
}

/// 控制响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    /// 成功响应。
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// 失败响应。
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }

    /// 是否成功。
    pub fn is_ok(&self) -> bool {
        self.ok
    }
}

/// 处理一条请求。
///
/// 永不 panic：所有失败都转成 `ok=false` 的响应，因为 daemon 不能因为一条
/// 畸形命令就崩掉整条隧道。
pub fn handle(state: &DaemonState, request: &Request) -> Response {
    match request {
        Request::Status => to_response(serde_json::to_value(state.status())),
        Request::NetRoutes => to_response(serde_json::to_value(state.route_entries())),
        Request::SceneList => to_response(serde_json::to_value(state.scenes())),
        Request::Conns => to_response(serde_json::to_value(state.connections_snapshot())),
        Request::ExitSet { outbound } => match state.set_exit(outbound) {
            Ok(()) => Response::ok(json!({
                "exit": outbound,
                "epoch": state.epoch(),
                "connections": state.connections(),
            })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::SceneToggle { id, enabled } => match state.toggle_scene(id, *enabled) {
            Ok(outcome) => to_response(serde_json::to_value(outcome)),
            Err(err) => Response::err(err.to_string()),
        },
        Request::NetJoin {
            network_name,
            virtual_ipv4,
            peers,
        } => match validate_join(network_name, virtual_ipv4, peers) {
            Ok((config, parsed_peers)) => Response::ok(json!({
                "network_name": config.network_name,
                "virtual_ipv4": config.ipv4.to_string(),
                "no_tun": config.no_tun,
                "peers": parsed_peers,
                // 配置已接受，但实例需要重建才能生效——如实告知而不是假装已连通。
                "restart_required": true,
            })),
            Err(err) => Response::err(err.to_string()),
        },
        Request::Bench { rounds } => Response::ok(json!({
            "rounds": rounds,
            "accepted": true,
        })),
        // 同步路径只返回缓存快照；真正触发探测走 [`handle_async`]。
        Request::UrlTest { group } => match state.runtime() {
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
        Request::ImportSnapshot { snapshot, replace } => match state.runtime() {
            Some(runtime) => {
                let mode = if *replace {
                    crate::snapshot::ImportMode::Replace
                } else {
                    crate::snapshot::ImportMode::Merge
                };
                match snapshot
                    .apply(runtime.config(), mode)
                    .and_then(|config| state.reload_config(&config))
                {
                    Ok(outcome) => to_response(serde_json::to_value(outcome)),
                    Err(err) => Response::err(err.to_string()),
                }
            }
            None => Response::err("snapshot import requires a runtime"),
        },
        Request::Ping => Response::ok(json!({ "pong": true })),
        Request::Shutdown => {
            state.set_phase(crate::state::Phase::Stopping);
            Response::ok(json!({ "shutdown": true }))
        }
    }
}

/// 异步处理一条请求：`urlTest` 会真正触发并发探测。
///
/// `server` 用这个入口；其它命令仍然走同步的 [`handle`]，保持既有行为不变。
pub async fn handle_async(state: &DaemonState, request: &Request) -> Response {
    if let Request::UrlTest { group } = request {
        let Some(runtime) = state.runtime() else {
            return Response::err("urltest requires a runtime (start znetd with --config)");
        };
        return match runtime.run_urltest(group.as_deref()).await {
            Ok(views) => Response::ok(json!({
                "triggered": true,
                "groups": views.iter().map(urltest_json).collect::<Vec<_>>(),
            })),
            Err(err) => Response::err(err.to_string()),
        };
    }
    handle(state, request)
}

fn urltest_json(view: &crate::runtime::UrlTestView) -> Value {
    json!({
        "name": view.name,
        "fastest": view.fastest,
        "tested_at_millis": view.tested_at_millis,
        "nodes": view.nodes.iter().map(|node| json!({
            "name": node.name,
            "latency_ms": node.latency_ms,
            "available": node.available,
        })).collect::<Vec<_>>(),
    })
}

/// 校验 `net join` 参数，产出（不落盘的）EasyTier 配置。
fn validate_join(
    network_name: &str,
    virtual_ipv4: &str,
    peers: &[String],
) -> NetResult<(EasyTierConfig, Vec<String>)> {
    if network_name.trim().is_empty() {
        return Err(NetError::Config("network_name must not be empty".into()));
    }
    if virtual_ipv4.trim().is_empty() {
        return Err(NetError::Config(
            "virtual_ipv4 is required (e.g. 10.144.0.3/24)".into(),
        ));
    }
    let ipv4 = virtual_ipv4
        .parse()
        .map_err(|_| NetError::Config(format!("bad virtual_ipv4: {virtual_ipv4:?}")))?;

    // 先解析对端，再构造配置：错误信息会更精确。
    let mut parsed = Vec::with_capacity(peers.len());
    for peer in peers {
        parsed.push(PeerUri::parse(peer)?.to_uri());
    }

    let config = EasyTierConfig::new("znet-node", network_name, ipv4);
    config.validate()?;
    Ok((config, parsed))
}

fn to_response(result: serde_json::Result<Value>) -> Response {
    match result {
        Ok(value) => Response::ok(value),
        Err(err) => Response::err(format!("serialize error: {err}")),
    }
}

/// 编码一条请求为 JSON Lines 文本（带结尾换行）。
pub fn encode_request(request: &Request) -> NetResult<String> {
    let mut line = serde_json::to_string(request)
        .map_err(|err| NetError::Protocol(format!("encode request: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行请求。
pub fn decode_request(line: &str) -> NetResult<Request> {
    serde_json::from_str(line.trim())
        .map_err(|err| NetError::Protocol(format!("decode request: {err}")))
}

/// 编码一条响应为 JSON Lines 文本（带结尾换行）。
pub fn encode_response(response: &Response) -> NetResult<String> {
    let mut line = serde_json::to_string(response)
        .map_err(|err| NetError::Protocol(format!("encode response: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// 解析一行响应。
pub fn decode_response(line: &str) -> NetResult<Response> {
    serde_json::from_str(line.trim())
        .map_err(|err| NetError::Protocol(format!("decode response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    use znet_core::{DirectOutbound, Endpoint, Outbound, SceneRuleGroup, Socks5Outbound};

    #[test]
    fn scene_list_reports_switches_and_targets() {
        let state = state();
        let response = handle(&state, &Request::SceneList);
        assert!(response.is_ok());
        let scenes = response.data.unwrap();
        let scenes = scenes.as_array().unwrap();
        assert_eq!(scenes.len(), 2);
        assert_eq!(scenes[0]["id"], "company-vpn");
        assert_eq!(scenes[0]["name"], "公司内网");
        assert_eq!(scenes[0]["enabled"], true);
        assert_eq!(scenes[0]["outbound"], "atrust");
        assert_eq!(scenes[1]["enabled"], false);
    }

    #[test]
    fn scene_toggle_accepts_name_and_reports_cancelled_connections() {
        let state = state();
        state.registry().register(
            crate::conns::ConnectionRecord::new("internal.corp:443").with_scene("company-vpn"),
        );
        let response = handle(
            &state,
            &Request::SceneToggle {
                id: "公司内网".into(),
                enabled: Some(false),
            },
        );
        assert!(response.is_ok(), "{response:?}");
        let data = response.data.unwrap();
        assert_eq!(data["enabled"], false);
        assert_eq!(data["changed"], true);
        assert_eq!(data["connections_cancelled"], 1);
        assert_eq!(state.connections(), 0);
    }

    #[test]
    fn conns_lists_active_connections_with_scene_and_line() {
        let state = state();
        assert_eq!(handle(&state, &Request::Conns).data.unwrap(), json!([]));

        state.registry().register(
            crate::conns::ConnectionRecord::new("internal.corp:443")
                .with_scene("company-vpn")
                .with_outbound("atrust"),
        );
        let response = handle(&state, &Request::Conns);
        assert!(response.is_ok());
        let conns = response.data.unwrap();
        let conns = conns.as_array().unwrap();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0]["id"], 1);
        assert_eq!(conns[0]["target"], "internal.corp:443");
        assert_eq!(conns[0]["scene"], "company-vpn");
        assert_eq!(conns[0]["outbound"], "atrust");
    }

    fn state() -> DaemonState {
        DaemonState::new()
            .with_outbounds([
                Outbound::Direct(DirectOutbound::new("direct")),
                Outbound::Socks5(Socks5Outbound::new("atrust", Endpoint::loopback(1080))),
            ])
            .with_scenes([
                SceneRuleGroup::enabled("company-vpn", "公司内网", "atrust"),
                SceneRuleGroup::new("ai-direct", "AI 专线", "direct"),
            ])
    }

    #[test]
    fn request_roundtrips_as_json_line() {
        let cases = vec![
            Request::Status,
            Request::NetRoutes,
            Request::SceneList,
            Request::Conns,
            Request::ExitSet {
                outbound: "atrust".into(),
            },
            Request::SceneToggle {
                id: "company-vpn".into(),
                enabled: Some(false),
            },
            Request::SceneToggle {
                id: "ai-direct".into(),
                enabled: None,
            },
            Request::NetJoin {
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["tcp://router.lan:11010".into()],
            },
            Request::Bench { rounds: 5 },
            Request::Ping,
            Request::Shutdown,
        ];
        for request in cases {
            let line = encode_request(&request).unwrap();
            assert!(line.ends_with('\n'));
            assert_eq!(decode_request(&line).unwrap(), request);
        }
    }

    #[test]
    fn request_wire_format_is_stable() {
        assert_eq!(
            encode_request(&Request::Status).unwrap(),
            "{\"cmd\":\"status\"}\n"
        );
        assert_eq!(
            encode_request(&Request::ExitSet {
                outbound: "atrust".into()
            })
            .unwrap(),
            "{\"cmd\":\"exit-set\",\"outbound\":\"atrust\"}\n"
        );
        // enabled 缺省 -> 翻转
        assert_eq!(
            encode_request(&Request::SceneToggle {
                id: "x".into(),
                enabled: None
            })
            .unwrap(),
            "{\"cmd\":\"scene-toggle\",\"id\":\"x\"}\n"
        );
        // rounds 缺省由服务端默认值补齐
        assert_eq!(
            decode_request("{\"cmd\":\"bench\"}").unwrap(),
            Request::Bench {
                rounds: DEFAULT_BENCH_ROUNDS
            }
        );
    }

    #[test]
    fn unknown_command_is_rejected() {
        let err = decode_request("{\"cmd\":\"rm-rf\"}").unwrap_err();
        assert!(matches!(err, NetError::Protocol(_)), "{err}");
        assert!(decode_request("not json").is_err());
    }

    #[test]
    fn status_reports_daemon_shape() {
        let state = state();
        state.set_tun("utun7");
        state.set_phase(crate::state::Phase::Running);
        let response = handle(&state, &Request::Status);
        assert!(response.is_ok());

        let data = response.data.unwrap();
        assert_eq!(data["phase"], "running");
        assert_eq!(data["tun"], "utun7");
        assert_eq!(data["overlay_wired"], false);
        assert_eq!(data["platform"], znet_platform::PLATFORM_IMPL);
        assert_eq!(data["scenes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn exit_set_validates_and_updates() {
        let state = state();
        let response = handle(
            &state,
            &Request::ExitSet {
                outbound: "atrust".into(),
            },
        );
        assert!(response.is_ok());
        assert_eq!(response.data.unwrap()["exit"], "atrust");
        assert_eq!(state.exit().as_deref(), Some("atrust"));

        let bad = handle(
            &state,
            &Request::ExitSet {
                outbound: "ghost".into(),
            },
        );
        assert!(!bad.is_ok());
        assert!(bad.error.unwrap().contains("unknown outbound"));
    }

    #[test]
    fn scene_toggle_reports_change_and_epoch() {
        let state = state();
        let response = handle(
            &state,
            &Request::SceneToggle {
                id: "ai-direct".into(),
                enabled: Some(true),
            },
        );
        let data = response.data.unwrap();
        assert_eq!(data["enabled"], true);
        assert_eq!(data["changed"], true);
        assert_eq!(data["epoch"], 1);

        let err = handle(
            &state,
            &Request::SceneToggle {
                id: "ghost".into(),
                enabled: None,
            },
        );
        assert!(!err.is_ok());
    }

    #[test]
    fn net_routes_lists_prioritized_routes() {
        let state = state();
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(1, "router")
                .with_subnets([stdlib_net("192.168.1.0/24")])],
            Some(stdlib_net("10.144.0.0/24")),
        );
        let response = handle(&state, &Request::NetRoutes);
        let routes = response.data.unwrap();
        let routes = routes.as_array().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["cidr"], "192.168.1.0/24");
        assert_eq!(routes[0]["kind"], "home-subnet");
    }

    #[test]
    fn net_join_validates_and_normalizes_peers() {
        let state = state();
        let response = handle(
            &state,
            &Request::NetJoin {
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec!["router.lan:11010".into()],
            },
        );
        let data = response.data.unwrap();
        assert_eq!(data["network_name"], "rea-home");
        assert_eq!(data["virtual_ipv4"], "10.144.0.3/24");
        assert_eq!(data["no_tun"], true);
        assert_eq!(data["peers"][0], "tcp://router.lan:11010");
        assert_eq!(data["restart_required"], true);
    }

    #[test]
    fn net_join_rejects_bad_input() {
        let state = state();
        for (name, ipv4, peer) in [
            ("", "10.144.0.3/24", "tcp://a:1"),
            ("net", "", "tcp://a:1"),
            ("net", "not-a-cidr", "tcp://a:1"),
            ("net", "10.144.0.3/24", "bad uri"),
        ] {
            let response = handle(
                &state,
                &Request::NetJoin {
                    network_name: name.into(),
                    virtual_ipv4: ipv4.into(),
                    peers: vec![peer.into()],
                },
            );
            assert!(
                !response.is_ok(),
                "should reject {name:?} {ipv4:?} {peer:?}"
            );
            assert!(response.error.is_some());
        }
    }

    #[test]
    fn bench_ping_and_shutdown() {
        let state = state();
        assert_eq!(
            handle(&state, &Request::Bench { rounds: 3 }).data.unwrap()["rounds"],
            3
        );
        assert_eq!(handle(&state, &Request::Ping).data.unwrap()["pong"], true);
        assert!(handle(&state, &Request::Shutdown).is_ok());
        assert_eq!(state.phase(), crate::state::Phase::Stopping);
    }

    #[test]
    fn response_encode_decode_roundtrip() {
        let ok = Response::ok(json!({"a": 1}));
        assert_eq!(decode_response(&encode_response(&ok).unwrap()).unwrap(), ok);

        let err = Response::err("boom");
        let decoded = decode_response(&encode_response(&err).unwrap()).unwrap();
        assert!(!decoded.ok);
        assert_eq!(decoded.error.as_deref(), Some("boom"));
    }

    fn stdlib_net(s: &str) -> ipnet::IpNet {
        s.parse().unwrap()
    }
}
