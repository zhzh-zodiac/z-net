//! 文本渲染：把控制面 JSON 转成人能读的输出。
//!
//! 与协议解耦：`Response.data` 是 `serde_json::Value`，因此 daemon 增加字段
//! 不会让 CLI 编译失败，但**缺少必需字段要如实报出来**（返回错误文本而不是
//! 打印半截表格）。M1~M2 阶段 CLI 就是主界面，输出稳定性比花哨重要。

use znet_daemon::api::Response;

use crate::args::Command;
use crate::client::BenchReport;

/// 渲染一条响应。
pub fn render(command: &Command, response: &Response) -> String {
    if !response.is_ok() {
        return format!(
            "error: {}",
            response
                .error
                .as_deref()
                .unwrap_or("daemon reported failure")
        );
    }
    let data = response.data.clone().unwrap_or(serde_json::Value::Null);
    match command {
        Command::Sub { .. } | Command::SubImportFile { .. } => render_subscriptions(response),
        Command::Json(_) => serde_json::to_string_pretty(response).unwrap_or_default(),
        Command::Status => render_status(&data),
        Command::NetRoutes => render_routes(&data),
        Command::SceneList => render_scene_list(&data),
        Command::SceneGroupList { .. } => render_scene_groups(&data),
        Command::SceneGroupToggle { .. } | Command::SceneGroupSubToggle { .. } => render_reload(response),
        Command::OutboundList => serde_json::to_string_pretty(&data).unwrap_or_default(),
        Command::UpsertOutbound { .. }
        | Command::DeleteOutbound { .. }
        | Command::UpsertScene { .. }
        | Command::DeleteScene { .. } => render_reload(response),
        Command::SceneToggle { name, enabled } => render_scene_toggle(&data, name, *enabled),
        Command::Conns => render_conns(&data),
        Command::NetJoin { .. } => render_join(&data),
        Command::ExitSet { outbound } => render_exit(&data, outbound),
        Command::Bench { .. } => "bench: no report (use Client::bench)".to_owned(),
        Command::UrlTest { group } => render_urltest(&data, group.as_deref()),
        Command::Validate { .. } => "validate: local-only command".to_owned(),
        Command::Reload { .. } => render_reload(response),
        Command::SnapshotExport { .. } => serde_json::to_string_pretty(&data).unwrap_or_default(),
        Command::SnapshotImport { .. } => render_reload(response),
        Command::LogSet { .. } => {
            let enabled = data.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let path = data
                .get("log_path")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            format!(
                "诊断日志已{}（文件：{}）",
                if enabled { "开启" } else { "关闭" },
                path
            )
        }
        Command::LogTail { clear, .. } => {
            if *clear {
                "诊断日志已清空".to_owned()
            } else {
                let enabled = data.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                let path = data
                    .get("log_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let lines = data
                    .get("lines")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                if lines.is_empty() {
                    format!(
                        "诊断日志：{}（文件：{}）\n（暂无日志）",
                        if enabled { "开启" } else { "关闭" },
                        path
                    )
                } else {
                    format!(
                        "诊断日志：{}（文件：{}）\n{}",
                        if enabled { "开启" } else { "关闭" },
                        path,
                        lines
                    )
                }
            }
        }
        Command::ResetNetwork { .. } => {
            let executed = data
                .get("executed")
                .and_then(|v| v.as_array())
                .map(|arr| arr.len())
                .unwrap_or(0);
            let succeeded = data.get("succeeded").and_then(|v| v.as_u64()).unwrap_or(0);
            let warnings = data
                .get("warnings")
                .and_then(|v| v.as_array())
                .map(|arr| arr.len())
                .unwrap_or(0);
            let sys = data
                .get("system_reset_executed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if sys {
                format!(
                    "已关闭代理接管与 EasyTier，并完成系统网络还原（执行 {executed} 项，成功 {succeeded} 项，告警 {warnings} 项）"
                )
            } else {
                "已关闭代理接管与 EasyTier（当前为 dry-run 模式，未改动系统路由/DNS）".to_owned()
            }
        }
        Command::Help => crate::args::USAGE.to_owned(),
    }
}

/// 渲染 `urltest`。
pub fn render_urltest(data: &serde_json::Value, requested: Option<&str>) -> String {
    let groups = data
        .get("groups")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    // 兼容缓存的单组返回：data 本身就是组对象。
    let groups = if groups.is_empty() && data.get("name").is_some() {
        vec![data.clone()]
    } else {
        groups
    };
    if groups.is_empty() {
        return format!(
            "no urltest groups{}\n",
            requested
                .map(|name| format!(" named {name}"))
                .unwrap_or_default()
        );
    }
    let mut out = String::new();
    for group in groups {
        out.push_str(&format!(
            "group {}  fastest={}\n",
            group.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
            group
                .get("fastest")
                .and_then(|v| v.as_str())
                .unwrap_or("(none)")
        ));
        for node in group
            .get("nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            out.push_str(&format!(
                "  {:<20} {:<8} {}\n",
                node.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                if node
                    .get("available")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    "up"
                } else {
                    "down"
                },
                node.get("latency_ms")
                    .and_then(|v| v.as_u64())
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_owned()),
            ));
        }
    }
    out
}

/// 渲染 `reload`。
pub fn render_reload(response: &Response) -> String {
    if !response.is_ok() {
        return format!(
            "error: {}",
            response
                .error
                .as_deref()
                .unwrap_or("daemon reported failure")
        );
    }
    let data = response.data.clone().unwrap_or(serde_json::Value::Null);
    let outbounds = data
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    format!(
        "reloaded: epoch {} ({} scene(s), connections closed {}, dns cleared {}, runtime rebuilt {})\noutbounds: {outbounds}\n",
        number(&data, "epoch"),
        number(&data, "scenes"),
        number(&data, "connections_cancelled"),
        yes_no(data.get("dns_cleared").and_then(|v| v.as_bool())),
        yes_no(data.get("runtime_rebuilt").and_then(|v| v.as_bool())),
    )
}

/// 渲染 `status`。
pub fn render_status(data: &serde_json::Value) -> String {
    let phase = text(data, "phase");
    let mut out = String::new();
    out.push_str(&format!("phase        {phase}\n"));

    if let Some(tun) = data.get("tun").and_then(|v| v.as_str()) {
        out.push_str(&format!("tun          {tun}\n"));
    } else {
        out.push_str("tun          (not attached)\n");
    }

    out.push_str(&format!("platform     {}\n", text(data, "platform")));
    out.push_str(&format!(
        "tun support  {}\n",
        yes_no(data.get("tun_available").and_then(|v| v.as_bool()))
    ));
    let overlay_summary = if data.get("overlay_enabled").and_then(|v| v.as_bool()) == Some(false) {
        "disabled".to_owned()
    } else {
        let mode = match data.get("overlay_wired").and_then(|v| v.as_bool()) {
            Some(true) => Some("embedded"),
            Some(false) => Some("managed subprocess"),
            None => None,
        };
        let err = data
            .get("overlay_error")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (
            mode,
            data.get("overlay_running").and_then(|v| v.as_bool()),
            err,
        ) {
            (Some(mode), Some(true), _) => format!("easytier-core ({mode}, running)"),
            (Some(mode), _, Some(err)) => format!("easytier-core ({mode}, error: {err})"),
            (Some(mode), Some(false), None) | (Some(mode), None, None) => {
                format!("easytier-core ({mode}, stopped)")
            }
            (None, Some(true), _) => "easytier-core (running)".to_owned(),
            (None, _, Some(err)) => format!("easytier-core (error: {err})"),
            (None, _, None) => "unknown".to_owned(),
        }
    };
    out.push_str(&format!("overlay      {overlay_summary}\n"));

    let exit = data
        .get("exit")
        .and_then(|v| v.as_str())
        .unwrap_or("(not set)");
    out.push_str(&format!("default exit {exit}\n"));
    out.push_str(&format!("epoch        {}\n", number(data, "epoch")));
    out.push_str(&format!("connections  {}\n", number(data, "connections")));

    if let Some(virtual_ipv4) = data.get("virtual_ipv4").and_then(|v| v.as_str()) {
        out.push_str(&format!("virtual net  {virtual_ipv4}\n"));
    }

    let peers = data
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    out.push_str(&format!("peers        {}\n", peers.len()));
    for peer in &peers {
        out.push_str(&format!(
            "  - {} vip={} cost={} latency={}\n",
            peer.get("hostname").and_then(|v| v.as_str()).unwrap_or("?"),
            peer.get("vip").and_then(|v| v.as_str()).unwrap_or("-"),
            peer.get("cost").and_then(|v| v.as_str()).unwrap_or("-"),
            peer.get("latency_ms")
                .and_then(|v| v.as_u64())
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_owned()),
        ));
    }

    let routes = data
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    out.push_str(&format!("routes       {}\n", routes.len()));

    let scenes = data
        .get("scenes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    out.push_str("scenes\n");
    if scenes.is_empty() {
        out.push_str("  (none)\n");
    }
    for scene in &scenes {
        out.push_str(&format!(
            "  [{}] {} -> {}\n",
            if scene
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "on "
            } else {
                "off"
            },
            scene.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
            scene
                .get("outbound")
                .and_then(|v| v.as_str())
                .unwrap_or("-"),
        ));
    }
    out.push_str(&render_scene_groups(&data["scene_groups"]));
    out
}

fn render_scene_groups(data: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut out = String::from("scene groups\n");
    let groups = data.as_array().map(Vec::as_slice).unwrap_or_default();
    if groups.is_empty() {
        out.push_str("  (none)\n");
    }
    for group in groups {
        let state = |value: &serde_json::Value| if value["enabled"] == true { "on" } else { "off" };
        let _ = writeln!(out, "  [{}] {} {} ({}, skipped {})",
            state(group), group["id"].as_str().unwrap_or("?"), group["name"].as_str().unwrap_or("?"),
            group["source"]["kind"].as_str().unwrap_or("?"), number(group, "skipped_rule_count"));
        for scene in group["scenes"].as_array().into_iter().flatten() {
            let _ = writeln!(out, "    [{}] {} -> {} ({} rules)",
                state(scene), scene["id"].as_str().unwrap_or("?"),
                scene["outbound"].as_str().unwrap_or("?"), number(scene, "rule_count"));
            for rule in scene["rules"].as_array().into_iter().flatten().filter_map(|rule| rule.as_str()) {
                let _ = writeln!(out, "      {rule}");
            }
        }
    }
    out
}

/// 渲染 `net routes`。
pub fn render_routes(data: &serde_json::Value) -> String {
    let Some(routes) = data.as_array() else {
        return "error: daemon returned a non-array route list".to_owned();
    };
    if routes.is_empty() {
        return "no overlay routes (no peer published a subnet yet)".to_owned();
    }
    let mut out = String::from("CIDR                  KIND          PEER   VIA\n");
    for route in routes {
        out.push_str(&format!(
            "{:<21} {:<13} {:<6} {}\n",
            route.get("cidr").and_then(|v| v.as_str()).unwrap_or("?"),
            route.get("kind").and_then(|v| v.as_str()).unwrap_or("?"),
            route.get("via_peer").and_then(|v| v.as_u64()).unwrap_or(0),
            route.get("via_vip").and_then(|v| v.as_str()).unwrap_or("-"),
        ));
    }
    out
}

/// 渲染 `scene list`。
pub fn render_scene_list(data: &serde_json::Value) -> String {
    let Some(scenes) = data.as_array() else {
        return "error: daemon returned a non-array scene list".to_owned();
    };
    if scenes.is_empty() {
        return "no scenes configured (add SceneRuleGroup entries to the config)\n".to_owned();
    }
    let mut out = String::from("STATE ID                  NAME            OUTBOUND   RULES\n");
    for scene in scenes {
        out.push_str(&format!(
            "{:<5} {:<19} {:<15} {:<10} {}\n",
            if scene
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "on"
            } else {
                "off"
            },
            scene.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
            scene.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
            scene
                .get("outbound")
                .and_then(|v| v.as_str())
                .unwrap_or("-"),
            scene
                .get("rules")
                .and_then(|v| v.as_array())
                .map(|rules| rules.len())
                .unwrap_or(0),
        ));
    }
    out
}

/// 渲染 `scene toggle`。
pub fn render_scene_toggle(
    data: &serde_json::Value,
    requested: &str,
    requested_state: Option<bool>,
) -> String {
    let enabled = data
        .get("enabled")
        .and_then(|v| v.as_bool())
        .or(requested_state)
        .unwrap_or(false);
    let changed = data
        .get("changed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut out = format!(
        "scene {requested} -> {} ({})\n",
        if enabled { "on" } else { "off" },
        if changed { "toggled" } else { "unchanged" }
    );
    out.push_str(&format!(
        "connections closed {} (epoch {})\n",
        number(data, "connections_cancelled"),
        number(data, "epoch")
    ));
    out
}

/// 渲染 `conns`。
pub fn render_conns(data: &serde_json::Value) -> String {
    let Some(conns) = data.as_array() else {
        return "error: daemon returned a non-array connection list".to_owned();
    };
    if conns.is_empty() {
        return "no active connections\n".to_owned();
    }
    let mut out = format!("active connections {}\n", conns.len());
    out.push_str("ID     SCENE            OUTBOUND   TARGET\n");
    for conn in conns {
        out.push_str(&format!(
            "{:<6} {:<16} {:<10} {}\n",
            conn.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
            conn.get("scene").and_then(|v| v.as_str()).unwrap_or("-"),
            conn.get("outbound").and_then(|v| v.as_str()).unwrap_or("-"),
            conn.get("target").and_then(|v| v.as_str()).unwrap_or("?"),
        ));
    }
    out
}

/// 渲染 `net join`。
pub fn render_join(data: &serde_json::Value) -> String {
    let peers = data
        .get("peers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mode = match data.get("no_tun").and_then(|v| v.as_bool()) {
        Some(true) => "no-tun",
        Some(false) => "native-tun",
        None => "unknown",
    };
    let mut out = format!(
        "accepted network {} with {} peer(s); mode={mode}\n",
        text(data, "network_name"),
        peers.len(),
    );
    out.push_str(&format!("virtual ipv4 {}\n", text(data, "virtual_ipv4")));
    for peer in peers {
        out.push_str(&format!("  peer {}\n", peer.as_str().unwrap_or("?")));
    }
    if data
        .get("restart_required")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        out.push_str("restart required: rebuild the EasyTier instance to apply\n");
    }
    out
}

/// 渲染 `exit set`。
pub fn render_exit(data: &serde_json::Value, requested: &str) -> String {
    format!(
        "default exit -> {} (epoch {}, connections reset)\n",
        data.get("exit")
            .and_then(|v| v.as_str())
            .unwrap_or(requested),
        number(data, "epoch")
    )
}

/// 渲染压测报告。
pub fn render_bench(report: &BenchReport) -> String {
    format!(
        "control-plane RTT over {} round(s): min={}us avg={}us max={}us total={}us\n\
         (measures UDS request/response only, not tunnel throughput)\n",
        report.rounds, report.min_us, report.avg_us, report.max_us, report.total_us
    )
}

fn text(data: &serde_json::Value, key: &str) -> String {
    data.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_owned()
}

fn number(data: &serde_json::Value, key: &str) -> u64 {
    data.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(data: serde_json::Value) -> Response {
        Response::ok(data)
    }

    #[test]
    fn scene_list_and_toggle_render() {
        let list = json!([
            {"id": "company-vpn", "name": "公司内网", "enabled": true, "outbound": "atrust", "rules": ["DOMAIN-SUFFIX,corp.example"]},
            {"id": "ai-direct", "name": "AI 专线", "enabled": false, "outbound": "direct", "rules": []}
        ]);
        let text = render(&Command::SceneList, &ok(list));
        assert!(text.contains("STATE ID"));
        assert!(text.contains("on    company-vpn"));
        assert!(text.contains("公司内网"));
        assert!(text.contains("off   ai-direct"));
        assert!(text.contains("atrust"));

        let empty = render(&Command::SceneList, &ok(json!([])));
        assert!(empty.contains("no scenes configured"));

        let toggle = render(
            &Command::SceneToggle {
                name: "公司内网".into(),
                enabled: None,
            },
            &ok(json!({"enabled": false, "changed": true, "connections_cancelled": 3, "epoch": 5})),
        );
        assert!(toggle.contains("scene 公司内网 -> off (toggled)"));
        assert!(toggle.contains("connections closed 3 (epoch 5)"));
    }

    #[test]
    fn conns_render_lists_scene_and_line() {
        let empty = render(&Command::Conns, &ok(json!([])));
        assert!(empty.contains("no active connections"));

        let data = json!([
            {"id": 1, "target": "internal.corp:443", "scene": "company-vpn", "outbound": "atrust", "opened_millis": 1_700_000_000_000i64},
            {"id": 2, "target": "api.openai.com:443", "opened_millis": 1_700_000_000_000i64}
        ]);
        let text = render(&Command::Conns, &ok(data));
        assert!(text.contains("active connections 2"));
        assert!(text.contains("internal.corp:443"));
        assert!(text.contains("company-vpn"));
        assert!(text.contains("atrust"));
        // 缺场景 / 线路时用 "-" 占位
        assert!(text
            .lines()
            .any(|line| line.starts_with('2') && line.contains("api.openai.com:443")));
        assert!(text.lines().any(|line| line.contains(" -         ")));

        let non_array = render(&Command::Conns, &ok(json!({"oops": true})));
        assert!(non_array.starts_with("error:"));
    }

    #[test]
    fn error_response_is_rendered_plainly() {
        let response = Response::err("unknown scene \"x\"");
        assert_eq!(
            render(&Command::Status, &response),
            "error: unknown scene \"x\""
        );
        let response = Response {
            ok: false,
            data: None,
            error: None,
        };
        assert!(render(&Command::Status, &response).contains("daemon reported failure"));
    }

    #[test]
    fn status_contains_key_fields() {
        let data = json!({
            "phase": "running",
            "tun": "utun7",
            "virtual_ipv4": "10.144.0.0/24",
            "overlay_wired": false,
            "overlay_running": true,
            "platform": "macos-utun",
            "tun_available": true,
            "exit": "atrust",
            "peers": [
                {"hostname": "router", "vip": "10.144.0.2", "cost": "p2p", "latency_ms": 12},
                {"hostname": "pc", "cost": "relay"}
            ],
            "routes": [{"cidr": "192.168.1.0/24"}, {"cidr": "10.8.0.0/24"}],
            "scenes": [
                {"id": "company-vpn", "name": "公司内网", "enabled": true, "outbound": "atrust"},
                {"id": "ai-direct", "name": "AI 专线", "enabled": false, "outbound": "direct"}
            ],
            "connections": 3,
            "epoch": 2
        });
        let text = render(&Command::Status, &ok(data));
        for expected in [
            "phase        running",
            "tun          utun7",
            "platform     macos-utun",
            "overlay      easytier-core (managed subprocess, running)",
            "default exit atrust",
            "epoch        2",
            "connections  3",
            "virtual net  10.144.0.0/24",
            "peers        2",
            "router vip=10.144.0.2 cost=p2p latency=12ms",
            "pc vip=- cost=relay latency=-",
            "routes       2",
            "[on ] 公司内网 -> atrust",
            "[off] AI 专线 -> direct",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
    }

    #[test]
    fn status_without_tun_or_exit_is_explicit() {
        let data = json!({
            "phase": "stopped",
            "platform": "macos-utun",
            "tun_available": false,
            "connections": 0,
            "epoch": 0
        });
        let text = render(&Command::Status, &ok(data));
        assert!(text.contains("tun          (not attached)"));
        assert!(text.contains("default exit (not set)"));
        assert!(text.contains("tun support  no"));
        assert!(text.contains("overlay      unknown"));
        assert!(text.contains("(none)"));
    }

    #[test]
    fn routes_table_and_empty_state() {
        let empty = render(&Command::NetRoutes, &ok(json!([])));
        assert!(empty.contains("no overlay routes"));

        let data = json!([
            {"cidr": "192.168.1.0/24", "kind": "home-subnet", "via_peer": 7, "via_vip": "10.144.0.2"},
            {"cidr": "0.0.0.0/1", "kind": "exit-node", "via_peer": 9}
        ]);
        let text = render(&Command::NetRoutes, &ok(data));
        assert!(text.contains("CIDR"));
        assert!(text.contains("192.168.1.0/24"));
        assert!(text.contains("home-subnet"));
        assert!(text.contains("exit-node"));
        assert!(text.contains("10.144.0.2"));
        // 缺 via_vip 时用 "-" 占位
        assert!(text
            .lines()
            .any(|line| line.contains("0.0.0.0/1") && line.trim_end().ends_with('-')));
    }

    #[test]
    fn routes_non_array_is_reported() {
        let text = render(&Command::NetRoutes, &ok(json!({"oops": true})));
        assert!(text.starts_with("error:"));
    }

    #[test]
    fn join_reports_restart_requirement() {
        let data = json!({
            "network_name": "rea-home",
            "virtual_ipv4": "10.144.0.3/24",
            "no_tun": true,
            "peers": ["tcp://router.lan:11010", "udp://10.0.0.9:11010"],
            "restart_required": true
        });
        let text = render(
            &Command::NetJoin {
                instance_name: None,
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                peers: vec![],
            },
            &ok(data),
        );
        assert!(text.contains("accepted network rea-home with 2 peer(s)"));
        assert!(text.contains("mode=no-tun"));
        assert!(text.contains("peer tcp://router.lan:11010"));
        assert!(text.contains("restart required"));
    }

    #[test]
    fn exit_set_reports_epoch() {
        let text = render(
            &Command::ExitSet {
                outbound: "atrust".into(),
            },
            &ok(json!({"exit": "atrust", "epoch": 4})),
        );
        assert!(text.contains("default exit -> atrust (epoch 4"));
    }

    #[test]
    fn bench_report_renders_and_labels_what_it_measures() {
        let report = BenchReport {
            rounds: 10,
            min_us: 90,
            max_us: 150,
            avg_us: 110,
            total_us: 1100,
        };
        let text = render_bench(&report);
        assert!(text.contains("min=90us avg=110us max=150us total=1100us"));
        assert!(text.contains("not tunnel throughput"));
    }

    #[test]
    fn help_command_prints_usage() {
        let text = render(
            &Command::Help,
            &Response {
                ok: true,
                data: None,
                error: None,
            },
        );
        assert!(text.contains("znet-cli status"));
    }
}

pub fn render_subscriptions(response: &Response) -> String {
    if !response.is_ok() {
        return format!(
            "error: {}",
            response.error.as_deref().unwrap_or("subscription failed")
        );
    }
    let Some(rows) = response
        .data
        .as_ref()
        .and_then(|d| d["subscriptions"].as_array())
    else {
        return "subscription deleted".into();
    };
    let mut out =
        "ID  NAME  URL  NODES  REGIONS  SKIPPED  MODE / NODE  TRAFFIC / EXPIRE\n".to_owned();
    for s in rows {
        out.push_str(&format!(
            "{}  {}  {}  {}  {}  {}  {} / {}  {}\n",
            s["id"].as_str().unwrap_or("?"),
            s["name"].as_str().unwrap_or(""),
            s["url_masked"].as_str().unwrap_or(""),
            s["node_count"],
            s["regions"].as_array().map_or(0, Vec::len),
            s["skipped_count"],
            s["select_mode"].as_str().unwrap_or("auto-urltest"),
            s["selected_node"].as_str().unwrap_or("auto"),
            s["userinfo"]
        ));
    }
    out
}
#[cfg(test)]
mod subscription_render_tests {
    use super::*;
    #[test]
    fn inventory_contains_counts_and_masked_url() {
        let r = Response::ok(
            serde_json::json!({"subscriptions":[{"id":"demo","name":"Demo","url_masked":"https://x/***","node_count":3,"regions":[{}],"skipped_count":2,"select_mode":"manual-select","selected_node":"hk","userinfo":{"total":100,"expire":123}}]}),
        );
        let text = render_subscriptions(&r);
        for expected in [
            "demo",
            "https://x/***",
            "3  1  2",
            "manual-select / hk",
            "expire",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(render_subscriptions(&Response::err("failed")).contains("failed"));
    }
}
