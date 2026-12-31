//! 文本渲染：把控制面 JSON 转成人能读的输出。
//!
//! 与协议解耦：`Response.data` 是 `serde_json::Value`，因此 daemon 增加字段
//! 不会让 CLI 编译失败，但**缺少必需字段要如实报出来**（返回错误文本而不是
//! 打印半截表格）。M1~M2 阶段 CLI 就是主界面，输出稳定性比花哨重要。

use std::fmt::Write;

use serde_json::Value;
use znet_daemon::api::Response;

use crate::args::Command;
use crate::client::BenchReport;

/// 渲染一条响应。
pub fn render(command: &Command, response: &Response) -> String {
    if matches!(command, Command::Json(inner) if matches!(inner.as_ref(), Command::RemoteControlStatus))
    {
        let filtered = if response.is_ok() {
            let data = response.data.as_ref().unwrap_or(&Value::Null);
            if data["remote_control"].is_object() {
                Response::ok(serde_json::json!({"remote_control":remote_summary(data)}))
            } else {
                Response::err("missing remote_control status")
            }
        } else {
            Response::err(
                response
                    .error
                    .as_deref()
                    .unwrap_or("daemon reported failure"),
            )
        };
        return serde_json::to_string_pretty(&filtered).unwrap_or_default();
    }
    if !response.is_ok() && !matches!(command, Command::Json(_)) {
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
        Command::Update { .. } => crate::update::render(&data),
        Command::Status => render_status(&data),
        Command::PauseTakeover
        | Command::DisableTakeover
        | Command::UpgradeStatus
        | Command::UpgradePrepare { .. }
        | Command::UpgradeFinish { .. } => data.to_string(),
        Command::RemoteControlInit { .. } | Command::RemoteControlStatus => {
            render_remote_control(&data, matches!(command, Command::RemoteControlInit { .. }))
        }
        Command::Diagnostics { .. } => render_diagnostics(&data),
        Command::ShareList => render_shared_exits(&data),
        Command::ShareDiscover { .. } => render_discovered_exits(&data),
        Command::ShareAdd { .. } | Command::ShareRemove { .. } | Command::ShareAcl { .. } => {
            render_reload(response)
        }
        Command::NetSpeedtest { .. } => render_speedtest(&data),
        Command::NetRoutes => render_routes(&data),
        Command::SetSymHolePunching { .. } => format!(
            "symmetric NAT hole punching  {}",
            yes_no(
                data.get("disable_sym_hole_punching")
                    .and_then(Value::as_bool)
                    .map(|disabled| !disabled)
            ),
        ),
        Command::SceneList => render_scene_list(&data),
        Command::SceneGroupList { .. } => render_scene_groups(&data),
        Command::SceneGroupToggle { .. } | Command::SceneGroupSubToggle { .. } => {
            render_reload(response)
        }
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
            let enabled = data
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let path = data.get("log_path").and_then(|v| v.as_str()).unwrap_or("-");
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
                let enabled = data
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let path = data.get("log_path").and_then(|v| v.as_str()).unwrap_or("-");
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
        Command::MetricsOverview { .. } => render_metrics_overview(&data),
        Command::MetricsBreakdown { .. } => render_metrics_breakdown(&data),
        Command::MetricsHistory { .. } => render_metrics_history(&data),
        Command::MetricsReset { .. } => render_metrics_reset(&data),
        Command::MetricsTop { .. } => "metrics top: interactive live mode".to_owned(),
        Command::Help => crate::args::USAGE.to_owned(),
    }
}

fn render_speedtest(data: &Value) -> String {
    use std::fmt::Write as _;
    use znet_daemon::speedtest::SpeedtestReport;

    let vip = text(data, "target_vip");
    let node = match data["hostname"].as_str().filter(|name| !name.is_empty()) {
        Some(name) => format!("{name} ({vip})"),
        None => vip,
    };
    let Ok(report) = serde_json::from_value::<SpeedtestReport>(data.clone()) else {
        return format!("{node}  测速结果格式无效");
    };
    let topology = report.topology_snapshot;
    let route = match topology.route_cost.as_deref() {
        Some("relay") => match topology.next_hop {
            Some(hop) => format!("relay · 经 {hop}"),
            None => "relay".to_owned(),
        },
        Some(cost) => match topology.tunnel_proto {
            Some(proto) => format!("{cost} · {proto}"),
            None => cost.to_owned(),
        },
        None => "拓扑未知".to_owned(),
    };
    let rtt = report.rtt;
    let mut output = format!(
        "{node} [{route}]\nRTT min/avg/max/jitter  {:.2}/{:.2}/{:.2}/{:.2} ms",
        rtt.min_ms, rtt.avg_ms, rtt.max_ms, rtt.jitter_ms
    );
    for (label, stats) in [("上行", report.upload), ("下行", report.download)] {
        if let Some(stats) = stats {
            let _ = write!(
                output,
                "\n{label}  {:.2} Mbps  ({} bytes / {:.2} ms)",
                stats.mbps, stats.total_bytes, stats.elapsed_ms
            );
        }
    }
    output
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

fn render_shared_exits(data: &Value) -> String {
    let acl = &data["sharing_acl"];
    let mut out = format!(
        "enable_exit_node: {}\nsharing_acl: allow_any={} allow_loopback={} peers={} auth_required={}\ndiscovery_running: {}",
        data["enable_exit_node"].as_bool().unwrap_or(false),
        acl["allow_any"].as_bool().unwrap_or(false),
        acl["allow_loopback"].as_bool().unwrap_or(true),
        acl["peers"]
            .as_array()
            .map_or_else(|| "[]".into(), |_| acl["peers"].to_string()),
        acl["auth_required"].as_bool().unwrap_or(false),
        data["discovery_running"].as_bool().unwrap_or(false),
    );
    if let Some(error) = data["discovery_error"].as_str() {
        let _ = write!(out, "\ndiscovery_error: {error}");
    }
    out.push_str("\nshared_exits:");
    let statuses = data["shared_exit_status"].as_array().into_iter().flatten();
    let exits = data["shared_exits"].as_array().into_iter().flatten();
    if !exits.clone().any(|exit| exit["id"] == "default") {
        if let Some(status) = statuses.clone().find(|status| status["id"] == "default") {
            let _ = write!(
                out,
                "\n  default  默认直连出口  outbound=direct  port={}  listen_addr={}  running={}",
                status["port"],
                status["listen_addr"].as_str().unwrap_or("-"),
                status["running"].as_bool().unwrap_or(false),
            );
            if let Some(error) = status["error"].as_str() {
                let _ = write!(out, "  error: {error}");
            }
        }
    }
    for exit in exits {
        let status = statuses.clone().find(|status| status["id"] == exit["id"]);
        let _ = write!(
            out,
            "\n  {}  {}  outbound={}  port={}  enabled={}  allowed_peers={}  listen_addr={}  running={}",
            exit["id"].as_str().unwrap_or("-"),
            exit["name"].as_str().unwrap_or("-"),
            exit["outbound"].as_str().unwrap_or("-"),
            exit["port"],
            exit["enabled"].as_bool().unwrap_or(true),
            exit["allowed_peers"]
                .as_array()
                .map_or_else(|| "[]".into(), |_| exit["allowed_peers"].to_string()),
            status
                .and_then(|status| status["listen_addr"].as_str())
                .unwrap_or("-"),
            status.is_some_and(|status| status["running"].as_bool() == Some(true)),
        );
        if let Some(error) = status.and_then(|status| status["error"].as_str()) {
            let _ = write!(out, "  error: {error}");
        }
    }
    out
}

fn remote_summary(data: &Value) -> Value {
    let mut summary = serde_json::json!({});
    for key in [
        "enabled",
        "running",
        "port",
        "allowed_peers",
        "max_sharing_peers",
        "has_secret",
        "error",
    ] {
        if let Some(value) = data["remote_control"].get(key) {
            summary[key] = value.clone();
        }
    }
    summary
}

fn render_remote_control(data: &Value, init: bool) -> String {
    if !data["remote_control"].is_object() {
        return "error: missing remote_control status".into();
    }
    let mut lines = Vec::new();
    if init {
        lines.push(format!(
            "saved={} offline={}",
            data["saved"],
            data["offline"].as_bool().unwrap_or(false)
        ));
    }
    let summary = remote_summary(data);
    for (key, value) in summary.as_object().unwrap() {
        if !value.is_null() {
            lines.push(format!("{key}={value}"));
        }
    }
    if init {
        if let Some(secret) = data["secret"].as_str() {
            lines.push(format!("secret={secret}"));
        }
    }
    lines.join("\n")
}

fn render_discovered_exits(data: &Value) -> String {
    let mut out = format!(
        "shared exits from {}:",
        data["peer"].as_str().unwrap_or("-")
    );
    if let Some(port) = data["remote_control_port"].as_u64() {
        let _ = write!(out, " remote_control_port={port}");
    }
    let Some(exits) = data["exits"].as_array() else {
        return format!("{out} missing exits");
    };
    if exits.is_empty() {
        out.push_str(" none");
    }
    for exit in exits {
        let _ = write!(
            out,
            "\n  {}  {}  port={}  auth_required={}  udp={}",
            exit["id"].as_str().unwrap_or("-"),
            exit["name"].as_str().unwrap_or("-"),
            exit["port"],
            exit["auth_required"].as_bool().unwrap_or(false),
            exit["udp"].as_bool().unwrap_or(false),
        );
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

fn render_diagnostic_alert(alert: &serde_json::Value) -> String {
    let mut line = format!(
        "  {} {} [{} / {} / {}] {} ({} observations)\n",
        text(alert, "id"),
        text(alert, "code"),
        text(alert, "state"),
        text(alert, "severity"),
        text(alert, "confidence"),
        text(alert, "summary"),
        number(alert, "occurrences"),
    );
    if let Some(related) = alert["related_alert_id"].as_str() {
        line.push_str(&format!("    related alert {related}\n"));
    }
    if let Some(pattern) = alert["suggested_action"]["pattern"].as_str() {
        line.push_str(&format!("    suggested fake-ip filter {pattern}\n"));
    }
    line
}

fn render_diagnostics(data: &serde_json::Value) -> String {
    let mut out = format!(
        "diagnostics  {} ({} active, {} observations dropped)\n",
        text(&data["summary"], "health"),
        number(&data["summary"], "active_count"),
        number(data, "dropped_observations"),
    );
    if let Some(alerts) = data["alerts"].as_array() {
        for alert in alerts {
            out.push_str(&render_diagnostic_alert(alert));
            out.push_str(&format!(
                "    scope {} | first {} | last {}\n",
                text(alert, "scope"),
                number(alert, "first_seen_millis"),
                number(alert, "last_seen_millis")
            ));
        }
    }
    if let (Some(names), Some(values)) = (
        data["counter_names"].as_array(),
        data["counters"].as_array(),
    ) {
        for (name, value) in names.iter().zip(values) {
            out.push_str(&format!("  {} {}\n", name.as_str().unwrap_or("?"), value));
        }
    }
    if let Some(exits) = data["direct_exits"].as_array() {
        for exit in exits {
            out.push_str(&format!(
                "  Direct {} via {}\n",
                text(exit, "last_line"),
                text(exit, "interface")
            ));
            for (label, field) in [
                ("30s", "latest_window"),
                ("2m", "last_two_minutes"),
                ("10m", "last_ten_minutes"),
            ] {
                let counts = &exit[field];
                out.push_str(&format!(
                    "    {label}  {} connected, {} timed out, {} other errors\n",
                    number(counts, "connected"),
                    number(counts, "timeouts"),
                    number(counts, "other_errors")
                ));
                if counts.get("dns_success").is_some() {
                    out.push_str(&format!(
                        "         DNS {} resolved, {} negative, {} timed out, {} errors, {} ms total\n",
                        number(counts,"dns_success"),number(counts,"dns_negative"),
                        number(counts,"dns_timeouts"),number(counts,"dns_errors"),
                        number(counts,"dns_elapsed_ms")
                    ));
                }
            }
        }
    }
    out
}

/// 渲染 `status`。
pub fn render_status(data: &serde_json::Value) -> String {
    let phase = text(data, "phase");
    let mut out = String::new();
    out.push_str(&format!("phase        {phase}\n"));
    if let Some(version) = data.get("version").and_then(Value::as_str) {
        out.push_str(&format!("version      {version}\n"));
    }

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
    if let Some(disabled) = data
        .get("disable_sym_hole_punching")
        .and_then(Value::as_bool)
    {
        out.push_str(&format!(
            "symmetric NAT hole punching  {}\n",
            yes_no(Some(!disabled))
        ));
    }

    if let Some(diagnostics) = data.get("diagnostics").filter(|value| value.is_object()) {
        out.push_str(&format!(
            "diagnostics  {} ({} active)\n",
            text(diagnostics, "health"),
            number(diagnostics, "active_count")
        ));
        if let Some(alerts) = diagnostics["top_alerts"].as_array() {
            for alert in alerts {
                out.push_str(&render_diagnostic_alert(alert));
            }
        }
    }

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
        let state = |value: &serde_json::Value| {
            if value["enabled"] == true {
                "on"
            } else {
                "off"
            }
        };
        let _ = writeln!(
            out,
            "  [{}] {} {} ({}, skipped {})",
            state(group),
            group["id"].as_str().unwrap_or("?"),
            group["name"].as_str().unwrap_or("?"),
            group["source"]["kind"].as_str().unwrap_or("?"),
            number(group, "skipped_rule_count")
        );
        for scene in group["scenes"].as_array().into_iter().flatten() {
            let _ = writeln!(
                out,
                "    [{}] {} -> {} ({} rules)",
                state(scene),
                scene["id"].as_str().unwrap_or("?"),
                scene["outbound"].as_str().unwrap_or("?"),
                number(scene, "rule_count")
            );
            for rule in scene["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|rule| rule.as_str())
            {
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
    fn speedtest_renders_relay_rtt_and_requested_throughput() {
        let rendered = render_speedtest(&json!({
            "hostname": "remote", "target_vip": "10.0.0.2",
            "topology_snapshot": {"route_cost": "relay", "next_hop": "gateway", "tunnel_proto": "udp"},
            "rtt": {"min_ms": 1.0, "avg_ms": 2.0, "max_ms": 3.0, "jitter_ms": 0.5},
            "download": {"total_bytes": 1000000, "elapsed_ms": 1000.0, "mbps": 8.0}
        }));
        assert!(rendered.contains("remote (10.0.0.2) [relay · 经 gateway]"));
        assert!(rendered.contains("1.00/2.00/3.00/0.50 ms"));
        assert!(rendered.contains("下行  8.00 Mbps  (1000000 bytes / 1000.00 ms)"));
        assert!(!rendered.contains("上行"));
    }

    #[test]
    fn shared_exits_render_configuration_and_runtime_by_id() {
        let text = render(
            &Command::ShareList,
            &ok(json!({
                "enable_exit_node": true,
                "sharing_acl": {
                    "allow_any": false, "allow_loopback": true, "peers": ["10.144.0.0/24"],
                    "username": "mesh-user", "auth_required": true
                },
                "discovery_running": false,
                "discovery_error": "discovery bind failed",
                "shared_exits": [
                    {"id": "office", "name": "Office", "outbound": "direct", "port": 10802},
                    {"id": "home", "name": "Home", "outbound": "direct", "port": 10803},
                    {"id": "off", "name": "Off", "outbound": "direct", "port": 10804, "enabled": false}
                ],
                "shared_exit_status": [
                    {"id": "default", "port": 10801, "listen_addr": "10.144.0.2:10801", "running": true},
                    {"id": "home", "listen_addr": "10.144.0.2:10803", "running": false, "error": "address in use"},
                    {"id": "office", "listen_addr": "10.144.0.2:10802", "running": true}
                ]
            })),
        );
        assert!(text.contains("enable_exit_node: true"));
        assert!(text.contains(
            "allow_any=false allow_loopback=true peers=[\"10.144.0.0/24\"] auth_required=true"
        ));
        assert!(text.contains("default  默认直连出口  outbound=direct  port=10801  listen_addr=10.144.0.2:10801  running=true"));
        assert!(text.contains("discovery_running: false\ndiscovery_error: discovery bind failed"));
        assert!(text.contains("office  Office  outbound=direct  port=10802  enabled=true  allowed_peers=[]  listen_addr=10.144.0.2:10802  running=true"));
        assert!(text.contains("listen_addr=10.144.0.2:10803  running=false  error: address in use"));
        assert!(text.contains("enabled=false  allowed_peers=[]  listen_addr=-  running=false"));
    }

    #[test]
    fn remote_status_only_renders_public_fields() {
        let response = ok(
            json!({"secret":"hidden","network":"private","remote_control":{
            "enabled":true,"running":false,"port":10798,"has_secret":true,"secret":"hidden",
            "allowed_peers":["10.0.0.1/32"],"error":"waiting"}}),
        );
        for command in [
            Command::RemoteControlStatus,
            Command::Json(Box::new(Command::RemoteControlStatus)),
        ] {
            let text = render(&command, &response);
            assert!(
                text.contains("10798") && text.contains("waiting") && text.contains("has_secret")
            );
            assert!(!text.contains("hidden") && !text.contains("private"));
        }
    }

    #[test]
    fn discovered_exits_render_capabilities() {
        let command = Command::ShareDiscover {
            peer: "10.144.0.2".parse().unwrap(),
        };
        assert!(render(
            &command,
            &ok(json!({"peer":"10.144.0.2","exits":[],"remote_control_port":12345}))
        )
        .contains("remote_control_port=12345"));
        let text = render(
            &command,
            &ok(json!({
                "peer": "10.144.0.2",
                "exits": [{"id": "office", "name": "Office", "port": 10802, "auth_required": true, "udp": true}]
            })),
        );
        assert_eq!(
            text,
            "shared exits from 10.144.0.2:\n  office  Office  port=10802  auth_required=true  udp=true"
        );
        assert_eq!(
            render(&command, &ok(json!({"peer": "10.144.0.2", "exits": []}))),
            "shared exits from 10.144.0.2: none"
        );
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
                enable_exit_node: None,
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

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_speed(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

/// 将一组数值序列渲染为 Unicode Sparkline 波形（`▁▂▃▄▅▆▇█`）。
pub fn render_sparkline(values: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() {
        return "-".to_owned();
    }
    let max = values.iter().copied().max().unwrap_or(0);
    if max == 0 {
        return "▁".repeat(values.len());
    }
    values
        .iter()
        .map(|&v| {
            let idx = ((v as f64 / max as f64) * 7.0).round() as usize;
            BARS[idx.min(7)]
        })
        .collect()
}

fn render_layer_line(label: &str, layer: Option<&Value>) -> String {
    let Some(l) = layer else {
        return format!("{label:<14} -");
    };
    let up = l.get("up_bps").and_then(Value::as_u64).unwrap_or(0);
    let down = l.get("down_bps").and_then(Value::as_u64).unwrap_or(0);
    let b_up = l.get("bytes_up").and_then(Value::as_u64).unwrap_or(0);
    let b_down = l.get("bytes_down").and_then(Value::as_u64).unwrap_or(0);
    let p_up = l.get("peak_up_bps").and_then(Value::as_u64).unwrap_or(0);
    let p_down = l.get("peak_down_bps").and_then(Value::as_u64).unwrap_or(0);
    format!(
        "{label:<14} 实时 ↑ {:<11} ↓ {:<11} | 累计 ↑ {:<9} ↓ {:<9} | 峰值 ↑ {:<11} ↓ {}",
        format_speed(up),
        format_speed(down),
        format_bytes(b_up),
        format_bytes(b_down),
        format_speed(p_up),
        format_speed(p_down),
    )
}

fn extract_series_totals(data: &Value, field: &str) -> Vec<u64> {
    data.get(field)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|p| {
                    let up = p.get("up_bps").and_then(Value::as_u64).unwrap_or(0);
                    let dn = p.get("down_bps").and_then(Value::as_u64).unwrap_or(0);
                    up.saturating_add(dn)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 渲染 `metrics overview`。
pub fn render_metrics_overview(data: &Value) -> String {
    let mut out = String::new();
    let enabled = data.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let active = data
        .get("active_connections")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let closed = data
        .get("closed_connections_buffered")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let db_size = data
        .get("db_size_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let db_max = data
        .get("db_max_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let _ = writeln!(
        out,
        "监控状态: {} | 活跃连接: {} (已关闭缓冲: {}) | DB: {} / {}",
        if enabled { "已开启" } else { "已关闭" },
        active,
        closed,
        format_bytes(db_size),
        format_bytes(db_max)
    );
    let _ = writeln!(
        out,
        "{}",
        render_layer_line("整机物理网卡", data.get("host_physical"))
    );
    let _ = writeln!(
        out,
        "{}",
        render_layer_line("EasyTier 隧道", data.get("easytier"))
    );
    let _ = writeln!(
        out,
        "{}",
        render_layer_line("共享出口代转", data.get("proxy_shared"))
    );
    let _ = writeln!(
        out,
        "{}",
        render_layer_line("本机代理流量", data.get("proxy_local"))
    );

    let host_wave = render_sparkline(&extract_series_totals(data, "series_host"));
    let et_wave = render_sparkline(&extract_series_totals(data, "series_easytier"));
    let shared_wave = render_sparkline(&extract_series_totals(data, "series_proxy"));
    let _ = writeln!(out, "物理波形:     {host_wave}");
    let _ = writeln!(out, "EasyTier波形: {et_wave}");
    let _ = write!(out, "代理/出口波形:{shared_wave}");
    out
}

/// 渲染 `metrics breakdown`。
pub fn render_metrics_breakdown(data: &Value) -> String {
    let dim = data.get("dim").and_then(Value::as_str).unwrap_or("-");
    let range = data.get("range").and_then(Value::as_str).unwrap_or("-");
    let total_up = data
        .get("total_bytes_up")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_dn = data
        .get("total_bytes_down")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut out = format!(
        "维度: {dim} | 范围: {range} | 总计 ↑ {} / ↓ {}\n",
        format_bytes(total_up),
        format_bytes(total_dn)
    );
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        out.push_str("（暂无流量记录）");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<24} {:>12} {:>12} {:>10} {:>10} {:>7} {:>6}",
        "对象", "实时上行", "实时下行", "累计上行", "累计下行", "连接", "占比"
    );
    for it in &items {
        let key = it.get("key").and_then(Value::as_str).unwrap_or("-");
        let up_bps = it.get("up_bps").and_then(Value::as_u64).unwrap_or(0);
        let dn_bps = it.get("down_bps").and_then(Value::as_u64).unwrap_or(0);
        let b_up = it.get("bytes_up").and_then(Value::as_u64).unwrap_or(0);
        let b_dn = it.get("bytes_down").and_then(Value::as_u64).unwrap_or(0);
        let act = it.get("active_conns").and_then(Value::as_u64).unwrap_or(0);
        let tot_c = it.get("total_conns").and_then(Value::as_u64).unwrap_or(0);
        let pct = it.get("share_pct").and_then(Value::as_f64).unwrap_or(0.0);
        let _ = writeln!(
            out,
            "{:<24} {:>12} {:>12} {:>10} {:>10} {:>7} {:>5.1}%",
            key,
            format_speed(up_bps),
            format_speed(dn_bps),
            format_bytes(b_up),
            format_bytes(b_dn),
            format!("{act}/{tot_c}"),
            pct
        );
    }
    out.trim_end().to_owned()
}

/// 渲染 `metrics history`。
pub fn render_metrics_history(data: &Value) -> String {
    let scope = data
        .get("scope_type")
        .and_then(Value::as_str)
        .unwrap_or("total");
    let key = data.get("scope_key").and_then(Value::as_str).unwrap_or("");
    let range = data.get("range").and_then(Value::as_str).unwrap_or("-");
    let bucket_secs = data.get("bucket_secs").and_then(Value::as_u64).unwrap_or(0);
    let points = data
        .get("points")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = format!("历史趋势: {scope}");
    if !key.is_empty() {
        let _ = write!(out, " ({key})");
    }
    let _ = writeln!(
        out,
        " | 范围: {range} | 分桶粒度: {bucket_secs}s | 点数: {}",
        points.len()
    );
    if points.is_empty() {
        out.push_str("（暂无历史分桶数据）");
        return out;
    }
    let totals: Vec<u64> = points
        .iter()
        .map(|p| {
            p.get("bytes_up").and_then(Value::as_u64).unwrap_or(0)
                + p.get("bytes_down").and_then(Value::as_u64).unwrap_or(0)
        })
        .collect();
    let sum_up: u64 = points
        .iter()
        .map(|p| p.get("bytes_up").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let sum_dn: u64 = points
        .iter()
        .map(|p| p.get("bytes_down").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let _ = writeln!(
        out,
        "区间累计: ↑ {} / ↓ {} | 趋势: {}",
        format_bytes(sum_up),
        format_bytes(sum_dn),
        render_sparkline(&totals)
    );
    out.trim_end().to_owned()
}

/// 渲染 `metrics reset`。
pub fn render_metrics_reset(data: &Value) -> String {
    let target = data.get("target").and_then(Value::as_str).unwrap_or("-");
    let db_size = data
        .get("db_size_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    format!(
        "监控统计已重置（target={target}，当前 DB 大小 {}）",
        format_bytes(db_size)
    )
}

/// 渲染 `metrics top` 单帧终端实时看板。
pub fn render_metrics_top_frame(
    status: Option<&Value>,
    overview: Option<&Value>,
    breakdown: Option<&Value>,
    dim: znet_daemon::metrics::MetricDimension,
    interval_secs: u64,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== z-net 实时监控看板 (每 {}s 刷新, Ctrl-C 退出) ===",
        interval_secs
    );
    if let Some(st) = status {
        let platform = st.get("platform").and_then(Value::as_str).unwrap_or("-");
        let vip = st
            .get("virtual_ipv4")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let overlay_ok = st
            .get("overlay_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let peers_cnt = st
            .get("peers")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let exits_ok = st
            .get("shared_exit_status")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|e| e.get("running").and_then(Value::as_bool).unwrap_or(false))
                    .count()
            })
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "平台: {platform} | EasyTier: {} | VIP: {vip} | 在线对端: {peers_cnt} | 共享出口运行中: {exits_ok}",
            if overlay_ok { "在线" } else { "离线" }
        );
    }
    let _ = writeln!(
        out,
        "------------------------------------------------------------------"
    );
    if let Some(ov) = overview {
        let _ = writeln!(out, "{}", render_metrics_overview(ov));
    }
    let _ = writeln!(
        out,
        "------------------------------------------------------------------"
    );
    let _ = writeln!(out, "Top 流量排行 (dim={}):", dim.as_str());
    if let Some(bd) = breakdown {
        let _ = writeln!(out, "{}", render_metrics_breakdown(bd));
    }
    out
}

#[cfg(test)]
mod metrics_render_tests {
    use super::*;

    #[test]
    fn sparkline_and_metrics_overview_render_cleanly() {
        assert_eq!(render_sparkline(&[0, 50, 100]), "▁▅█");
        let ov = serde_json::json!({
            "enabled": true,
            "active_connections": 4,
            "closed_connections_buffered": 12,
            "db_size_bytes": 4096,
            "db_max_bytes": 52428800,
            "host_physical": {"up_bps": 2048, "down_bps": 10240, "bytes_up": 1048576, "bytes_down": 2097152, "peak_up_bps": 4096, "peak_down_bps": 20480},
            "easytier": {"up_bps": 1024, "down_bps": 5120, "bytes_up": 524288, "bytes_down": 1048576, "peak_up_bps": 2048, "peak_down_bps": 10240},
            "proxy_shared": {"up_bps": 1024, "down_bps": 5120, "bytes_up": 524288, "bytes_down": 1048576, "peak_up_bps": 2048, "peak_down_bps": 10240},
            "proxy_local": {"up_bps": 0, "down_bps": 0, "bytes_up": 0, "bytes_down": 0, "peak_up_bps": 0, "peak_down_bps": 0},
            "series_host": [{"ts": 1, "up_bps": 100, "down_bps": 200}, {"ts": 2, "up_bps": 300, "down_bps": 600}],
            "series_easytier": [],
            "series_proxy": []
        });
        let text = render_metrics_overview(&ov);
        assert!(text.contains("整机物理网卡"), "{text}");
        assert!(text.contains("共享出口代转"), "{text}");
        assert!(text.contains("活跃连接: 4"), "{text}");
    }
}
