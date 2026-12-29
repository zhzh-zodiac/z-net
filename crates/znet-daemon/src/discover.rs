//! 当前活跃应用与网站发现（用于「一键捕获分流」）。
//!
//! 聚合四类数据源：
//! 1. 当前活跃代理连接（`ConnectionRegistry`）；
//! 2. 最近已关闭连接缓冲（`MetricsEngine::closed_connections`）；
//! 3. 本次会话的进程与根域名流量统计（`MetricsEngine::breakdown`）；
//! 4. 本机操作系统当前持有网络 socket 的进程（`znet_platform::list_active_network_processes`）。
//!
//! 合并去重后直接给出推荐的 `PROCESS-NAME,...` / `DOMAIN-SUFFIX,...` 规则，
//! 让 UI 只需勾选与选择目标出口即可一键写入并热生效。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use znet_platform::ProcessMatch;

use crate::conns::ConnectionSnapshot;
use crate::metrics::engine::now_unix_secs;
use crate::metrics::{
    extract_host_from_target, root_domain_of, BreakdownQuery, BreakdownSort,
    ClosedConnectionRecord, MetricDimension, TimeRange, TrafficOrigin, OTHER_BUCKET_KEY,
};
use crate::state::DaemonState;

/// 发现的活跃应用 / 进程条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredApp {
    /// 展示名与 `PROCESS-NAME` 匹配名（macOS 优先取 `.app` bundle 名）。
    pub name: String,
    /// 推荐写入的规则文本（如 `PROCESS-NAME,Cursor`）。
    pub rule: String,
    /// 可执行文件绝对路径（系统枚举可得时提供）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// 当前活跃连接数。
    pub active_conns: usize,
    /// 本次会话/近期累计连接数。
    pub recent_conns: u64,
    /// 当前主要出口线路（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_outbound: Option<String>,
    /// 数据来源标签：`active_conn` / `recent` / `system`。
    pub sources: Vec<String>,
    /// 是否属于操作系统后台守护进程（UI 默认折叠/不勾选，避免干扰）。
    pub is_system: bool,
}

/// 发现的活跃网站 / 根域名条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDomain {
    /// 归并后的根域名（如 `github.com`）。
    pub domain: String,
    /// 推荐写入的规则文本（如 `DOMAIN-SUFFIX,github.com`）。
    pub rule: String,
    /// 观测到的子域名或完整域名样例（最多 5 条，便于用户确认）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subdomains: Vec<String>,
    /// 当前活跃连接数。
    pub active_conns: usize,
    /// 本次会话/近期累计连接数。
    pub recent_conns: u64,
    /// 当前主要出口线路（如有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_outbound: Option<String>,
    /// 数据来源标签：`active_conn` / `recent` / `browser_tab`。
    pub sources: Vec<String>,
}

/// `discover-active` 控制命令的返回快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTargetsSnapshot {
    pub apps: Vec<DiscoveredApp>,
    pub domains: Vec<DiscoveredDomain>,
}

/// 采集当前 daemon 状态与本机活跃网络进程，生成发现快照。
pub fn discover_active_targets(state: &DaemonState) -> ActiveTargetsSnapshot {
    let active_conns = state.connections_snapshot();
    let closed_conns = state.closed_connections(500);
    let active_counts = state.registry().active_dim_counts();

    let now_ts = now_unix_secs();
    let session_processes = state
        .metrics()
        .breakdown(
            &BreakdownQuery {
                dim: MetricDimension::Process,
                range: TimeRange::Session,
                origin: Some(TrafficOrigin::Local),
                outbound: None,
                limit: 200,
                sort: BreakdownSort::Conns,
            },
            now_ts,
            &active_counts,
        )
        .items;
    let session_domains = state
        .metrics()
        .breakdown(
            &BreakdownQuery {
                dim: MetricDimension::Domain,
                range: TimeRange::Session,
                origin: Some(TrafficOrigin::Local),
                outbound: None,
                limit: 300,
                sort: BreakdownSort::Conns,
            },
            now_ts,
            &active_counts,
        )
        .items;
    let system_processes = znet_platform::list_active_network_processes();

    discover_from_sources(
        &active_conns,
        &closed_conns,
        &session_processes,
        &session_domains,
        &system_processes,
    )
}

#[derive(Default)]
struct AppAcc {
    name: String,
    executable: Option<String>,
    active_conns: usize,
    recent_conns: u64,
    current_outbound: Option<String>,
    sources: BTreeSet<String>,
    is_system: bool,
}

#[derive(Default)]
struct DomainAcc {
    domain: String,
    subdomains: BTreeSet<String>,
    active_conns: usize,
    recent_conns: u64,
    current_outbound: Option<String>,
    sources: BTreeSet<String>,
}

/// 纯函数聚合（便于单测与离线验证）。
pub fn discover_from_sources(
    active_conns: &[ConnectionSnapshot],
    closed_conns: &[ClosedConnectionRecord],
    session_processes: &[crate::metrics::BreakdownItem],
    session_domains: &[crate::metrics::BreakdownItem],
    system_processes: &[ProcessMatch],
) -> ActiveTargetsSnapshot {
    let mut apps: BTreeMap<String, AppAcc> = BTreeMap::new();
    let mut domains: BTreeMap<String, DomainAcc> = BTreeMap::new();

    // 1. 活跃连接
    for conn in active_conns {
        if conn.origin != TrafficOrigin::Local {
            continue;
        }
        if let Some(proc_name) = conn
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !is_self_process(proc_name) {
                let key = proc_name.to_ascii_lowercase();
                let entry = apps.entry(key).or_insert_with(|| AppAcc {
                    name: proc_name.to_owned(),
                    is_system: is_system_process(proc_name, None),
                    ..Default::default()
                });
                entry.active_conns += 1;
                entry.recent_conns += 1;
                entry.sources.insert("active_conn".to_owned());
                if entry.current_outbound.is_none() {
                    entry.current_outbound = conn.outbound.clone();
                }
            }
        }
        if let Some(host) = extract_valid_domain(conn.domain.as_deref(), &conn.target) {
            record_domain(
                &mut domains,
                &host,
                true,
                1,
                conn.outbound.as_deref(),
                "active_conn",
            );
        }
    }

    // 2. 最近已关闭连接
    for conn in closed_conns {
        if conn.origin != TrafficOrigin::Local {
            continue;
        }
        if let Some(proc_name) = conn
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !is_self_process(proc_name) {
                let key = proc_name.to_ascii_lowercase();
                let entry = apps.entry(key).or_insert_with(|| AppAcc {
                    name: proc_name.to_owned(),
                    is_system: is_system_process(proc_name, None),
                    ..Default::default()
                });
                entry.recent_conns += 1;
                entry.sources.insert("recent".to_owned());
                if entry.current_outbound.is_none() {
                    entry.current_outbound = conn.outbound.clone();
                }
            }
        }
        if let Some(host) = extract_valid_domain(conn.domain.as_deref(), &conn.target) {
            record_domain(
                &mut domains,
                &host,
                false,
                1,
                conn.outbound.as_deref(),
                "recent",
            );
        }
    }

    // 3. 本次会话统计（补充已滚出环形缓冲的进程和域名）
    for item in session_processes {
        let proc_name = item.key.trim();
        if proc_name.is_empty() || proc_name == OTHER_BUCKET_KEY || is_self_process(proc_name) {
            continue;
        }
        let key = proc_name.to_ascii_lowercase();
        let entry = apps.entry(key).or_insert_with(|| AppAcc {
            name: proc_name.to_owned(),
            is_system: is_system_process(proc_name, None),
            ..Default::default()
        });
        entry.recent_conns = entry.recent_conns.max(item.total_conns);
        entry.sources.insert("recent".to_owned());
        if entry.current_outbound.is_none() {
            entry.current_outbound = item.primary_outbound.clone();
        }
    }

    let mut session_domain_totals = BTreeMap::new();
    for item in session_domains {
        let raw = item.key.trim();
        if raw.is_empty() || raw == OTHER_BUCKET_KEY {
            continue;
        }
        if let Some(host) = normalize_valid_domain(raw) {
            record_domain(
                &mut domains,
                &host,
                false,
                0,
                item.primary_outbound.as_deref(),
                "recent",
            );
            *session_domain_totals
                .entry(capture_domain_of(&host))
                .or_insert(0) += item.total_conns;
        }
    }
    for (root, total_conns) in session_domain_totals {
        if let Some(entry) = domains.get_mut(&root) {
            entry.recent_conns = entry.recent_conns.max(total_conns);
        }
    }

    // 4. 操作系统当前持有网络 socket 的进程
    for proc_match in system_processes {
        let display = proc_match.display_name();
        let proc_name = display.trim();
        if proc_name.is_empty() || is_self_process(proc_name) {
            continue;
        }
        let exec_str = proc_match.executable.to_string_lossy().into_owned();
        let sys = is_system_process(proc_name, Some(&exec_str));
        let key = proc_name.to_ascii_lowercase();
        let entry = apps.entry(key).or_insert_with(|| AppAcc {
            name: proc_name.to_owned(),
            executable: Some(exec_str.clone()),
            is_system: sys,
            ..Default::default()
        });
        if entry.executable.is_none() {
            entry.executable = Some(exec_str);
        }
        // 系统路径判定更准确，若系统进程表给出明确路径则同步标记
        if sys {
            entry.is_system = true;
        }
        entry.sources.insert("system".to_owned());
    }

    let mut app_list: Vec<DiscoveredApp> = apps
        .into_values()
        .map(|acc| {
            let rule = format!("PROCESS-NAME,{}", acc.name);
            DiscoveredApp {
                name: acc.name,
                rule,
                executable: acc.executable,
                active_conns: acc.active_conns,
                recent_conns: acc.recent_conns,
                current_outbound: acc.current_outbound,
                sources: acc.sources.into_iter().collect(),
                is_system: acc.is_system,
            }
        })
        .collect();

    app_list.sort_by(|a, b| {
        a.is_system
            .cmp(&b.is_system)
            .then_with(|| b.active_conns.cmp(&a.active_conns))
            .then_with(|| b.recent_conns.cmp(&a.recent_conns))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });

    let mut domain_list: Vec<DiscoveredDomain> = domains
        .into_values()
        .map(|acc| {
            let kind = if SHARED_HOSTING_SUFFIXES.contains(&acc.domain.as_str()) {
                "DOMAIN"
            } else {
                "DOMAIN-SUFFIX"
            };
            let rule = format!("{kind},{}", acc.domain);
            let subdomains = acc
                .subdomains
                .into_iter()
                .filter(|sub| sub != &acc.domain)
                .take(5)
                .collect();
            DiscoveredDomain {
                domain: acc.domain,
                rule,
                subdomains,
                active_conns: acc.active_conns,
                recent_conns: acc.recent_conns,
                current_outbound: acc.current_outbound,
                sources: acc.sources.into_iter().collect(),
            }
        })
        .collect();

    domain_list.sort_by(|a, b| {
        b.active_conns
            .cmp(&a.active_conns)
            .then_with(|| b.recent_conns.cmp(&a.recent_conns))
            .then_with(|| a.domain.cmp(&b.domain))
    });

    ActiveTargetsSnapshot {
        apps: app_list,
        domains: domain_list,
    }
}

// Keep this list in sync with apps/flutter/lib/browser_tabs.dart.
const SHARED_HOSTING_SUFFIXES: &[&str] = &[
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "fly.dev",
    "onrender.com",
    "supabase.co",
    "r2.dev",
    "hf.space",
    "notion.site",
    "myshopify.com",
    "blogspot.com",
    "wordpress.com",
    "tumblr.com",
    "medium.com",
];

fn capture_domain_of(host: &str) -> String {
    for suffix in SHARED_HOSTING_SUFFIXES {
        if let Some(prefix) = host.strip_suffix(suffix).and_then(|s| s.strip_suffix('.')) {
            let tenant = prefix.rsplit('.').next().unwrap_or(prefix);
            return format!("{tenant}.{suffix}");
        }
    }
    root_domain_of(host)
}

fn record_domain(
    domains: &mut BTreeMap<String, DomainAcc>,
    host: &str,
    is_active: bool,
    conn_count: u64,
    outbound: Option<&str>,
    source: &str,
) {
    let root = capture_domain_of(host);
    if root.is_empty() || !root.contains('.') {
        return;
    }
    let entry = domains.entry(root.clone()).or_insert_with(|| DomainAcc {
        domain: root,
        ..Default::default()
    });
    if is_active {
        entry.active_conns += 1;
    }
    entry.recent_conns += conn_count;
    entry.subdomains.insert(host.to_owned());
    entry.sources.insert(source.to_owned());
    if entry.current_outbound.is_none() {
        if let Some(ob) = outbound.map(str::trim).filter(|s| !s.is_empty()) {
            entry.current_outbound = Some(ob.to_owned());
        }
    }
}

fn extract_valid_domain(domain: Option<&str>, target: &str) -> Option<String> {
    if let Some(d) = domain {
        if let Some(valid) = normalize_valid_domain(d) {
            return Some(valid);
        }
    }
    let host = extract_host_from_target(target);
    normalize_valid_domain(&host)
}

fn normalize_valid_domain(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if host.ends_with(".local")
        || host.ends_with(".arpa")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return None;
    }
    Some(host)
}

/// 排除 z-net 自身与底层组网进程，避免用户误勾选导致路由回环。
fn is_self_process(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "znet-daemon"
            | "znetd"
            | "znet-cli"
            | "z-net"
            | "znet_flutter"
            | "easytier-core"
            | "easytier-cli"
    )
}

/// 判断是否属于系统级后台守护进程。
fn is_system_process(name: &str, executable: Option<&str>) -> bool {
    if let Some(exec) = executable {
        let is_app_bundle = exec.contains(".app/");
        if !is_app_bundle
            && (exec.starts_with("/System/Library/")
                || exec.starts_with("/usr/libexec/")
                || exec.starts_with("/usr/sbin/")
                || exec.starts_with("/sbin/")
                || exec.starts_with("/Library/Apple/"))
        {
            return true;
        }
    }
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "mdnsresponder"
            | "trustd"
            | "apsd"
            | "cloudd"
            | "nsurlsessiond"
            | "rapportd"
            | "sharingd"
            | "identityservicesd"
            | "airportd"
            | "configd"
            | "symptomsd"
            | "networkserviceproxy"
            | "launchd"
            | "kernel_task"
            | "timed"
            | "ocspd"
            | "nesessionmanager"
            | "netbiosd"
            | "locationd"
            | "parsecd"
            | "suggestd"
            | "akd"
            | "amfid"
            | "syspolicyd"
            | "commcenter"
            | "wifiagent"
            | "svchost.exe"
            | "system"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::BreakdownItem;
    use std::path::PathBuf;

    fn active_conn(
        target: &str,
        domain: Option<&str>,
        process: Option<&str>,
        outbound: Option<&str>,
    ) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: 1,
            target: target.to_owned(),
            protocol: "tcp".to_owned(),
            domain: domain.map(str::to_owned),
            dst_ip: None,
            scene: None,
            outbound: outbound.map(str::to_owned),
            member: None,
            interface: None,
            peer: None,
            process_name: process.map(str::to_owned),
            rule: None,
            origin: TrafficOrigin::Local,
            opened_millis: 1000,
            bytes_up: 100,
            bytes_down: 200,
            speed_up_bps: 0,
            speed_down_bps: 0,
            dial_latency_ms: None,
        }
    }

    #[test]
    fn discovers_shared_hosting_domains_at_tenant_scope() {
        let active = [
            "alice.github.io",
            "sub.alice.github.io",
            "github.io",
            "foo.vercel.app",
        ]
        .map(|host| active_conn(host, Some(host), None, None));
        let snap = discover_from_sources(&active, &[], &[], &[], &[]);

        assert_eq!(snap.domains.len(), 3);
        assert_eq!(snap.domains[0].rule, "DOMAIN-SUFFIX,alice.github.io");
        assert_eq!(snap.domains[0].active_conns, 2);
        assert_eq!(snap.domains[0].subdomains, ["sub.alice.github.io"]);
        assert_eq!(snap.domains[1].rule, "DOMAIN-SUFFIX,foo.vercel.app");
        assert_eq!(snap.domains[2].rule, "DOMAIN,github.io");
        assert!(snap.domains[2].subdomains.is_empty());
    }

    #[test]
    fn merges_dedups_and_classifies_apps_and_domains() {
        let active = vec![
            active_conn(
                "api.github.com:443",
                Some("api.github.com"),
                Some("Cursor"),
                Some("jp-01"),
            ),
            active_conn(
                "gist.github.com:443",
                Some("gist.github.com"),
                Some("Cursor"),
                Some("jp-01"),
            ),
            active_conn("1.1.1.1:443", None, Some("znet-daemon"), Some("direct")),
        ];
        let first_closed = ClosedConnectionRecord {
            id: 2,
            protocol: "tcp".to_owned(),
            target: "chat.openai.com:443".to_owned(),
            domain: Some("chat.openai.com".to_owned()),
            dst_ip: None,
            scene: None,
            outbound: Some("us-01".to_owned()),
            peer: None,
            process_name: Some("Google Chrome".to_owned()),
            rule: None,
            origin: TrafficOrigin::Local,
            opened_millis: 500,
            closed_millis: 900,
            bytes_up: 50,
            bytes_down: 100,
            dial_latency_ms: Some(40),
            close_reason: None,
        };
        let closed = [
            first_closed.clone(),
            ClosedConnectionRecord {
                id: 3,
                ..first_closed
            },
        ];
        let session_procs = vec![BreakdownItem {
            key: "Slack".to_owned(),
            bytes_up: 10,
            bytes_down: 20,
            total_bytes: 30,
            share_pct: 5.0,
            up_bps: 0,
            down_bps: 0,
            peak_up_bps: 0,
            peak_down_bps: 0,
            active_conns: 0,
            total_conns: 4,
            fail_count: 0,
            avg_dial_ms: None,
            last_rtt_ms: None,
            billing_bytes_up: None,
            billing_bytes_down: None,
            billing_reset_at: None,
            primary_outbound: Some("direct".to_owned()),
        }];
        let system_procs = vec![
            ProcessMatch::new(
                100,
                "Cursor",
                PathBuf::from("/Applications/Cursor.app/Contents/MacOS/Cursor"),
            ),
            ProcessMatch::new(
                101,
                "mDNSResponder",
                PathBuf::from("/usr/sbin/mDNSResponder"),
            ),
            ProcessMatch::new(
                102,
                "easytier-core",
                PathBuf::from("/usr/local/bin/easytier-core"),
            ),
        ];

        let snap = discover_from_sources(&active, &closed, &session_procs, &[], &system_procs);

        // znet-daemon 和 easytier-core 被彻底过滤
        let app_names: Vec<&str> = snap.apps.iter().map(|a| a.name.as_str()).collect();
        assert!(!app_names.contains(&"znet-daemon"));
        assert!(!app_names.contains(&"easytier-core"));
        assert!(app_names.contains(&"Cursor"));
        assert!(app_names.contains(&"Google Chrome"));
        assert!(app_names.contains(&"Slack"));
        assert!(app_names.contains(&"mDNSResponder"));

        // 非系统进程排在系统进程之前，且活跃连接多的排前面
        assert_eq!(snap.apps[0].name, "Cursor");
        assert_eq!(snap.apps[0].rule, "PROCESS-NAME,Cursor");
        assert_eq!(snap.apps[0].active_conns, 2);
        assert!(!snap.apps[0].is_system);
        assert_eq!(snap.apps.last().unwrap().name, "mDNSResponder");
        assert!(snap.apps.last().unwrap().is_system);

        // 域名归并到根域名，并过滤纯 IP
        assert_eq!(snap.domains.len(), 2);
        assert_eq!(snap.domains[0].domain, "github.com");
        assert_eq!(snap.domains[0].rule, "DOMAIN-SUFFIX,github.com");
        assert_eq!(snap.domains[0].active_conns, 2);
        assert!(snap.domains[0]
            .subdomains
            .contains(&"api.github.com".to_owned()));
        assert!(snap.domains[0]
            .subdomains
            .contains(&"gist.github.com".to_owned()));
        assert_eq!(snap.domains[1].domain, "openai.com");
        assert_eq!(snap.domains[1].rule, "DOMAIN-SUFFIX,openai.com");
        assert_eq!(snap.domains[1].recent_conns, 2);

        let session_domains = [
            BreakdownItem {
                key: "chat.openai.com".to_owned(),
                total_conns: 3,
                ..session_procs[0].clone()
            },
            BreakdownItem {
                key: "api.openai.com".to_owned(),
                total_conns: 2,
                ..session_procs[0].clone()
            },
        ];
        let snap = discover_from_sources(&active, &closed, &[], &session_domains, &[]);
        assert_eq!(snap.domains[1].recent_conns, 5);
    }
}
