//! `easytier-cli` 的 JSON 输出解析。
//!
//! EasyTier 2.7.1 的 `easytier-cli peer -o json` / `route -o json` 各自打印一个
//! JSON 数组（单实例时直接打印数组本身，不做 `{instance, result}` 包装——见上游
//! `src/easytier-cli.rs::print_json_results`）。两个子命令的字段形状不同：
//!
//! ```text
//! peer  : cidr / ipv4 / hostname / cost / lat_ms / loss_rate / rx_bytes /
//!         tx_bytes / tunnel_proto / nat_type / id / version
//! route : ipv4 / hostname / proxy_cidrs / next_hop_ipv4 / next_hop_hostname /
//!         next_hop_lat / path_len / path_latency / ... / version
//! ```
//!
//! 两个形状都有三个坑，解析必须容错：
//!
//! 1. **数值字段是字符串**，未探测到延迟时上游填 `"-"`，不是数字；
//! 2. **`loss_rate` 带百分号**（`"0.0%"`）；
//! 3. **`proxy_cidrs` 是逗号拼接的单个字符串**，不是数组。
//!
//! 子网路由只在 `route` 里有，而对端 ID 只在 `peer` 里有，因此
//! [`routes_from_rows`] 需要拿对端列表按 VIP 反查 `via_peer`。

use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::Deserialize;
use znet_core::{NetError, NetResult};

use crate::provider::{PeerCost, PeerId, PeerInfo};
use crate::routes::SubnetRoute;

/// `easytier-cli peer -o json` 的单行。
///
/// 全部字段用 `String`：上游把延迟、丢包、流量都格式化成字符串，`"-"` 表示尚未探测。
/// 字段缺失一律容忍（上游版本间增删字段不应让整份解析失败）。
#[derive(Debug, Clone, Deserialize)]
struct PeerRow {
    #[serde(default)]
    cidr: String,
    #[serde(default)]
    ipv4: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    cost: String,
    #[serde(default)]
    lat_ms: String,
    #[serde(default)]
    loss_rate: String,
    #[serde(default)]
    nat_type: String,
    #[serde(default)]
    tunnel_proto: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    version: String,
}

/// `easytier-cli route -o json` 的单行。
#[derive(Debug, Clone, Deserialize)]
struct RouteRow {
    #[serde(default)]
    ipv4: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    proxy_cidrs: String,
    #[serde(default)]
    next_hop_hostname: String,
    #[serde(default)]
    path_len: i32,
    #[serde(default)]
    version: String,
}

/// 解析 `easytier-cli peer -o json`。
///
/// 本机自身那一行（`cost == "Local"`）**不进入**结果：它不是对端，
/// 混进对端列表会让 `peer_count` 多 1、并让路由汇总误把本机当发布者。
pub fn parse_peers_json(input: &str) -> NetResult<Vec<PeerInfo>> {
    let rows: Vec<PeerRow> = parse_rows(input, "peer")?;
    Ok(rows.into_iter().filter_map(peer_from_row).collect())
}

/// 解析 `easytier-cli route -o json`。
///
/// `via_peer` 由 `peers` 按 VIP 反查得到（route 行只有 VIP 没有 peer_id）；
/// 查不到时按上游约定填 `0`（未知）。本机行（`path_len == 0`）被跳过。
pub fn parse_routes_json(input: &str, peers: &[PeerInfo]) -> NetResult<Vec<SubnetRoute>> {
    let rows: Vec<RouteRow> = parse_rows(input, "route")?;
    Ok(routes_from_rows(rows, peers))
}

/// 将 route 表中的下一跳信息合并到对端列表。
pub(crate) fn attach_next_hops(input: &str, peers: &mut [PeerInfo]) -> NetResult<()> {
    let rows: Vec<RouteRow> = parse_rows(input, "route")?;
    for row in rows {
        let hop = row.next_hop_hostname.trim();
        if row.path_len <= 0
            || hop.is_empty()
            || ["-", "local", "direct"]
                .iter()
                .any(|v| hop.eq_ignore_ascii_case(v))
        {
            continue;
        }
        let hop_id = peers
            .iter()
            .find(|p| p.hostname.eq_ignore_ascii_case(hop))
            .map(|p| p.peer_id);
        let vip = parse_ip(&row.ipv4);
        if let Some(peer) = peers.iter_mut().find(|p| {
            vip.is_some() && p.vip == vip || !row.hostname.is_empty() && p.hostname == row.hostname
        }) {
            if peer.cost == PeerCost::Relay {
                peer.next_hop_hostname = Some(hop.to_owned());
                peer.next_hop_peer_id = hop_id.filter(|id| *id != 0 && *id != peer.peer_id);
            }
        }
    }
    Ok(())
}

fn routes_from_rows(rows: Vec<RouteRow>, peers: &[PeerInfo]) -> Vec<SubnetRoute> {
    let mut routes = Vec::new();
    for row in rows {
        if row.path_len <= 0 {
            continue;
        }
        let vip = parse_ip(&row.ipv4);
        let via_peer = vip
            .and_then(|vip| peers.iter().find(|p| p.vip == Some(vip)))
            .map(|p| p.peer_id)
            .unwrap_or(0);
        for cidr in parse_cidr_list(&row.proxy_cidrs) {
            routes.push(SubnetRoute::new(cidr, via_peer, vip));
        }
        // 版本不参与子网路由语义。
        let _ = (&row.hostname, &row.next_hop_hostname, &row.version);
    }
    routes
}

fn peer_from_row(row: PeerRow) -> Option<PeerInfo> {
    let cost = PeerCost::from_label(&row.cost);
    if matches!(cost, PeerCost::Local) {
        return None;
    }
    // `id` 解析失败说明这一行不是 peer（例如上游改成表格文本却仍走 json 分支），
    // 直接丢弃，而不是让整次查询失败。
    let peer_id: PeerId = row.id.trim().parse().ok()?;
    let vip = parse_ip(&row.ipv4).or_else(|| parse_ip(&row.cidr));

    let mut peer = PeerInfo::new(peer_id, row.hostname);
    peer.vip = vip;
    peer.cost = cost;
    peer.tunnel_proto = opt_string(&row.tunnel_proto);
    peer.latency_ms = parse_latency_ms(&row.lat_ms);
    peer.loss_rate = parse_loss_rate(&row.loss_rate);
    peer.nat_type = opt_string(&row.nat_type);
    peer.version = opt_string(&row.version);
    Some(peer)
}

fn parse_rows<T: for<'de> Deserialize<'de>>(input: &str, what: &str) -> NetResult<Vec<T>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NetError::Protocol(format!(
            "easytier-cli {what} returned no output"
        )));
    }
    serde_json::from_str(trimmed)
        .map_err(|err| NetError::Protocol(format!("bad easytier-cli {what} json: {err}")))
}

fn parse_ip(raw: &str) -> Option<IpAddr> {
    // `cidr` 字段带前缀（`10.144.0.2/24`），`ipv4` 字段不带；两者都接受。
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    trimmed.parse::<IpNet>().ok().map(|net| net.addr())
}

fn parse_cidr_list(raw: &str) -> Vec<IpNet> {
    raw.split(',')
        .filter_map(|item| item.trim().parse::<IpNet>().ok())
        .collect()
}

/// 延迟是毫秒浮点字符串；`"-"` / 非法值一律当作未探测。
fn parse_latency_ms(raw: &str) -> Option<u32> {
    let value: f64 = raw.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    Some(value.round() as u32)
}

/// 丢包率形如 `"0.0%"`；也接受裸浮点（0.0 ~ 1.0）。
fn parse_loss_rate(raw: &str) -> Option<f32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let (body, is_percent) = match trimmed.strip_suffix('%') {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let value: f32 = body.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    Some(if is_percent { value / 100.0 } else { value })
}

fn opt_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("unknown") {
        return None;
    }
    Some(trimmed.to_owned())
}

/// 把路由里发布默认路由的对端标记为 L3 出口节点。
///
/// EasyTier 的 `peer` 输出不带 `exit_node` 标志，但出口节点会向组网发布
/// `0.0.0.0/0`（或 `/1` 对半接管）——据此推断即可，不需要额外 RPC。
pub fn mark_exit_nodes(peers: &mut [PeerInfo], routes: &[SubnetRoute]) {
    for peer in peers.iter_mut() {
        peer.is_exit_node = routes
            .iter()
            .any(|route| route.via_peer == peer.peer_id && route.is_capture());
    }
}

/// 把子网路由挂回各自的对端，便于 [`crate::EasyTierProvider::peers`] 一并返回。
pub fn attach_subnets(peers: &mut [PeerInfo], routes: &[SubnetRoute]) {
    for route in routes {
        if let Some(peer) = peers.iter_mut().find(|p| p.peer_id == route.via_peer) {
            if !peer.subnet_routes.contains(&route.cidr) {
                peer.subnet_routes.push(route.cidr);
            }
        }
    }
}

/// 本机节点实时信息（来自 `easytier-cli -o json node`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalNodeInfo {
    /// 实时虚拟 IP（静态或 DHCP 分配，含前缀，如 `10.144.144.10/24`）。
    pub vip: Option<IpNet>,
    /// 实例名 / 主机名。
    pub hostname: Option<String>,
    /// 上游版本号。
    pub version: Option<String>,
    /// NAT 类型。
    pub nat_type: Option<String>,
}

/// 解析 `easytier-cli node -o json` 输出。
///
/// 兼容 EasyTier 2.6/2.7 两种 JSON 形状：
/// - 单个对象：`{"ipv4_addr":"10.144.0.3/24","hostname":"...","version":"..."}`
/// - 对象数组：`[{"ipv4":"10.144.0.3/24",...}]` 或 `[{"ipv4_addr":"10.144.0.3/24",...}]`
pub fn parse_node_info(input: &str) -> NetResult<LocalNodeInfo> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(LocalNodeInfo::default());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|err| NetError::Protocol(format!("invalid easytier-cli node json: {err}")))?;
    let obj = match &value {
        serde_json::Value::Object(map) => Some(map),
        serde_json::Value::Array(arr) => arr.first().and_then(|v| v.as_object()),
        _ => None,
    };
    let Some(map) = obj else {
        return Ok(LocalNodeInfo::default());
    };
    let get_str = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some(s) = map.get(*key).and_then(|v| v.as_str()) {
                if let Some(clean) = opt_string(s) {
                    return Some(clean);
                }
            }
        }
        None
    };
    let vip = get_str(&["ipv4_addr", "ipv4"]).and_then(|raw| raw.parse::<IpNet>().ok());
    let hostname = get_str(&["hostname"]);
    let version = get_str(&["version"]);
    let nat_type = map
        .get("stun_info")
        .and_then(|v| v.as_object())
        .and_then(|stun| stun.get("udp_nat_type"))
        .and_then(|v| v.as_str())
        .and_then(opt_string)
        .or_else(|| get_str(&["nat_type", "udp_nat_type"]));
    Ok(LocalNodeInfo {
        vip,
        hostname,
        version,
        nat_type,
    })
}

/// 解析 `easytier-cli node -o json` 里的本机 VIP（`ipv4` / `ipv4_addr` 形如 `"10.144.0.3/24"`）。
pub fn parse_node_ipv4(input: &str) -> NetResult<Option<IpNet>> {
    Ok(parse_node_info(input)?.vip)
}

/// 无实际用途，仅为让 `SocketAddr` 参与诊断用的类型别名占位保持可读。
#[allow(dead_code)]
pub(crate) type RpcAddr = SocketAddr;

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实 `easytier-cli peer -o json` 输出（2.7.1，两节点组网，含本机行）。
    const PEER_JSON: &str = r#"[
  {
    "cidr": "10.144.0.3/24",
    "ipv4": "10.144.0.3",
    "hostname": "mac-a",
    "cost": "Local",
    "lat_ms": "-",
    "loss_rate": "-",
    "rx_bytes": "-",
    "tx_bytes": "-",
    "tunnel_proto": "-",
    "nat_type": "Unknown",
    "id": "16640299489933177212",
    "version": "2.7.1-0d9c52b"
  },
  {
    "cidr": "10.144.0.2/24",
    "ipv4": "10.144.0.2",
    "hostname": "router",
    "cost": "P2p",
    "lat_ms": "3.1",
    "loss_rate": "0.0%",
    "rx_bytes": "12.5 KiB",
    "tx_bytes": "3.2 KiB",
    "tunnel_proto": "udp",
    "nat_type": "PortRestricted",
    "id": "2233445566778899",
    "version": "2.7.1-0d9c52b"
  },
  {
    "cidr": "10.144.0.4/24",
    "ipv4": "10.144.0.4",
    "hostname": "nas",
    "cost": "Relay",
    "lat_ms": "18.7",
    "loss_rate": "1.5%",
    "rx_bytes": "1.1 MiB",
    "tx_bytes": "900 B",
    "tunnel_proto": "tcp",
    "nat_type": "Symmetric",
    "id": "998877665544332211",
    "version": "2.7.1-0d9c52b"
  }
]"#;

    /// 真实 `easytier-cli route -o json` 输出（同一组网）。
    const ROUTE_JSON: &str = r#"[
  {
    "ipv4": "10.144.0.3",
    "hostname": "mac-a",
    "proxy_cidrs": "",
    "next_hop_ipv4": "-",
    "next_hop_hostname": "Local",
    "next_hop_lat": 0.0,
    "path_len": 0,
    "path_latency": 0,
    "next_hop_ipv4_lat_first": "-",
    "next_hop_hostname_lat_first": "Local",
    "path_len_lat_first": 0,
    "path_latency_lat_first": 0,
    "version": "2.7.1-0d9c52b"
  },
  {
    "ipv4": "10.144.0.2",
    "hostname": "router",
    "proxy_cidrs": "192.168.1.0/24",
    "next_hop_ipv4": "DIRECT",
    "next_hop_hostname": "DIRECT",
    "next_hop_lat": 3.1,
    "path_len": 1,
    "path_latency": 3,
    "next_hop_ipv4_lat_first": "DIRECT",
    "next_hop_hostname_lat_first": "DIRECT",
    "path_len_lat_first": 1,
    "path_latency_lat_first": 4,
    "version": "2.7.1-0d9c52b"
  },
  {
    "ipv4": "10.144.0.4",
    "hostname": "nas",
    "proxy_cidrs": "172.20.0.0/16,0.0.0.0/0",
    "next_hop_ipv4": "10.144.0.2",
    "next_hop_hostname": "router",
    "next_hop_lat": 18.7,
    "path_len": 2,
    "path_latency": 22,
    "next_hop_ipv4_lat_first": "10.144.0.2",
    "next_hop_hostname_lat_first": "router",
    "path_len_lat_first": 2,
    "path_latency_lat_first": 23,
    "version": "2.7.1-0d9c52b"
  }
]"#;

    #[test]
    fn parses_real_peer_json() {
        let peers = parse_peers_json(PEER_JSON).unwrap();
        assert_eq!(peers.len(), 2, "the local row must be filtered out");
        assert_eq!(peers[0].peer_id, 2233445566778899);
        assert_eq!(peers[0].hostname, "router");
        assert_eq!(peers[0].vip, Some("10.144.0.2".parse().unwrap()));
        assert_eq!(peers[0].cost, PeerCost::P2p);
        assert_eq!(peers[0].tunnel_proto.as_deref(), Some("udp"));
        assert_eq!(peers[0].latency_ms, Some(3));
        assert_eq!(peers[0].loss_rate, Some(0.0));
        assert_eq!(peers[0].nat_type.as_deref(), Some("PortRestricted"));
        assert_eq!(peers[0].version.as_deref(), Some("2.7.1-0d9c52b"));

        assert_eq!(peers[1].cost, PeerCost::Relay);
        assert_eq!(peers[1].loss_rate, Some(0.015));
        assert!(!peers[1].is_exit_node);
    }

    #[test]
    fn next_hops_round_trip_and_ignore_direct_markers() {
        let mut peers = parse_peers_json(PEER_JSON).unwrap();
        attach_next_hops(ROUTE_JSON, &mut peers).unwrap();
        assert_eq!(peers[0].next_hop_hostname, None);
        assert_eq!(peers[1].next_hop_hostname.as_deref(), Some("router"));
        assert_eq!(peers[1].next_hop_peer_id, Some(peers[0].peer_id));
        let json = serde_json::to_string(&peers[1]).unwrap();
        assert_eq!(serde_json::from_str::<PeerInfo>(&json).unwrap(), peers[1]);
        let old = serde_json::to_string(&PeerInfo::new(1, "old")).unwrap();
        assert!(!old.contains("next_hop"));
        assert_eq!(
            serde_json::from_str::<PeerInfo>(&old)
                .unwrap()
                .next_hop_peer_id,
            None
        );
    }

    #[test]
    fn parses_real_route_json_and_resolves_via_peer() {
        let peers = parse_peers_json(PEER_JSON).unwrap();
        let routes = parse_routes_json(ROUTE_JSON, &peers).unwrap();
        let cidrs: Vec<String> = routes.iter().map(|r| r.cidr.to_string()).collect();
        assert_eq!(cidrs, ["192.168.1.0/24", "172.20.0.0/16", "0.0.0.0/0"]);
        assert_eq!(routes[0].via_peer, 2233445566778899);
        assert_eq!(routes[1].via_peer, 998877665544332211);
        assert_eq!(routes[1].via_vip, Some("10.144.0.4".parse().unwrap()));
    }

    #[test]
    fn exit_node_is_inferred_from_default_route() {
        let mut peers = parse_peers_json(PEER_JSON).unwrap();
        let routes = parse_routes_json(ROUTE_JSON, &peers).unwrap();
        mark_exit_nodes(&mut peers, &routes);
        attach_subnets(&mut peers, &routes);

        assert!(!peers[0].is_exit_node);
        assert!(peers[1].is_exit_node, "nas publishes 0.0.0.0/0");
        assert_eq!(peers[0].subnet_routes.len(), 1);
        assert_eq!(peers[1].subnet_routes.len(), 2);
    }

    #[test]
    fn unknown_peer_falls_back_to_zero() {
        // 对端列表为空（例如刚启动、还没拉到 peer 表）时路由依然可用。
        let routes = parse_routes_json(ROUTE_JSON, &[]).unwrap();
        assert_eq!(routes.len(), 3);
        assert!(routes.iter().all(|r| r.via_peer == 0));
        assert_eq!(routes[0].via_vip, Some("10.144.0.2".parse().unwrap()));
    }

    #[test]
    fn tolerates_partial_fields_and_placeholders() {
        let json = r#"[
          {"id": "42", "hostname": "sparse"},
          {"id": "43", "hostname": "probe", "lat_ms": "-", "loss_rate": "-", "nat_type": "-"}
        ]"#;
        let peers = parse_peers_json(json).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].vip, None);
        assert_eq!(peers[0].latency_ms, None);
        assert_eq!(peers[1].nat_type, None);
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_peers_json("not json").unwrap_err();
        assert!(matches!(err, NetError::Protocol(_)), "got {err}");
        let err = parse_peers_json("  ").unwrap_err();
        assert!(err.to_string().contains("no output"));
        let err = parse_routes_json("{", &[]).unwrap_err();
        assert!(err.to_string().contains("bad easytier-cli route json"));
    }

    #[test]
    fn parses_node_ipv4() {
        let json = r#"[{"ipv4": "10.144.0.3/24", "hostname": "mac-a"}]"#;
        assert_eq!(
            parse_node_ipv4(json).unwrap(),
            Some("10.144.0.3/24".parse().unwrap())
        );
        assert_eq!(parse_node_ipv4("[]").unwrap(), None);
    }

    #[test]
    fn unit_parsers_are_defensive() {
        assert_eq!(parse_latency_ms("-"), None);
        assert_eq!(parse_latency_ms("-1"), None);
        assert_eq!(parse_latency_ms("12.6"), Some(13));
        assert_eq!(parse_loss_rate("2%"), Some(0.02));
        assert_eq!(parse_loss_rate("0.25"), Some(0.25));
        assert_eq!(parse_loss_rate("-"), None);
        assert_eq!(parse_cidr_list(" a , ,b"), Vec::<IpNet>::new());
        assert_eq!(parse_ip("10.0.0.1/24"), Some("10.0.0.1".parse().unwrap()));
    }
}
