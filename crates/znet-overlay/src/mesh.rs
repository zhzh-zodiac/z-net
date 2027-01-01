//! Read-only UI projections from EasyTier. Never retain verbose connection
//! objects (addresses, configuration, authentication material) or log raw JSON.
use std::collections::HashMap;

use serde::Deserialize;
use znet_core::{NetError, NetResult};

use crate::{MeshNeighbor, MeshReport, MeshRoute, PeerCost, PeerId, PeerInfo};

#[derive(Deserialize)]
struct VerbosePeer {
    route: Option<Route>,
}

#[derive(Deserialize)]
struct Route {
    peer_id: PeerId,
    next_hop_peer_id: Option<PeerId>,
    cost: Option<u32>,
    next_hop_peer_id_latency_first: Option<PeerId>,
    cost_latency_first: Option<u32>,
}

impl Route {
    fn selected(&self, latency_first: bool) -> (Option<u32>, Option<PeerId>) {
        if latency_first {
            (self.cost_latency_first, self.next_hop_peer_id_latency_first)
        } else {
            (self.cost, self.next_hop_peer_id)
        }
    }
}

/// A P2P connection and a route via another peer can coexist. Select the
/// strategy of the running child, not the configuration of a pending restart.
pub(crate) fn attach_routes(
    peers: &mut [PeerInfo],
    verbose: Option<&str>,
    latency_first: Option<bool>,
) {
    let mut ids = HashMap::new();
    for p in peers.iter() {
        ids.entry(p.peer_id)
            .and_modify(|unique| *unique = None)
            .or_insert(Some(p.cost == PeerCost::P2p));
    }
    let mut routes = HashMap::new();
    if let Some(rows) = verbose.and_then(|s| serde_json::from_str::<Vec<VerbosePeer>>(s).ok()) {
        for r in rows.into_iter().filter_map(|row| row.route) {
            let selected = match latency_first {
                Some(policy) => Some(r.selected(policy)),
                None if r.selected(false) == r.selected(true) => Some(r.selected(false)),
                None => None,
            };
            routes
                .entry(r.peer_id)
                .and_modify(|existing| {
                    if *existing != selected {
                        *existing = None
                    }
                })
                .or_insert(selected);
        }
    }
    let names: HashMap<_, _> = peers
        .iter()
        .map(|p| (p.peer_id, p.hostname.clone()))
        .collect();
    for p in peers {
        let id = p.peer_id;
        p.mesh_route =
            if id == 0 || ids[&id].is_none() {
                MeshRoute::Unknown
            } else {
                match routes.get(&id).copied() {
                    Some(Some((Some(1), Some(next)))) if next == id && p.cost == PeerCost::P2p => {
                        MeshRoute::Direct
                    }
                    Some(Some((Some(2..), next))) => {
                        // A missing/unresolved hop is still a known indirect route.
                        // The local row was removed from peers before this join.
                        MeshRoute::Relay(next.filter(|hop| {
                            *hop != 0 && *hop != id && ids.get(hop) == Some(&Some(true))
                        }))
                    }
                    // Older CLIs may not support verbose JSON. Never display an
                    // inferred host-name match as an actual hop.
                    None if latency_first == Some(false) => match p.cost {
                        PeerCost::P2p => MeshRoute::Direct,
                        PeerCost::Relay => MeshRoute::Relay(None),
                        _ => MeshRoute::Unknown,
                    },
                    _ => MeshRoute::Unknown,
                }
            };
        // Legacy display fields follow the proven ID. Names are never keys.
        p.next_hop_peer_id = match p.mesh_route {
            MeshRoute::Relay(hop) => hop,
            _ => None,
        };
        p.next_hop_hostname = p
            .next_hop_peer_id
            .and_then(|hop| names.get(&hop).filter(|name| !name.is_empty()).cloned());
    }
}

#[derive(Deserialize)]
struct Report {
    #[serde(flatten)]
    node: Node,
    // Required: a missing list must not be turned into a valid empty report.
    direct_peers: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    node_id: String,
    hostname: Option<String>,
    ipv4: Option<String>,
    latency_ms: Option<u32>,
}

fn bad_report() -> NetError {
    NetError::Protocol("invalid peer-center response".into())
}

fn decimal_id(value: &str) -> NetResult<String> {
    value
        .parse::<PeerId>()
        .ok()
        .filter(|id| *id != 0)
        .map(|id| id.to_string())
        .ok_or_else(bad_report)
}

/// Preserve direction, repeated measurements and null RTTs. The UI merges
/// matching records by ID and labels conflicting values instead of guessing.
pub(crate) fn parse_center(input: &str) -> NetResult<Vec<MeshReport>> {
    let rows = serde_json::from_str::<Vec<Report>>(input).map_err(|_| bad_report())?;
    rows.into_iter()
        .map(|r| {
            let node_id = decimal_id(&r.node.node_id)?;
            let mut direct_peers = Vec::with_capacity(r.direct_peers.len());
            for p in r.direct_peers {
                let id = decimal_id(&p.node_id)?;
                if id == node_id {
                    continue;
                }
                direct_peers.push(MeshNeighbor {
                    node_id: id,
                    hostname: p.hostname.unwrap_or_default(),
                    ipv4: p.ipv4.unwrap_or_default(),
                    latency_ms: p.latency_ms,
                });
            }
            Ok(MeshReport {
                node_id,
                hostname: r.node.hostname.unwrap_or_default(),
                ipv4: r.node.ipv4.unwrap_or_default(),
                direct_peers,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Phase 0: N2 has a P2P connection and a different latency-first route.
    const DETAIL: &str = r#"[
      {"route":{"peer_id":102,"cost":1,"next_hop_peer_id":102,
        "cost_latency_first":2,"next_hop_peer_id_latency_first":103},
        "peer":{"conns":[{"private":"never-copy"}]}},
      {"route":{"peer_id":103,"cost":1,"next_hop_peer_id":103,
        "cost_latency_first":1,"next_hop_peer_id_latency_first":103}}
    ]"#;

    #[test]
    fn strategy_selects_a_route_without_changing_the_connection() {
        let mut peers = [PeerInfo::new(102, "same"), PeerInfo::new(103, "same")];
        attach_routes(&mut peers, Some(DETAIL), Some(false));
        assert_eq!(peers[0].mesh_route, MeshRoute::Direct);
        assert_eq!(peers[0].next_hop_peer_id, None);
        peers.reverse();
        attach_routes(&mut peers, Some(DETAIL), Some(true));
        assert_eq!(peers[1].mesh_route, MeshRoute::Relay(Some(103)));
        assert_eq!(peers[1].next_hop_peer_id, Some(103));
        assert_eq!(peers[1].cost, PeerCost::P2p);
        assert!(peers[0].vip.is_none());
        attach_routes(&mut peers, Some(DETAIL), None);
        assert_eq!(peers[1].mesh_route, MeshRoute::Unknown);
        assert_eq!(peers[1].next_hop_peer_id, None);
        assert_eq!(peers[0].mesh_route, MeshRoute::Direct);
        assert!(!serde_json::to_string(&peers)
            .unwrap()
            .contains("never-copy"));
    }

    #[test]
    fn unknown_and_conflicting_hops_are_never_inferred() {
        let mut peers = vec![PeerInfo::new(102, "same")];
        attach_routes(&mut peers, Some(DETAIL), Some(true));
        assert_eq!(peers[0].mesh_route, MeshRoute::Relay(None));
        peers.push(PeerInfo::new(103, "same"));
        peers.push(PeerInfo::new(103, "different"));
        attach_routes(&mut peers, Some(DETAIL), Some(true));
        assert_eq!(peers[0].mesh_route, MeshRoute::Relay(None));
        assert_eq!(peers[1].mesh_route, MeshRoute::Unknown);
        attach_routes(
            &mut peers,
            Some(
                r#"[
             {"route":{"peer_id":102,"cost":2,"next_hop_peer_id":103}},
             {"route":{"peer_id":102,"cost":1,"next_hop_peer_id":102}}
        ]"#,
            ),
            Some(false),
        );
        assert_eq!(peers[0].mesh_route, MeshRoute::Unknown);
        peers[0].cost = PeerCost::Relay;
        attach_routes(&mut peers, None, Some(false));
        assert_eq!(peers[0].mesh_route, MeshRoute::Relay(None));
        assert_eq!(peers[0].next_hop_hostname, None);
        attach_routes(&mut peers, Some("unsupported"), Some(true));
        assert_eq!(peers[0].mesh_route, MeshRoute::Unknown);
    }

    #[test]
    fn report_direction_missing_zero_repeated_and_private_fields() {
        let raw = r#"[
            {"node_id":"16640299489933177212", "config":"secret","direct_peers":[
                {"node_id":"16640299489933177212","latency_ms":1},
                {"node_id":"2","latency_ms":708,"credentials":"secret"},
                {"node_id":"3","latency_ms":0},{"node_id":"4"},
                {"node_id":"4","latency_ms":2}]},
            {"node_id":"2","direct_peers":[{"node_id":"16640299489933177212","latency_ms":478}]},
            {"node_id":"3","direct_peers":[]}
        ]"#;
        let reports = parse_center(raw).unwrap();
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].node_id, "16640299489933177212");
        assert_eq!(reports[0].direct_peers.len(), 4);
        assert_eq!(reports[0].direct_peers[0].latency_ms, Some(708));
        assert_eq!(reports[1].direct_peers[0].latency_ms, Some(478));
        assert_eq!(reports[0].direct_peers[1].latency_ms, Some(0));
        assert_eq!(reports[0].direct_peers[2].latency_ms, None);
        assert_eq!(reports[0].direct_peers[3].latency_ms, Some(2));
        assert!(reports[2].direct_peers.is_empty());
        assert!(!serde_json::to_string(&reports).unwrap().contains("secret"));
        assert!(parse_center("[]").unwrap().is_empty());
        for malformed in [
            "",
            r#"[{"node_id":"1"}]"#,
            r#"[{"node_id":"18446744073709551616","direct_peers":[]}]"#,
        ] {
            assert!(parse_center(malformed).is_err());
        }
    }

    #[test]
    fn node_id_round_trips_without_a_double_conversion() {
        for fixture in [
            r#"{"peer_id":16640299489933177212}"#,
            r#"[{"peer_id":"16640299489933177212"}]"#,
        ] {
            assert_eq!(
                crate::parse_node_info(fixture).unwrap().peer_id,
                Some(16640299489933177212)
            );
        }
        assert_eq!(crate::parse_node_info("{}").unwrap().peer_id, None);
    }
}
