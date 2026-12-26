use crate::{EngineMode, MobileProfile, SCHEMA_VERSION};
use ipnet::IpNet;
use std::net::IpAddr;
use znet_rules::RuleTable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Home,
    EasyTier,
    WireGuard,
    FakeIp,
    PhysicalWifi,
    Excluded,
    Allowed,
    GatewayDns,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Conflict {
    pub left: (NetworkKind, IpNet),
    pub right: (NetworkKind, IpNet),
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConflictReport {
    pub conflicts: Vec<Conflict>,
}

pub fn detect_conflicts(
    profile: &MobileProfile,
    physical_wifi_cidr: Option<IpNet>,
) -> ConflictReport {
    use NetworkKind::*;
    let mut nets = vec![(FakeIp, "198.18.0.0/15".parse::<IpNet>().unwrap())];
    if let Some(wifi) = physical_wifi_cidr {
        nets.push((PhysicalWifi, wifi))
    }
    if let Some(g) = &profile.gateway {
        for (kind, list) in [
            (Home, &g.home_cidrs),
            (EasyTier, &g.easytier_cidrs),
            (WireGuard, &g.wireguard_cidrs),
            (Allowed, &g.allowed_cidrs),
        ] {
            nets.extend(list.iter().map(|n| (kind, *n)));
        }
        nets.push((GatewayDns, g.dns_addr.into()));
    }
    nets.extend(profile.excluded_cidrs.iter().map(|n| (Excluded, *n)));
    let mut report = ConflictReport::default();
    for (i, &left) in nets.iter().enumerate() {
        for &right in &nets[..i] {
            // AllowedIPs and DNS normally sit inside the routed prefixes.
            // Neither may be bypassed by an excluded route.
            if left.0 == right.0
                || matches!(
                    (left.0, right.0),
                    (Excluded, PhysicalWifi)
                        | (Allowed, _)
                        | (GatewayDns, Home | EasyTier | WireGuard | Allowed)
                )
            {
                continue;
            }
            if left.1.contains(&right.1) || right.1.contains(&left.1) {
                report.conflicts.push(Conflict { left, right });
            }
        }
    }
    report
}

pub fn validate_process_rules(table: &RuleTable, confirmed: bool) -> Result<(), String> {
    if table.has_process_rules() && !confirmed {
        return Err("process rules require explicit mobile compatibility confirmation".into());
    }
    Ok(())
}

fn check_endpoint(s: &str) -> Result<(), String> {
    if s.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.port() != 0)
    {
        return Ok(());
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            && port.parse::<u16>().is_ok_and(|p| p != 0)
        {
            return Ok(());
        }
    }
    Err("expected host:port without credentials".into())
}

fn check_ref(s: &str) -> Result<(), String> {
    let id = s
        .strip_prefix("keychain:")
        .ok_or("expected keychain:<identifier>")?;
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        || (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid keychain reference".into());
    }
    Ok(())
}

pub fn validate_profile(profile: &MobileProfile, wifi: Option<IpNet>) -> Result<(), String> {
    if profile.schema_version != SCHEMA_VERSION {
        return Err("unsupported schema version".into());
    }
    if profile.compiler_version.trim().is_empty() {
        return Err("missing compiler version".into());
    }
    if profile.mode != EngineMode::ProxyOnly && profile.gateway.is_none() {
        return Err("gateway required".into());
    }
    if let Some(g) = &profile.gateway {
        check_endpoint(&g.endpoint)?;
        let clients = [g.client_ipv4.map(IpAddr::V4), g.client_ipv6.map(IpAddr::V6)];
        let inside = |ip: IpAddr| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && g.wireguard_cidrs
                    .iter()
                    .any(|net| net.prefix_len() > 0 && net.contains(&ip))
        };
        if !clients.into_iter().flatten().all(inside) {
            return Err("client address outside WireGuard network".into());
        }
        if let Some(m) = &g.management {
            let vip = m.gateway.vip;
            if !inside(vip)
                || clients.contains(&Some(vip))
                || !clients
                    .into_iter()
                    .flatten()
                    .any(|a| a.is_ipv4() == vip.is_ipv4())
                || m.network_name.trim().is_empty()
                || m.gateway.control_port == 0
                || m.gateway.peer_id.trim().is_empty()
            {
                return Err("invalid management gateway".into());
            }
            for peer in &m.peers {
                if peer.control_port == 0
                    || peer.peer_id.trim().is_empty()
                    || !g
                        .easytier_cidrs
                        .iter()
                        .any(|n| n.prefix_len() > 0 && n.contains(&peer.vip))
                {
                    return Err("invalid management peer".into());
                }
            }
        }
        check_ref(&g.private_key_ref)?;
        check_ref(&g.peer_public_key_ref)?;
        if let Some(psk) = &g.preshared_key_ref {
            check_ref(psk)?
        }
    }
    for outbound in &profile.outbounds {
        check_endpoint(&outbound.endpoint)?;
        if let Some(r) = &outbound.credential_ref {
            check_ref(r)?
        }
    }
    let rules = RuleTable::compile(&profile.scenes, None).map_err(|e| e.to_string())?;
    validate_process_rules(&rules, profile.process_compatibility_confirmed)?;
    let report = detect_conflicts(profile, wifi);
    if !report.conflicts.is_empty() {
        return Err(format!("CIDR conflict: {:?}", report.conflicts));
    }
    Ok(())
}
