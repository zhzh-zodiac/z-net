use crate::EngineMode;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteAction {
    GatewayDns,
    Gateway,
    LocalDns,
    Proxy,
    DropFailClosed,
}

#[derive(Debug, Default)]
pub struct L3Classifier {
    pub gateway_dns_addr: Option<IpAddr>,
    pub local_dns_addr: Option<IpAddr>,
    pub protected_cidrs: Vec<IpNet>,
    pub gateway_online: bool,
    pub route_default_via_gateway: bool,
}

impl L3Classifier {
    pub fn classify(&self, mode: EngineMode, packet: &[u8]) -> RouteAction {
        use RouteAction::*;
        let Some((dst, proto, offset)) = destination(packet) else {
            return DropFailClosed;
        };
        let gateway = |action| {
            if self.gateway_online && mode != EngineMode::ProxyOnly {
                action
            } else {
                DropFailClosed
            }
        };
        let dns = if matches!(proto, 6 | 17) {
            let Some(port) = packet.get(offset + 2..offset + 4) else {
                return DropFailClosed;
            };
            port == [0, 53]
        } else {
            false
        };
        if dns && self.gateway_dns_addr == Some(dst) {
            return gateway(GatewayDns);
        }
        if self.protected_cidrs.iter().any(|net| net.contains(&dst)) {
            return gateway(Gateway);
        }
        if dns && self.local_dns_addr == Some(dst) {
            return LocalDns;
        }
        match mode {
            EngineMode::GatewayOnly if self.route_default_via_gateway => gateway(Gateway),
            EngineMode::GatewayOnly => DropFailClosed,
            _ => Proxy,
        }
    }
}

// Reject fragments until reassembly is available. A later fragment cannot
// independently establish which DNS policy applied to the first one.
fn destination(p: &[u8]) -> Option<(IpAddr, u8, usize)> {
    let word = |i: usize| Some(u16::from_be_bytes(p.get(i..i + 2)?.try_into().ok()?));
    match p.first()? >> 4 {
        4 => {
            let offset = usize::from(p[0] & 15) * 4;
            if offset < 20
                || offset > p.len()
                || usize::from(word(2)?) != p.len()
                || word(6)? & 0x3fff != 0
            {
                return None;
            }
            Some((
                Ipv4Addr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?).into(),
                p[9],
                offset,
            ))
        }
        6 => {
            if usize::from(word(4)?) + 40 != p.len() {
                return None;
            }
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?);
            let (mut proto, mut offset) = (p[6], 40);
            for _ in 0..=8 {
                let size = match proto {
                    0 | 43 | 60 => (usize::from(*p.get(offset + 1)?) + 1) * 8,
                    51 => (usize::from(*p.get(offset + 1)?) + 2) * 4,
                    44 => return None,
                    _ => return Some((dst.into(), proto, offset)),
                };
                proto = p[offset];
                offset += size;
                if offset > p.len() {
                    return None;
                }
            }
            None
        }
        _ => None,
    }
}
