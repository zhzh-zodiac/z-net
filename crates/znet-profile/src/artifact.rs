//! generation-N.bin = SHA-256 (32 bytes) || compact UTF-8 JSON.
//! The digest detects corruption. Trust comes from the platform store.
use crate::{
    normalize_excluded_cidrs, validate_profile, MobileProfile, DEFAULT_MAX_V4, DEFAULT_MAX_V6,
};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq)]
pub struct CompiledGeneration {
    profile: MobileProfile,
    digest: [u8; 32],
}

impl CompiledGeneration {
    pub fn profile(&self) -> &MobileProfile {
        &self.profile
    }
    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest)
    }
    pub fn filename(&self) -> String {
        format!("generation-{}.bin", self.profile.generation)
    }
}

fn payload(profile: &MobileProfile) -> Result<Vec<u8>, String> {
    serde_json::to_vec(profile).map_err(|e| e.to_string())
}

pub fn compile_profile(
    mut profile: MobileProfile,
    physical_wifi_cidr: Option<IpNet>,
) -> Result<CompiledGeneration, String> {
    profile.excluded_cidrs =
        normalize_excluded_cidrs(&profile.excluded_cidrs, DEFAULT_MAX_V4, DEFAULT_MAX_V6)?;
    validate_profile(&profile, physical_wifi_cidr)?;
    let digest = Sha256::digest(payload(&profile)?).into();
    Ok(CompiledGeneration { profile, digest })
}

pub fn encode_generation(compiled: &CompiledGeneration) -> Result<Vec<u8>, String> {
    let mut bytes = compiled.digest.to_vec();
    serde_json::to_writer(&mut bytes, &compiled.profile).map_err(|e| e.to_string())?;
    Ok(bytes)
}

pub fn decode_and_verify_generation(bytes: &[u8]) -> Result<CompiledGeneration, String> {
    let (digest, body) = bytes.split_at_checked(32).ok_or("truncated generation")?;
    if digest != &Sha256::digest(body)[..] {
        return Err("generation digest mismatch".into());
    }
    let profile = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let compiled = compile_profile(profile, None)?;
    if digest != compiled.digest {
        return Err("noncanonical generation".into());
    }
    Ok(compiled)
}

impl CompiledGeneration {
    /// Start offline. Only the gateway session owner can report readiness.
    pub fn classifier(&self, local_dns_addr: Option<IpAddr>) -> znet_engine::L3Classifier {
        let mut classifier = znet_engine::L3Classifier {
            local_dns_addr,
            route_default_via_gateway: self.profile.route_default_via_gateway,
            ..Default::default()
        };
        if let Some(g) = &self.profile.gateway {
            classifier.gateway_dns_addr = Some(g.dns_addr);
            classifier.protected_cidrs = g
                .home_cidrs
                .iter()
                .chain(&g.easytier_cidrs)
                .chain(&g.wireguard_cidrs)
                .chain(g.allowed_cidrs.iter().filter(|n| n.prefix_len() != 0))
                .copied()
                .collect();
        }
        classifier
    }

    pub fn dns_dispatcher(&self, limits: znet_engine::EngineLimits) -> znet_engine::DnsDispatcher {
        let mut dns = znet_engine::DnsDispatcher::new(limits.stack);
        dns.internal_suffixes
            .extend(self.profile.internal_dns_suffixes.iter().cloned());
        let endpoints = self
            .profile
            .gateway
            .iter()
            .map(|g| &g.endpoint)
            .chain(self.profile.outbounds.iter().map(|o| &o.endpoint));
        for endpoint in endpoints {
            if let Some((host, _)) = endpoint.rsplit_once(':') {
                if endpoint.parse::<std::net::SocketAddr>().is_err() {
                    dns.bootstrap_hosts.push(host.to_owned());
                }
            }
        }
        for scene in self.profile.scenes.iter().filter(|s| s.enabled) {
            for pattern in &scene.fake_ip_filter {
                dns.add_filter(pattern);
            }
        }
        dns
    }
}
