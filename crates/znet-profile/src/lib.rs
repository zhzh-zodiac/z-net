//! Host-side mobile configuration. Secret references use `keychain:<identifier>`.
//! Secrets are resolved only at activation.
pub mod artifact;
pub mod cidr;
pub mod validate;
pub use artifact::*;
pub use cidr::*;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
pub use validate::*;
use znet_core::SceneRuleGroup;
pub use znet_engine::EngineMode;

pub const SCHEMA_VERSION: u32 = 1;
pub const COMPILER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagementPeer {
    pub peer_id: String,
    pub vip: IpAddr,
    pub control_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Management {
    pub network_name: String,
    pub gateway: ManagementPeer,
    pub peers: Vec<ManagementPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ipv6: Option<std::net::Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<Management>,
    pub endpoint: String,
    pub private_key_ref: String,
    pub peer_public_key_ref: String,
    pub preshared_key_ref: Option<String>,
    pub dns_addr: IpAddr,
    pub allowed_cidrs: Vec<IpNet>,
    pub home_cidrs: Vec<IpNet>,
    pub easytier_cidrs: Vec<IpNet>,
    pub wireguard_cidrs: Vec<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MobileOutbound {
    pub name: String,
    pub protocol: String,
    pub endpoint: String,
    pub credential_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MobileProfile {
    pub schema_version: u32,
    pub compiler_version: String,
    pub generation: u64,
    pub mode: EngineMode,
    pub gateway: Option<Gateway>,
    pub scenes: Vec<SceneRuleGroup>,
    pub outbounds: Vec<MobileOutbound>,
    pub internal_dns_suffixes: Vec<String>,
    pub excluded_cidrs: Vec<IpNet>,
    pub route_default_via_gateway: bool,
    #[serde(default)]
    pub process_compatibility_confirmed: bool,
}

impl MobileProfile {
    pub fn new(generation: u64, mode: EngineMode) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            compiler_version: COMPILER_VERSION.into(),
            generation,
            mode,
            gateway: None,
            scenes: vec![],
            outbounds: vec![],
            internal_dns_suffixes: vec!["et.net".into()],
            excluded_cidrs: vec![],
            route_default_via_gateway: false,
            process_compatibility_confirmed: false,
        }
    }
}

#[cfg(test)]
mod tests;
