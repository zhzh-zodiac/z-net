//! macOS 平台实现：`utun` 设备、`route`/`ifconfig` 路由规划与巡检、`networksetup`/`scutil` DNS 接管与清理。

pub mod dns;
pub mod plan;
pub mod reset;
pub mod route;
pub mod tun;

#[cfg(target_os = "macos")]
pub use dns::cleanup_stale_fake_dns;
pub use dns::{
    flush_cache_pairs, parse_networksetup_dnsservers, parse_networksetup_services,
    parse_scutil_dns_ipv4, physical_dns_upstreams, resolve_dns_service, snapshot_service_dns,
    DnsPlan, DEFAULT_SERVICE,
};
pub use plan::TakeoverPlan;
pub use reset::{emergency_reset, emergency_reset_commands};
pub use route::{
    check_missing_takeover_routes, ensure_ifscope_default_route, has_ifscope_default_route,
    macos_gateway_bypass_pair, macos_ifscope_default_pair, parse_netstat_ipv4_prefixes,
    parse_route_get_gateway, parse_route_get_interface, parse_route_has_ifscope,
    probe_default_gateway, reapply_route_specs, route_get_interface, utun_address_pair, RouteKind,
    RoutePlan, RouteSpec, CAPTURE_ROUTE_A, CAPTURE_ROUTE_B,
};
pub use tun::TunDevice;
