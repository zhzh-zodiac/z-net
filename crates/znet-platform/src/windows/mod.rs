//! Windows platform planning and injectable operating-system seams.
//! Wintun frames are raw IP packets; route and DNS changes use the crate's
//! existing paired-command transaction so a failed takeover unwinds in reverse.

mod device;
mod dns;
mod network;
mod plan;
mod process;
mod reset;
mod route;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod wintun;

pub use device::{decode_packet, MemoryWintun, PacketIo, WintunDevice};
pub use dns::{cleanup_managed_nrpt, AdapterDnsSnapshot, WindowsDnsPlan};
pub use network::{
    ipv4_mask_from_prefix, parse_default_route_table, select_best_physical_interface,
    unicast_if_value, AdapterInfo, InterfaceRoute, InterfaceSource, WindowsAdapterSnapshot,
    WindowsNetworkMonitor,
};
pub use plan::WindowsTakeoverPlan;
pub use process::{
    matches_exe, matches_path_prefix, normalize_windows_path, IpHelperConnection, IpHelperSource,
    WindowsProcessResolver,
};
pub use reset::{emergency_reset, emergency_reset_commands};
pub use route::{parse_windows_route_prefixes, windows_gateway_bypass_pair, WindowsRoutePlan};

#[cfg(target_os = "windows")]
pub use network::bind_unicast_if;
#[cfg(target_os = "windows")]
pub use network::{
    find_interface_index_by_ipv4, is_active_tunnel, physical_adapters, probe_adapter_ipv4_dns,
    probe_adapter_snapshot, PhysicalAdapter, SystemInterfaceSource,
};
#[cfg(target_os = "windows")]
pub use process::{owns_tcp_listener, SystemIpHelper};
#[cfg(target_os = "windows")]
pub use service::{daemon_instance, report_daemon_ready, run_windows_service};
#[cfg(target_os = "windows")]
pub use wintun::{WintunAdapter, WintunSession};

#[cfg(windows)]
mod private_file;
#[cfg(windows)]
pub use private_file::{create_private_file, open_private_file};

#[cfg(windows)]
mod private_dir;
#[cfg(windows)]
pub use private_dir::PrivateTempDir;
