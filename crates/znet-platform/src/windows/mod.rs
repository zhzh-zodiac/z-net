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
    select_best_physical_interface, InterfaceRoute, AdapterInfo, parse_default_route_table, unicast_if_value, InterfaceSource, WindowsNetworkMonitor,
};
pub use plan::WindowsTakeoverPlan;
pub use process::{
    matches_exe, matches_path_prefix, normalize_windows_path, IpHelperConnection, IpHelperSource,
    WindowsProcessResolver,
};
pub use reset::{emergency_reset, emergency_reset_commands};
pub use route::WindowsRoutePlan;

#[cfg(target_os = "windows")]
pub use network::bind_unicast_if;
#[cfg(target_os = "windows")]
pub use network::{find_interface_index_by_ipv4, SystemInterfaceSource};
#[cfg(target_os = "windows")]
pub use process::SystemIpHelper;
#[cfg(target_os = "windows")]
pub use service::run_windows_service;
#[cfg(target_os = "windows")]
pub use wintun::{WintunAdapter, WintunSession};
