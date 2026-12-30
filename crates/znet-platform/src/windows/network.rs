use crate::{
    MonitorHandle, NetworkEvent, NetworkEventSink, NetworkMonitor, PhysicalInterface, PlatformError,
};
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(target_os = "windows", test))]
fn is_windows_resume_event(event_type: u32) -> bool {
    matches!(event_type, 0x12 | 0x07)
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct ResumeDebounce(Option<std::time::Instant>);

#[cfg(any(target_os = "windows", test))]
impl ResumeDebounce {
    fn check(&mut self, event_type: u32, now: std::time::Instant) -> bool {
        const PBT_APMSUSPEND: u32 = 0x04;
        const DEBOUNCE: Duration = Duration::from_secs(2);
        if event_type == PBT_APMSUSPEND {
            self.0 = None;
        }
        if !is_windows_resume_event(event_type)
            || self.0.is_some_and(|last| now.saturating_duration_since(last) < DEBOUNCE)
        {
            return false;
        }
        self.0 = Some(now);
        true
    }
}

// A table may grow between IP Helper's size probe and the actual read.
#[cfg(any(windows, test))]
pub(super) fn read_ip_table(
    mut call: impl FnMut(*mut std::ffi::c_void, &mut u32) -> u32,
) -> Result<Vec<u8>, PlatformError> {
    const INSUFFICIENT_BUFFER: u32 = 122;
    let mut size = 0;
    let mut rc = call(std::ptr::null_mut(), &mut size);
    for _ in 0..3 {
        if rc != INSUFFICIENT_BUFFER {
            break;
        }
        let capacity = size as usize;
        let padded = capacity.checked_add(7)
            .ok_or_else(|| PlatformError::Plan("invalid IP Helper size".into()))?;
        let mut bytes = vec![0u8; padded];
        let offset = bytes.as_ptr().align_offset(8);
        rc = call(bytes[offset..].as_mut_ptr().cast(), &mut size);
        if rc == 0 {
            let len = size as usize;
            if !(4..=capacity).contains(&len) {
                return Err(PlatformError::Plan("invalid IP Helper table size".into()));
            }
            if offset != 0 {
                bytes.copy_within(offset..offset + len, 0);
            }
            bytes.truncate(len);
            return Ok(bytes);
        }
    }
    Err(std::io::Error::from_raw_os_error(rc as i32).into())
}

/// `IP_UNICAST_IF` expects the interface index in network byte order.
pub fn unicast_if_value(index: u32) -> Result<[u8; 4], PlatformError> {
    if index == 0 {
        return Err(PlatformError::Plan(
            "physical interface index is zero".into(),
        ));
    }
    Ok(index.to_be_bytes())
}

/// Decode the IPv4 default route from `MIB_IPFORWARDTABLE` (14 DWORDs per row).
/// The /1 capture routes are deliberately ignored, so the selected index
/// remains the physical default interface after takeover.
pub fn parse_default_route_table(bytes: &[u8]) -> Result<Option<u32>, PlatformError> {
    Ok(decode_routes(bytes)?.into_iter().filter(|r| r.default).min_by_key(|r| r.metric).map(|r| r.index))
}

#[derive(Debug,Clone,Copy)]
pub struct InterfaceRoute {
    pub index: u32,
    pub metric: u32,
    pub default: bool,
}
pub struct AdapterInfo {
    pub index: u32,
    pub alias: String,
    pub description: String,
    pub if_type: u32,
    pub up: bool,
}

pub fn select_best_physical_interface(
    routes: &[InterfaceRoute],
    adapters: &[AdapterInfo],
) -> Option<u32> {
    const VIRTUAL: &[&str] = &[
        "wintun",
        "tap",
        "wireguard",
        "clash",
        "mihomo",
        "tailscale",
        "zerotier",
        "easytier",
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "wsl",
        "sangfor",
        "atrust",
    ];
    let mut candidates = adapters.iter().filter_map(|a| {
        let name = format!("{} {}", a.alias, a.description).to_lowercase();
        if !a.up
            || a.index == 0
            || a.if_type == 24
            || name.contains("loopback")
            || name.contains("znet0")
        {
            return None;
        }
        let metric = routes
            .iter()
            .filter(|r| r.default && r.index == a.index)
            .map(|r| r.metric)
            .min()?;
        let virtual_nic = a.if_type == 131
            || a.alias.eq_ignore_ascii_case("et0")
            || VIRTUAL.iter().any(|kind| name.contains(kind));
        (!virtual_nic).then_some((metric, a.index))
    });
    candidates.by_ref().min().map(|(_, index)| index)
}

fn decode_routes(bytes: &[u8]) -> Result<Vec<InterfaceRoute>, PlatformError> {
    const ROW_LEN: usize = 56;
    if bytes.len() < 4 {
        return Err(PlatformError::Plan("truncated IP forward table".into()));
    }
    let count = u32::from_ne_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
    if count > (bytes.len() - 4) / ROW_LEN {
        return Err(PlatformError::Plan("invalid IP forward row count".into()));
    }
    let mut routes = Vec::new();
    for row in bytes[4..].chunks_exact(ROW_LEN).take(count) {
        let field =
            |offset: usize| u32::from_ne_bytes(row[offset..offset + 4].try_into().expect("DWORD"));
        let (destination, mask, index, metric) = (field(0), field(4), field(16), field(36));
        if index != 0 {
            routes.push(InterfaceRoute { index, metric, default: destination == 0 && mask == 0 });
        }
    }
    Ok(routes)
}

/// Read-only seam for IP Helper physical interface discovery.
pub trait InterfaceSource: Send + Sync {
    fn current(&self) -> Result<Option<PhysicalInterface>, PlatformError>;
}

pub struct WindowsNetworkMonitor {
    source: Arc<dyn InterfaceSource>,
}
impl WindowsNetworkMonitor {
    pub fn new(source: Arc<dyn InterfaceSource>) -> Self {
        Self { source }
    }
    /// Deliver a `NotifyIpInterfaceChange` signal to the existing recovery chain.
    /// The callback re-probes because a notification can refer to an unrelated NIC.
    pub fn notify_change(
        &self,
        previous: Option<PhysicalInterface>,
        sink: &dyn NetworkEventSink,
    ) -> Result<(), PlatformError> {
        let current = self.probe()?;
        if previous != current {
            sink.on_event(NetworkEvent::InterfaceChanged { previous, current });
        }
        Ok(())
    }
}
impl NetworkMonitor for WindowsNetworkMonitor {
    fn probe(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
        self.source.current()
    }
    fn watch(
        &self,
        sink: Arc<dyn NetworkEventSink>,
        interval: Duration,
    ) -> Result<MonitorHandle, PlatformError> {
        #[cfg(target_os = "windows")]
        {
            system::watch(Arc::clone(&self.source), sink, interval)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (sink, interval);
            Ok(MonitorHandle::inert())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InterfaceKind;
    use std::sync::Mutex;

    #[test]
    fn overlay_adapter_requires_the_configured_virtual_interface() {
        assert!(matches_overlay_adapter(53, "et0", "et0"));
        assert!(matches_overlay_adapter(53, "Office", "office"));
        assert!(!matches_overlay_adapter(53, "et01", "et0"));
        assert!(!matches_overlay_adapter(53, "EasyTier", "et0"));
        assert!(!matches_overlay_adapter(53, "ZNet0", "znet0"));
        assert!(!matches_overlay_adapter(6, "et0", "et0"));
        assert!(!matches_overlay_adapter(71, "et0", "et0"));
        assert!(!matches_overlay_adapter(53, "", ""));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an isolated Windows runner with Wintun and administrator rights"]
    fn live_easytier_adapter_identity() {
        use crate::windows::WintunSession;
        let dll = std::env::var_os("ZNET_TEST_WINTUN_DLL").unwrap();
        let session = WintunSession::open("et0", "et0", Some(std::path::Path::new(&dll))).unwrap();
        let index = session.interface_index();
        for _ in 0..100 {
            if is_active_tunnel(index, "et0") {
                assert!(!is_active_tunnel(index, "et1"));
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("live EasyTier-style Wintun adapter {index} was rejected");
    }

    struct Source(Mutex<Option<PhysicalInterface>>);
    impl InterfaceSource for Source {
        fn current(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }
    struct Events(Mutex<Vec<NetworkEvent>>);
    impl NetworkEventSink for Events {
        fn on_event(&self, event: NetworkEvent) {
            self.0.lock().unwrap().push(event);
        }
    }
    #[test]
    fn table_retries_growth_truncates_and_stops_at_limit() {
        let mut calls = 0;
        let table = read_ip_table(|ptr, size| {
            calls += 1;
            match calls {
                1 => {
                    assert!(ptr.is_null());
                    *size = 8;
                    122
                }
                2 => {
                    assert_eq!(*size, 8);
                    *size = 24;
                    122
                }
                _ => {
                    assert_eq!(*size, 24);
                    *size = 12;
                    0
                }
            }
        })
        .unwrap();
        assert_eq!(table.len(), 12);
        let mut calls = 0;
        assert!(read_ip_table(|_, size| {
            calls += 1;
            *size += 8;
            122
        })
        .is_err());
        assert_eq!(calls, 4);
    }

    #[test]
    fn recognizes_windows_resume_events() {
        assert!(is_windows_resume_event(0x12));
        assert!(is_windows_resume_event(0x07));
        assert!(!is_windows_resume_event(0x04));
        assert!(!is_windows_resume_event(0x0a));
    }

    #[test]
    fn coalesces_resume_events_but_accepts_a_new_sleep_cycle() {
        let now = std::time::Instant::now();
        let mut debounce = ResumeDebounce::default();
        assert!(debounce.check(0x12, now));
        assert!(!debounce.check(0x07, now + Duration::from_millis(100)));
        assert!(debounce.check(0x12, now + Duration::from_secs(3)));
        assert!(!debounce.check(0x04, now + Duration::from_secs(3)));
        assert!(debounce.check(0x07, now + Duration::from_secs(3)));
    }

    #[test]
    fn physical_default_beats_virtual_and_excludes_self_even_in_fallback() {
        let mut adapters: Vec<_> = ["znet0", "Loopback", "Clash", "Ethernet", "Wi-Fi"]
            .iter()
            .enumerate()
            .map(|(i, name)| AdapterInfo {
                index: i as u32 + 1,
                alias: name.to_string(),
                description: String::new(),
                if_type: 6,
                up: true,
            })
            .collect();
        let routes: Vec<_> = adapters
            .iter()
            .map(|a| InterfaceRoute {
                index: a.index,
                metric: a.index,
                default: true,
            })
            .collect();
        assert_eq!(select_best_physical_interface(&routes, &adapters), Some(4));
        adapters[3].up = false;
        assert_eq!(select_best_physical_interface(&routes, &adapters), Some(5));
        adapters[4].up = false;
        assert_eq!(select_best_physical_interface(&routes, &adapters), None);
        adapters[2].up = false;
        assert_eq!(select_best_physical_interface(&routes, &adapters), None);
    }
    #[test]
    fn default_route_ignores_capture_halves() {
        let mut table = Vec::new();
        table.extend_from_slice(&2u32.to_ne_bytes());
        let mut capture = [0u8; 56];
        capture[0..4].copy_from_slice(&u32::from_ne_bytes([0, 0, 0, 128]).to_ne_bytes());
        capture[4..8].copy_from_slice(&u32::from_ne_bytes([0, 0, 0, 128]).to_ne_bytes());
        capture[16..20].copy_from_slice(&7u32.to_ne_bytes());
        capture[36..40].copy_from_slice(&1u32.to_ne_bytes());
        table.extend_from_slice(&capture);
        let mut default = [0u8; 56];
        default[16..20].copy_from_slice(&12u32.to_ne_bytes());
        default[36..40].copy_from_slice(&50u32.to_ne_bytes());
        table.extend_from_slice(&default);
        assert_eq!(parse_default_route_table(&table).unwrap(), Some(12));
        assert!(parse_default_route_table(&table[..10]).is_err());
    }

    #[test]
    fn recovery_supervisor_rebinds_after_interface_change() {
        use crate::{InterfaceKind, RecoveryLog, RecoverySupervisor};
        let old = PhysicalInterface::new("Ethernet", 7, InterfaceKind::Wired, None);
        let new = PhysicalInterface::new("Wi-Fi", 12, InterfaceKind::Wifi, None);
        let source = Arc::new(Source(Mutex::new(Some(old))));
        let monitor: Arc<dyn NetworkMonitor> = Arc::new(WindowsNetworkMonitor::new(source.clone()));
        let log = Arc::new(RecoveryLog::new());
        let supervisor = RecoverySupervisor::new(monitor, log.clone());
        *source.0.lock().unwrap() = Some(new.clone());
        assert!(supervisor.refresh().unwrap());
        assert!(!supervisor.refresh().unwrap());
        assert_eq!(log.refreshes(), vec![Some(new)]);
        assert_eq!(log.reprobes(), vec!["interface-changed"]);
    }

    #[test]
    fn index_and_change_detection() {
        assert_eq!(unicast_if_value(7).unwrap(), [0, 0, 0, 7]);
        assert!(unicast_if_value(0).is_err());
        let a = PhysicalInterface::new("Ethernet", 7, InterfaceKind::Wired, None);
        let b = PhysicalInterface::new("Wi-Fi", 12, InterfaceKind::Wifi, None);
        let source = Arc::new(Source(Mutex::new(Some(a.clone()))));
        let monitor = WindowsNetworkMonitor::new(source.clone());
        let sink = Events(Mutex::new(Vec::new()));
        monitor.notify_change(Some(a.clone()), &sink).unwrap();
        assert!(sink.0.lock().unwrap().is_empty());
        *source.0.lock().unwrap() = Some(b.clone());
        monitor.notify_change(Some(a), &sink).unwrap();
        assert!(
            matches!(&sink.0.lock().unwrap()[0], NetworkEvent::InterfaceChanged { current: Some(iface), .. } if iface == &b)
        );
    }

    #[test]
    fn ipv4_mask_from_prefix_handles_edge_cases() {
        assert_eq!(ipv4_mask_from_prefix(0), std::net::Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(
            ipv4_mask_from_prefix(24),
            std::net::Ipv4Addr::new(255, 255, 255, 0)
        );
        assert_eq!(
            ipv4_mask_from_prefix(30),
            std::net::Ipv4Addr::new(255, 255, 255, 252)
        );
        assert_eq!(
            ipv4_mask_from_prefix(32),
            std::net::Ipv4Addr::new(255, 255, 255, 255)
        );
        assert_eq!(
            ipv4_mask_from_prefix(64),
            std::net::Ipv4Addr::new(255, 255, 255, 255)
        );
    }
}

/// Windows 网卡接管前的快照（IPv4 地址/掩码、MTU、IPv4 DNS 服务器）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAdapterSnapshot {
    pub address: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
    pub mtu: u32,
    pub dns_servers: Vec<std::net::IpAddr>,
}

impl Default for WindowsAdapterSnapshot {
    fn default() -> Self {
        Self {
            address: None,
            mtu: 1500,
            dns_servers: Vec::new(),
        }
    }
}

/// 将 IPv4 前缀长度（0..=32）转换为子网掩码。
pub fn ipv4_mask_from_prefix(prefix: u8) -> std::net::Ipv4Addr {
    let bits = if prefix == 0 {
        0u32
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    std::net::Ipv4Addr::from(bits)
}

#[cfg(target_os = "windows")]
#[derive(Debug)]
pub struct PhysicalAdapter {
    pub id: String,
    pub label: String,
    pub index: u32,
    pub address: std::net::Ipv4Addr,
    pub gateway: Option<std::net::Ipv4Addr>,
    pub dns: Vec<std::net::IpAddr>,
}

#[cfg(windows)]
pub fn physical_adapters() -> Result<Vec<PhysicalAdapter>, PlatformError> {
    let mut all = Vec::new();
    adapter_inventory(None, &mut all)?;
    Ok(all)
}

#[cfg(windows)]
pub fn probe_adapter_snapshot(index: u32) -> Result<WindowsAdapterSnapshot, PlatformError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    if let Some(snapshot) = adapter_inventory(Some(index), &mut Vec::new())? {
        return Ok(snapshot);
    }
    // 新建 Wintun 适配器刚打开时可能尚未出现在 GetAdaptersAddresses 中，
    // 退回 GetIfEntry2 读 MTU，若仍未就绪则使用安全默认值（1500 / 无旧 IP / 无旧 DNS）。
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: `row` is a properly zero-initialized Win32 MIB_IF_ROW2 struct.
    let mtu = if unsafe { GetIfEntry2(&mut row) } == 0 && row.Mtu > 0 && row.Mtu != u32::MAX {
        row.Mtu
    } else {
        1500
    };
    Ok(WindowsAdapterSnapshot {
        address: None,
        mtu,
        dns_servers: Vec::new(),
    })
}

#[cfg(windows)]
fn adapter_inventory(
    target: Option<u32>,
    all: &mut Vec<PhysicalAdapter>,
) -> Result<Option<WindowsAdapterSnapshot>, PlatformError> {
    use std::net::{IpAddr, Ipv4Addr};
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let ipv4 = |address: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS| {
        let len = usize::try_from(address.iSockaddrLength).ok()?;
        if address.lpSockaddr.is_null() || len < std::mem::size_of::<SOCKADDR_IN>() {
            return None;
        }
        // SAFETY: only used on live GetAdaptersAddresses records with a checked length.
        let sin = unsafe { std::ptr::read_unaligned(address.lpSockaddr.cast::<SOCKADDR_IN>()) };
        if sin.sin_family != AF_INET {
            return None;
        }
        // SAFETY: AF_INET selects the IPv4 address union.
        Some(Ipv4Addr::from(
            unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes(),
        ))
    };
    let flags = windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    const {
        assert!(std::mem::align_of::<IP_ADAPTER_ADDRESSES_LH>() <= std::mem::align_of::<u64>());
    }
    let mut buf: Vec<u64> = Vec::new();
    let mut succeeded = false;
    for _ in 0..3 {
        buf.resize((size as usize).div_ceil(8), 0);
        // SAFETY: buf is aligned for the adapter list and writable for at least size bytes.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == 0 {
            succeeded = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }

    if succeeded && size > 0 {
        let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !ptr.is_null() {
            // SAFETY: `ptr` walks the null-terminated linked list returned inside `buf`.
            let adapter = unsafe { &*ptr };
            // SAFETY: `Anonymous1.Anonymous` is the standard `Length` + `IfIndex` view.
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            if target.is_none_or(|index| if_index == index) {
                let mut address = None;
                let mut unicast_ptr = adapter.FirstUnicastAddress;
                while !unicast_ptr.is_null() {
                    // SAFETY: valid linked-list node inside `buf`.
                    let unicast = unsafe { &*unicast_ptr };
                    if let Some(ip) = ipv4(&unicast.Address) {
                        address = Some((ip, ipv4_mask_from_prefix(unicast.OnLinkPrefixLength)));
                        break;
                    }
                    unicast_ptr = unicast.Next;
                }

                let mut dns_servers = Vec::new();
                let mut dns_ptr = adapter.FirstDnsServerAddress;
                while !dns_ptr.is_null() {
                    // SAFETY: valid linked-list node inside `buf`.
                    let dns = unsafe { &*dns_ptr };
                    if let Some(ip) = ipv4(&dns.Address).filter(|ip| !ip.is_unspecified()) {
                        dns_servers.push(IpAddr::V4(ip));
                    }
                    dns_ptr = dns.Next;
                }

                let mtu = if adapter.Mtu == 0 || adapter.Mtu == u32::MAX {
                    1500
                } else {
                    adapter.Mtu
                };
                if target.is_some() {
                    return Ok(Some(WindowsAdapterSnapshot {
                        address,
                        mtu,
                        dns_servers,
                    }));
                }
                let mut row = MIB_IF_ROW2 {
                    InterfaceIndex: if_index,
                    ..Default::default()
                };
                // SAFETY: IP Helper fills an initialized MIB_IF_ROW2 for the supplied index.
                if let Some((address,_)) = address.filter(|_| unsafe {GetIfEntry2(&mut row)} == 0
                    && row.OperStatus==1 && matches!(row.Type,6|71|243|244)
                    && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0) {
                    let guid = row.InterfaceGuid;
                    let id = format!("win:{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        guid.data1,guid.data2,guid.data3,guid.data4[0],guid.data4[1],guid.data4[2],
                        guid.data4[3],guid.data4[4],guid.data4[5],guid.data4[6],guid.data4[7]);
                    let label = String::from_utf16_lossy(&row.Alias[..row.Alias.iter().position(|&x|x==0).unwrap_or(row.Alias.len())]);
                    // SAFETY: FirstGatewayAddress points into the live GAA result buffer.
                    let gateway = unsafe {adapter.FirstGatewayAddress.as_ref()}.and_then(|gw| ipv4(&gw.Address));
                    if id != "win:00000000-0000-0000-0000-000000000000" {
                        all.push(PhysicalAdapter{id,label,index:if_index,address,gateway,dns:dns_servers});
                    }
                }
            }
            ptr = adapter.Next;
        }
    }

    if !succeeded && target.is_none() {
        return Err(PlatformError::Plan("GetAdaptersAddresses failed".into()));
    }
    Ok(None)
}

#[cfg(target_os = "windows")]
pub fn probe_adapter_ipv4_dns(index: u32) -> Vec<std::net::Ipv4Addr> {
    let Ok(snapshot) = probe_adapter_snapshot(index) else {
        return Vec::new();
    };
    snapshot
        .dns_servers
        .into_iter()
        .filter_map(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub fn is_active_tunnel(index: u32, expected: &str) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: The index identifies the interface. IP Helper fills the remaining fields.
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return false;
    }
    #[cfg(test)]
    eprintln!(
        "Wintun index={index} type={} status={} alias={:?} description={:?}",
        row.Type,
        row.OperStatus,
        String::from_utf16_lossy(&row.Alias).trim_end_matches('\0'),
        String::from_utf16_lossy(&row.Description).trim_end_matches('\0')
    );
    if row.OperStatus != 1 {
        return false;
    }
    let end = row
        .Alias
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(row.Alias.len());
    let Ok(alias) = String::from_utf16(&row.Alias[..end]) else {
        return false;
    };
    matches_overlay_adapter(row.Type, &alias, expected)
}

// The pinned rust-tun passes the device name as both alias and tunnel type.
// An "et0 Tunnel" description need not contain "Wintun" or "EasyTier".
#[cfg(any(windows, test))]
fn matches_overlay_adapter(kind: u32, alias: &str, expected: &str) -> bool {
    kind == 53 // IF_TYPE_PROP_VIRTUAL
        && !expected.is_empty()
        && alias.eq_ignore_ascii_case(expected)
        && !alias.to_ascii_lowercase().starts_with("znet")
}

#[cfg(windows)]
pub fn find_interface_index_by_ipv4(target: std::net::Ipv4Addr) -> Option<std::num::NonZeroU32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP};
    let buf = read_ip_table(|ptr, size| {
        // SAFETY: null for the size probe or an aligned buffer of at least *size bytes.
        unsafe { GetIpAddrTable(ptr.cast(), size, 0) }
    })
    .ok()?;
    let count = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
    let row_size = std::mem::size_of::<MIB_IPADDRROW_XP>();
    let target_u32 = u32::from_ne_bytes(target.octets());
    for i in 0..count.min((buf.len() - 4) / row_size) {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: MIB_IPADDRROW_XP is POD and bounds are checked above.
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const MIB_IPADDRROW_XP) };
        if row.dwAddr == target_u32 {
            return std::num::NonZeroU32::new(row.dwIndex);
        }
    }
    None
}

#[cfg(target_os = "windows")]
mod system {
    use super::*;
    use crate::InterfaceKind;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpForwardTable(table: *mut c_void, size: *mut u32, order: i32) -> u32;
        fn NotifyIpInterfaceChange(
            family: u16,
            callback: Option<unsafe extern "system" fn(*mut c_void, *mut c_void, u32)>,
            context: *mut c_void,
            initial: u8,
            handle: *mut *mut c_void,
        ) -> u32;
        fn CancelMibChangeNotify2(handle: *mut c_void) -> u32;
    }
    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn PowerRegisterSuspendResumeNotification(
            flags: u32,
            recipient: *const c_void,
            registration_handle: *mut *mut c_void,
        ) -> u32;
        fn PowerUnregisterSuspendResumeNotification(registration_handle: *mut c_void) -> u32;
    }

    #[repr(C)]
    struct PowerSubscription {
        callback: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> u32,
        context: *mut c_void,
    }

    #[derive(Debug, Default)]
    pub struct SystemInterfaceSource;
    impl InterfaceSource for SystemInterfaceSource {
        fn current(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
            let bytes = read_ip_table(|ptr, size| {
                // SAFETY: null for sizing or an aligned buffer of the indicated capacity.
                unsafe { GetIpForwardTable(ptr, size, 0) }
            })?;
            let routes = decode_routes(&bytes)?;
            use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2,MIB_IF_ROW2};
            let mut indices:Vec<_> = routes.iter().filter(|r| r.default).map(|r|r.index).collect();
            indices.sort_unstable();
            indices.dedup();
            let adapters: Vec<_> = indices
                .into_iter()
                .filter_map(|index| {
                    let mut row = MIB_IF_ROW2 {
                        InterfaceIndex: index,
                        ..Default::default()
                    };
                    // SAFETY: row is a correctly sized, initialized IP Helper in/out structure.
                    if unsafe { GetIfEntry2(&mut row) } != 0 {
                        return None;
                    }
                    let decode = |s: &[u16]| {
                        String::from_utf16_lossy(
                            &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())],
                        )
                    };
                    if row.InterfaceAndOperStatusFlags._bitfield & 1 == 0 {
                        return None;
                    }
                    Some(AdapterInfo {
                        index,
                        alias: decode(&row.Alias),
                        description: decode(&row.Description),
                        if_type: row.Type,
                        up: row.OperStatus == 1,
                    })
                })
                .collect();
            Ok(select_best_physical_interface(&routes, &adapters)
                .and_then(|index| adapters.into_iter().find(|a| a.index == index))
                .map(|a| PhysicalInterface::new(a.alias, a.index, InterfaceKind::Other, None)))
        }
    }
    const INTERFACE: u8 = 1;
    const SUSPEND: u8 = 2;
    const RESUME: u8 = 4;

    struct CallbackState {
        pending: AtomicU8,
        worker: std::thread::Thread,
        stop: Arc<AtomicBool>,
    }

    unsafe fn post(context: *mut c_void, event: u8) {
        let _ = std::panic::catch_unwind(|| {
            // SAFETY: both registrations retain this context through unregistration.
            let state = unsafe { &*context.cast::<CallbackState>() };
            if !state.stop.load(Ordering::Acquire) {
                state.pending.fetch_or(event, Ordering::Release);
                state.worker.unpark();
            }
        });
    }

    unsafe extern "system" fn callback(context: *mut c_void, _row: *mut c_void, _kind: u32) {
        // SAFETY: context was supplied to NotifyIpInterfaceChange by listen.
        unsafe { post(context, INTERFACE) };
    }

    unsafe extern "system" fn power_callback(
        context: *mut c_void,
        event_type: u32,
        _setting: *mut c_void,
    ) -> u32 {
        let event = match event_type {
            0x04 => SUSPEND,
            kind if is_windows_resume_event(kind) => RESUME,
            _ => return 0,
        };
        // SAFETY: the power subscription shares the interface callback's lifetime.
        unsafe { post(context, event) };
        0
    }

    pub(super) fn watch(
        source: Arc<dyn InterfaceSource>,
        sink: Arc<dyn NetworkEventSink>,
        interval: Duration,
    ) -> Result<MonitorHandle, PlatformError> {
        let previous = source.current()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let (ready, registered) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("znet-windows-netmon".into())
            .spawn(move || listen(thread_stop, source, sink, previous, interval, ready))?;
        let handle = MonitorHandle::with_thread(stop, thread);
        registered.recv().map_err(|err| PlatformError::Unsupported(
            format!("Windows network monitor failed to start: {err}"),
        ))??;
        Ok(handle)
    }

    fn listen(
        stop: Arc<AtomicBool>,
        source: Arc<dyn InterfaceSource>,
        sink: Arc<dyn NetworkEventSink>,
        mut previous: Option<PhysicalInterface>,
        interval: Duration,
        ready: std::sync::mpsc::Sender<Result<(), PlatformError>>,
    ) {
        let state = Box::new(CallbackState {
            pending: AtomicU8::new(0),
            worker: std::thread::current(),
            stop,
        });
        let mut resume = ResumeDebounce::default();
        let context = (&*state as *const CallbackState)
            .cast_mut()
            .cast::<c_void>();
        let mut handle = std::ptr::null_mut();
        // SAFETY: the boxed callback state outlives the registration and handle is writable.
        let rc = unsafe { NotifyIpInterfaceChange(0, Some(callback), context, 0, &mut handle) };
        if rc != 0 {
            let _ = ready.send(Err(std::io::Error::from_raw_os_error(rc as i32).into()));
            return;
        }
        const DEVICE_NOTIFY_CALLBACK: u32 = 2;
        let subscription = PowerSubscription { callback: power_callback, context };
        let mut power_handle = std::ptr::null_mut();
        // SAFETY: the descriptor is a DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS with
        // a live callback context and power_handle is writable.
        let rc = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                std::ptr::from_ref(&subscription).cast(),
                &mut power_handle,
            )
        };
        if rc != 0 {
            state.stop.store(true, Ordering::Release);
            // SAFETY: the interface registration succeeded and state is still live.
            if unsafe { CancelMibChangeNotify2(handle) } != 0 {
                // An active registration may still reference the context.
                Box::leak(state);
            }
            let _ = ready.send(Err(std::io::Error::from_raw_os_error(rc as i32).into()));
            return;
        }

        if ready.send(Ok(())).is_ok() {
            while !state.stop.load(Ordering::Acquire) {
                let pending = state.pending.swap(0, Ordering::Acquire);
                if pending == 0 {
                    std::thread::park_timeout(interval.min(Duration::from_millis(100)));
                    continue;
                }
                // A panicking sink must not unwind past live Win32 registrations.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if pending & SUSPEND != 0 {
                        resume = ResumeDebounce::default();
                    }
                    if pending & RESUME != 0 && resume.check(0x12, std::time::Instant::now()) {
                        sink.on_event(NetworkEvent::Wake);
                    }
                    if pending & INTERFACE != 0 {
                        if let Ok(current) = source.current() {
                            if previous != current {
                                let old = std::mem::replace(&mut previous, current.clone());
                                sink.on_event(NetworkEvent::InterfaceChanged {
                                    previous: old,
                                    current,
                                });
                            }
                        }
                    }
                }));
            }
        }
        // SAFETY: both handles came from successful registrations and
        // state stays live during unregistration.
        let (power_rc, interface_rc) = unsafe {
            (
                PowerUnregisterSuspendResumeNotification(power_handle),
                CancelMibChangeNotify2(handle),
            )
        };
        if power_rc != 0 || interface_rc != 0 {
            // If unregistration failed, the OS may still use the context.
            Box::leak(state);
        }
    }
}
#[cfg(target_os = "windows")]
pub use system::SystemInterfaceSource;

/// Bind an IPv4 Winsock socket to the current physical interface before dialing.
#[cfg(target_os = "windows")]
pub fn bind_unicast_if(socket: usize, index: u32) -> Result<(), PlatformError> {
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, len: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }
    let value = unicast_if_value(index)?;
    // SAFETY: the four-byte value is valid for IPPROTO_IP/IP_UNICAST_IF
    // and stays live for the call. Winsock validates the socket handle.
    let rc = unsafe { setsockopt(socket, 0, 31, value.as_ptr().cast(), 4) };
    if rc != 0 {
        // SAFETY: this reads the last Winsock error on the calling thread.
        let code = unsafe { WSAGetLastError() };
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(code)));
    }
    Ok(())
}
