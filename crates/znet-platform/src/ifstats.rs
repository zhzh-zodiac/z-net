//! OS network interface byte counter sampling and role classification.
//!
//! Provides cross-platform byte counters for physical interfaces, z-net TUN,
//! and EasyTier TUN so upper layers can observe layered throughput without
//! double counting virtual or down interfaces.

use std::io;

/// High-level role of an OS network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceRole {
    Physical,
    ZnetTun,
    EasyTierTun,
    Loopback,
    Other,
}

/// Raw byte counters sampled for a single OS network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceBytes {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub is_up: bool,
    pub is_loopback: bool,
}

/// Aggregated RX/TX byte counters broken down by interface layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LayeredInterfaceBytes {
    pub physical_rx: u64,
    pub physical_tx: u64,
    pub znet_tun_rx: u64,
    pub znet_tun_tx: u64,
    pub easytier_tun_rx: u64,
    pub easytier_tun_tx: u64,
}

const VIRTUAL_PREFIXES: &[&str] = &[
    "virtual",
    "tunnel",
    "awdl",
    "bridge",
    "docker",
    "veth",
    "utun",
    "tun",
    "tap",
    "llw",
    "anpi",
    "gif",
    "stf",
    "ap",
    "vmnet",
    "vbox",
    "tailscale",
    "wg",
];

const PHYSICAL_PREFIXES: &[&str] = &[
    "en",
    "eth",
    "wlan",
    "wl",
    "wi-fi",
    "ethernet",
    "本地连接",
    "以太网",
];

fn matches_hint(name: &str, hint: Option<&str>) -> bool {
    hint.map(str::trim)
        .filter(|h| !h.is_empty())
        .is_some_and(|h| name.trim().eq_ignore_ascii_case(h))
}

/// Classify a network interface into its logical role.
///
/// Precedence:
/// 1. Loopback (`is_loopback` or name starting with `lo`)
/// 2. Explicit `znet_tun` hint (case-insensitive)
/// 3. Explicit `easytier_tun` hint (case-insensitive)
/// 4. Explicit `physical_hint` (case-insensitive)
/// 5. Built-in `znet*` / `et<digits>` tunnel names
/// 6. Known virtual/tunnel prefixes -> `Other`
/// 7. Known physical prefixes -> `Physical`
/// 8. Fallback -> `Other`
pub fn classify_interface(
    name: &str,
    is_loopback: bool,
    znet_tun: Option<&str>,
    easytier_tun: Option<&str>,
    physical_hint: Option<&str>,
) -> InterfaceRole {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();

    if is_loopback || lower.starts_with("lo") {
        return InterfaceRole::Loopback;
    }

    if matches_hint(trimmed, znet_tun) {
        return InterfaceRole::ZnetTun;
    }

    if matches_hint(trimmed, easytier_tun) {
        return InterfaceRole::EasyTierTun;
    }

    if matches_hint(trimmed, physical_hint) {
        return InterfaceRole::Physical;
    }

    if lower.starts_with("znet") {
        return InterfaceRole::ZnetTun;
    }

    if let Some(rest) = lower.strip_prefix("et") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return InterfaceRole::EasyTierTun;
        }
    }

    if VIRTUAL_PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return InterfaceRole::Other;
    }

    if PHYSICAL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return InterfaceRole::Physical;
    }

    InterfaceRole::Other
}

/// Aggregate raw per-interface byte counters into layered totals.
///
/// Only interfaces with `is_up == true` are summed. If `physical_hint` is
/// `Some(hint)` and matches at least one `is_up` physical interface, only
/// matching physical interface(s) are summed to avoid double counting
/// multi-homed or bridge aliases; otherwise all `is_up` physical interfaces
/// are summed.
pub fn aggregate_interface_bytes(
    entries: &[InterfaceBytes],
    znet_tun: Option<&str>,
    easytier_tun: Option<&str>,
    physical_hint: Option<&str>,
) -> LayeredInterfaceBytes {
    let hint_matches_up_physical = physical_hint
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .is_some_and(|_| {
            entries.iter().any(|entry| {
                entry.is_up
                    && matches_hint(&entry.name, physical_hint)
                    && classify_interface(
                        &entry.name,
                        entry.is_loopback,
                        znet_tun,
                        easytier_tun,
                        physical_hint,
                    ) == InterfaceRole::Physical
            })
        });

    let mut out = LayeredInterfaceBytes::default();

    for entry in entries {
        if !entry.is_up {
            continue;
        }

        match classify_interface(
            &entry.name,
            entry.is_loopback,
            znet_tun,
            easytier_tun,
            physical_hint,
        ) {
            InterfaceRole::Physical => {
                if !hint_matches_up_physical || matches_hint(&entry.name, physical_hint) {
                    out.physical_rx = out.physical_rx.saturating_add(entry.rx_bytes);
                    out.physical_tx = out.physical_tx.saturating_add(entry.tx_bytes);
                }
            }
            InterfaceRole::ZnetTun => {
                out.znet_tun_rx = out.znet_tun_rx.saturating_add(entry.rx_bytes);
                out.znet_tun_tx = out.znet_tun_tx.saturating_add(entry.tx_bytes);
            }
            InterfaceRole::EasyTierTun => {
                out.easytier_tun_rx = out.easytier_tun_rx.saturating_add(entry.rx_bytes);
                out.easytier_tun_tx = out.easytier_tun_tx.saturating_add(entry.tx_bytes);
            }
            InterfaceRole::Loopback | InterfaceRole::Other => {}
        }
    }

    out
}

/// Sample OS network interface byte counters on the current host.
pub fn sample_interface_bytes() -> io::Result<Vec<InterfaceBytes>> {
    platform::sample_interface_bytes()
}

/// Sample OS network interface byte counters and aggregate them by layer.
pub fn sample_layered_bytes(
    znet_tun: Option<&str>,
    easytier_tun: Option<&str>,
    physical_hint: Option<&str>,
) -> io::Result<LayeredInterfaceBytes> {
    let entries = sample_interface_bytes()?;
    Ok(aggregate_interface_bytes(
        &entries,
        znet_tun,
        easytier_tun,
        physical_hint,
    ))
}

#[cfg(target_os = "macos")]
mod platform {
    use super::InterfaceBytes;
    use std::{
        io,
        mem::{offset_of, size_of},
        ptr,
    };

    pub(super) fn sample_interface_bytes() -> io::Result<Vec<InterfaceBytes>> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
        for _ in 0..3 {
            let mut size = 0usize;
            // SAFETY: the six-element MIB is live and a null oldp requests the byte count.
            if unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as u32,
                    ptr::null_mut(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u8; size];
            // SAFETY: oldp is writable for size bytes, no new value is supplied.
            if unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as u32,
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    ptr::null_mut(),
                    0,
                )
            } == 0
            {
                buf.truncate(size);
                return parse(&buf);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOMEM) {
                return Err(error);
            }
        }
        Err(io::Error::other("interface list kept growing"))
    }

    fn parse(mut buf: &[u8]) -> io::Result<Vec<InterfaceBytes>> {
        let mut entries = Vec::new();
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "truncated routing message");
        while !buf.is_empty() {
            if buf.len() < 4 {
                return Err(invalid());
            }
            let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
            if len < 4 || len > buf.len() {
                return Err(invalid());
            }
            let (msg, rest) = buf.split_at(len);
            buf = rest;
            if i32::from(msg[3]) != libc::RTM_IFINFO2 {
                continue;
            }
            let link = msg
                .get(size_of::<libc::if_msghdr2>()..)
                .ok_or_else(invalid)?;
            // SAFETY: the complete integer-only header was bounds checked above.
            // Routing messages are variable length and may not be naturally aligned.
            let hdr = unsafe { ptr::read_unaligned(msg.as_ptr().cast::<libc::if_msghdr2>()) };
            if hdr.ifm_addrs & libc::RTA_IFP == 0 {
                continue;
            }
            let name_start = offset_of!(libc::sockaddr_dl, sdl_data);
            let name_len = usize::from(
                *link
                    .get(offset_of!(libc::sockaddr_dl, sdl_nlen))
                    .ok_or_else(invalid)?,
            );
            let name = link
                .get(..usize::from(link[0]))
                .and_then(|s| s.get(name_start..name_start + name_len))
                .ok_or_else(invalid)?;
            entries.push(InterfaceBytes {
                name: String::from_utf8_lossy(name).into_owned(),
                rx_bytes: hdr.ifm_data.ifi_ibytes,
                tx_bytes: hdr.ifm_data.ifi_obytes,
                is_up: hdr.ifm_flags & libc::IFF_UP != 0,
                is_loopback: hdr.ifm_flags & libc::IFF_LOOPBACK != 0,
            });
        }
        Ok(entries)
    }

    #[test]
    fn counters_survive_four_gib_and_bad_lengths_are_rejected() {
        let header = size_of::<libc::if_msghdr2>();
        let len = header + offset_of!(libc::sockaddr_dl, sdl_data) + 3;
        let mut msg = vec![0; len];
        msg[..2].copy_from_slice(&(len as u16).to_ne_bytes());
        msg[3] = libc::RTM_IFINFO2 as u8;
        let addrs = offset_of!(libc::if_msghdr2, ifm_addrs);
        msg[addrs..addrs + 4].copy_from_slice(&libc::RTA_IFP.to_ne_bytes());
        let rx = offset_of!(libc::if_msghdr2, ifm_data.ifi_ibytes);
        msg[rx..rx + 8].copy_from_slice(&(1u64 << 36).to_ne_bytes());
        msg[header] = (len - header) as u8;
        msg[header + offset_of!(libc::sockaddr_dl, sdl_nlen)] = 3;
        msg[len - 3..].copy_from_slice(b"en0");
        let entries = parse(&msg).unwrap();
        assert_eq!(entries[0].name, "en0");
        assert_eq!(entries[0].rx_bytes, 1u64 << 36);
        assert!(parse(&msg[..len - 1]).is_err());
        assert!(parse(&[0; 4]).is_err());
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::io;
    use std::ptr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    use super::InterfaceBytes;

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    struct MibTableGuard(*mut MIB_IF_TABLE2);

    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetIfTable2` and is released once via `FreeMibTable`.
                unsafe {
                    FreeMibTable(self.0.cast());
                }
            }
        }
    }

    pub(super) fn sample_interface_bytes() -> io::Result<Vec<InterfaceBytes>> {
        let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
        // SAFETY: `table` is a valid out-pointer; on `NO_ERROR` (0), Windows allocates a
        // `MIB_IF_TABLE2` buffer that must be freed with `FreeMibTable`.
        let rc = unsafe { GetIfTable2(&mut table) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _guard = MibTableGuard(table);
        if table.is_null() {
            return Ok(Vec::new());
        }

        // SAFETY: `table` is non-null and initialized by `GetIfTable2`.
        let num_entries = unsafe { (*table).NumEntries as usize };
        // SAFETY: `MIB_IF_TABLE2.Table` is a trailing variable-length array of `NumEntries`
        // contiguous `MIB_IF_ROW2` elements owned by `_guard`.
        let rows = unsafe {
            let rows_ptr = ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
            std::slice::from_raw_parts(rows_ptr, num_entries)
        };

        let mut entries = Vec::with_capacity(num_entries);
        for row in rows {
            let alias_len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..alias_len]);
            entries.push(InterfaceBytes {
                name,
                rx_bytes: row.InOctets,
                tx_bytes: row.OutOctets,
                is_up: row.OperStatus == IfOperStatusUp,
                is_loopback: row.Type == IF_TYPE_SOFTWARE_LOOPBACK,
            });
        }

        Ok(entries)
    }
}

/// Parse Linux `/proc/net/dev` content into [`InterfaceBytes`] entries.
///
/// `flags_lookup` returns `(is_up, is_loopback)` for a given interface name.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_net_dev<F>(content: &str, flags_lookup: F) -> Vec<InterfaceBytes>
where
    F: Fn(&str) -> (bool, bool),
{
    let mut entries = Vec::new();
    for line in content.lines().skip(2) {
        let Some((raw_name, stats)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        let mut fields = stats.split_whitespace();
        let Some(rx_bytes) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        // /proc/net/dev columns after ':':
        // 0: rx_bytes, 1..=7: rx_packets..rx_multicast, 8: tx_bytes
        let Some(tx_bytes) = fields.nth(7).and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let (is_up, is_loopback) = flags_lookup(name);
        entries.push(InterfaceBytes {
            name: name.to_owned(),
            rx_bytes,
            tx_bytes,
            is_up,
            is_loopback,
        });
    }
    entries
}

/// Parse Linux `/sys/class/net/<iface>/flags` hex string into `(is_up, is_loopback)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_iface_flags(raw: &str) -> Option<(bool, bool)> {
    const IFF_UP: u32 = 0x1;
    const IFF_LOOPBACK: u32 = 0x8;
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let flags = u32::from_str_radix(hex, 16).ok()?;
    Some(((flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) != 0))
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::io;

    use super::{parse_linux_iface_flags, parse_proc_net_dev, InterfaceBytes};

    pub(super) fn sample_interface_bytes() -> io::Result<Vec<InterfaceBytes>> {
        let content = fs::read_to_string("/proc/net/dev")?;
        Ok(parse_proc_net_dev(&content, |name| {
            let flags_path = format!("/sys/class/net/{name}/flags");
            fs::read_to_string(&flags_path)
                .ok()
                .and_then(|raw| parse_linux_iface_flags(&raw))
                .unwrap_or_else(|| (true, name == "lo"))
        }))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use std::io;

    use super::InterfaceBytes;

    pub(super) fn sample_interface_bytes() -> io::Result<Vec<InterfaceBytes>> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, rx: u64, tx: u64, is_up: bool, is_loopback: bool) -> InterfaceBytes {
        InterfaceBytes {
            name: name.to_string(),
            rx_bytes: rx,
            tx_bytes: tx,
            is_up,
            is_loopback,
        }
    }

    #[test]
    fn classify_macos_interfaces() {
        assert_eq!(
            classify_interface("en0", false, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::Physical
        );
        assert_eq!(
            classify_interface("utun3", false, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::ZnetTun
        );
        assert_eq!(
            classify_interface("UTUN3", false, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::ZnetTun
        );
        assert_eq!(
            classify_interface("utun4", false, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::EasyTierTun
        );
        assert_eq!(
            classify_interface("utun5", false, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("lo0", true, Some("utun3"), Some("utun4"), Some("en0")),
            InterfaceRole::Loopback
        );
        assert_eq!(
            classify_interface("lo0", false, None, None, None),
            InterfaceRole::Loopback
        );
        assert_eq!(
            classify_interface("awdl0", false, None, None, None),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("bridge0", false, None, None, None),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("llw0", false, None, None, None),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("anpi0", false, None, None, None),
            InterfaceRole::Other
        );
    }

    #[test]
    fn classify_windows_and_generic_interfaces() {
        assert_eq!(
            classify_interface("Ethernet", false, None, None, None),
            InterfaceRole::Physical
        );
        assert_eq!(
            classify_interface("Wi-Fi", false, None, None, None),
            InterfaceRole::Physical
        );
        assert_eq!(
            classify_interface("以太网", false, None, None, None),
            InterfaceRole::Physical
        );
        assert_eq!(
            classify_interface("本地连接", false, None, None, None),
            InterfaceRole::Physical
        );
        assert_eq!(
            classify_interface("znet0", false, None, None, None),
            InterfaceRole::ZnetTun
        );
        assert_eq!(
            classify_interface("et0", false, None, None, None),
            InterfaceRole::EasyTierTun
        );
        assert_eq!(
            classify_interface("et12", false, None, None, None),
            InterfaceRole::EasyTierTun
        );
        assert_eq!(
            classify_interface("Loopback Pseudo-Interface 1", true, None, None, None),
            InterfaceRole::Loopback
        );
        assert_eq!(
            classify_interface("Loopback Pseudo-Interface 1", false, None, None, None),
            InterfaceRole::Loopback
        );
        assert_eq!(
            classify_interface("vEthernet (WSL)", false, None, None, None),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("tailscale0", false, None, None, None),
            InterfaceRole::Other
        );
        assert_eq!(
            classify_interface("wg0", false, None, None, None),
            InterfaceRole::Other
        );
        // Physical hint overrides an otherwise unrecognised name.
        assert_eq!(
            classify_interface("custom_nic", false, None, None, Some("CUSTOM_NIC")),
            InterfaceRole::Physical
        );
    }

    #[test]
    fn aggregate_without_physical_hint_sums_all_up_physical_and_tuns() {
        let entries = vec![
            iface("en0", 1000, 2000, true, false),
            iface("en1", 300, 400, true, false),
            iface("en2", 9999, 9999, false, false), // down -> ignored
            iface("utun3", 500, 600, true, false),
            iface("utun4", 700, 800, true, false),
            iface("lo0", 1234, 5678, true, true),
            iface("awdl0", 50, 60, true, false),
        ];

        let agg = aggregate_interface_bytes(&entries, Some("utun3"), Some("utun4"), None);
        assert_eq!(
            agg,
            LayeredInterfaceBytes {
                physical_rx: 1300,
                physical_tx: 2400,
                znet_tun_rx: 500,
                znet_tun_tx: 600,
                easytier_tun_rx: 700,
                easytier_tun_tx: 800,
            }
        );
    }

    #[test]
    fn aggregate_with_matching_physical_hint_avoids_double_counting() {
        let entries = vec![
            iface("en0", 1000, 2000, true, false),
            iface("en1", 300, 400, true, false),
            iface("znet0", 100, 150, true, false),
            iface("et0", 200, 250, true, false),
            iface("et1", 999, 999, false, false), // down -> ignored
        ];

        let agg = aggregate_interface_bytes(&entries, None, None, Some("EN0"));
        assert_eq!(
            agg,
            LayeredInterfaceBytes {
                physical_rx: 1000,
                physical_tx: 2000,
                znet_tun_rx: 100,
                znet_tun_tx: 150,
                easytier_tun_rx: 200,
                easytier_tun_tx: 250,
            }
        );
    }

    #[test]
    fn aggregate_falls_back_when_physical_hint_is_down_or_missing() {
        let entries = vec![
            iface("en0", 1000, 2000, false, false), // hinted interface is down
            iface("en1", 300, 400, true, false),
            iface("en2", 50, 60, true, false),
        ];

        let agg = aggregate_interface_bytes(&entries, None, None, Some("en0"));
        assert_eq!(
            agg,
            LayeredInterfaceBytes {
                physical_rx: 350,
                physical_tx: 460,
                ..Default::default()
            }
        );
    }

    #[test]
    fn sample_interface_bytes_smoke_test() {
        let entries = sample_interface_bytes().expect("sample_interface_bytes should succeed");
        #[cfg(target_os = "macos")]
        {
            assert!(
                !entries.is_empty(),
                "macOS host should report at least one AF_LINK interface"
            );
        }
        let layered = sample_layered_bytes(None, None, None)
            .expect("sample_layered_bytes should succeed");
        let _ = (entries.len(), layered);
    }

    #[test]
    fn parse_proc_net_dev_extracts_linux_counters_and_flags() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 123456      100    0    0    0     0          0         0   123456      100    0    0    0     0       0          0
  eth0: 987654321  5000    0    0    0     0          0         0 123456789   4000    0    0    0     0       0          0
   et0: 111222      300    0    0    0     0          0         0   333444      200    0    0    0     0       0          0
docker0: 999          1    0    0    0     0          0         0      888        1    0    0    0     0       0          0
";
        let entries = parse_proc_net_dev(sample, |name| match name {
            "lo" => parse_linux_iface_flags("0x9\n").unwrap(),
            "docker0" => parse_linux_iface_flags("0x1002\n").unwrap(), // down
            _ => parse_linux_iface_flags("0x1003\n").unwrap(),         // up
        });
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].name, "lo");
        assert!(entries[0].is_up && entries[0].is_loopback);
        assert_eq!(entries[1].name, "eth0");
        assert_eq!(entries[1].rx_bytes, 987654321);
        assert_eq!(entries[1].tx_bytes, 123456789);
        assert!(entries[1].is_up && !entries[1].is_loopback);
        assert_eq!(entries[2].name, "et0");
        assert_eq!(entries[2].rx_bytes, 111222);
        assert_eq!(entries[2].tx_bytes, 333444);
        assert!(!entries[3].is_up);

        let layered = aggregate_interface_bytes(&entries, None, None, Some("eth0"));
        assert_eq!(
            layered,
            LayeredInterfaceBytes {
                physical_rx: 987654321,
                physical_tx: 123456789,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 111222,
                easytier_tun_tx: 333444,
            }
        );
    }
}
