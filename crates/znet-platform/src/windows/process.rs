use crate::{PlatformError, ProcessMatch, ProcessResolver, SocketKey, SocketProto};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// A decoded MIB_TCPROW_OWNER_PID / MIB_UDPROW_OWNER_PID record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHelperConnection {
    pub proto: SocketProto,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub pid: u32,
}

/// IP Helper table and process image lookup seam. Windows service implementations
/// use GetExtendedTcpTable/GetExtendedUdpTable and QueryFullProcessImageNameW.
pub trait IpHelperSource: Send + Sync {
    fn connections(&self, proto: SocketProto) -> Result<Vec<IpHelperConnection>, PlatformError>;
    fn connections_for_family(&self, proto: SocketProto, ip: std::net::IpAddr) -> Result<Vec<IpHelperConnection>, PlatformError> {
        Ok(self.connections(proto)?.into_iter().filter(|r| r.local.is_ipv4() == ip.is_ipv4()).collect())
    }
    fn image_path(&self, pid: u32) -> Result<Option<String>, PlatformError>;
}

/// Canonical Windows rule path: lower-case, slash separated, no redundant dots.
/// This also makes path-prefix rules deterministic on non-Windows test hosts.
pub fn normalize_windows_path(path: &str) -> String {
    let path = path
        .trim()
        .trim_matches('"')
        .replace('\\', "/")
        .to_lowercase();
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// PROCESS-NAME and PROCESS-PATH matching for a normalized Windows image path.
pub fn matches_exe(matched: &ProcessMatch, wanted: &str) -> bool {
    let name = normalize_windows_path(&matched.executable.to_string_lossy());
    let wanted = normalize_windows_path(wanted);
    !wanted.is_empty() && name.rsplit('/').next() == Some(wanted.rsplit('/').next().unwrap_or(""))
}
pub fn matches_path_prefix(matched: &ProcessMatch, wanted: &str) -> bool {
    let path = normalize_windows_path(&matched.executable.to_string_lossy());
    let prefix = normalize_windows_path(wanted);
    !prefix.is_empty() && (path == prefix || path.starts_with(&format!("{prefix}/")))
}

pub struct WindowsProcessResolver {
    source: Arc<dyn IpHelperSource>,
}
impl WindowsProcessResolver {
    pub fn new(source: Arc<dyn IpHelperSource>) -> Self {
        Self { source }
    }
}
impl ProcessResolver for WindowsProcessResolver {
    fn resolve(&self, key: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
        let rows = self.source.connections_for_family(key.proto, key.local.ip())?;
        let row = if key.proto == SocketProto::Udp {
            rows.iter().find(|r| {
                r.local == key.local
                    || (r.local.port() == key.port() && r.local.ip().is_unspecified())
            })
        } else if let Some(remote) = key.remote {
            rows.iter()
                .find(|r| r.local == key.local && r.remote == Some(remote))
        } else {
            rows.iter().find(|r| {
                r.local.port() == key.port()
                    && (r.local.ip().is_unspecified() || r.local == key.local)
            })
        };
        let Some(row) = row else { return Ok(None) };
        let Some(path) = self.source.image_path(row.pid)? else {
            return Ok(None);
        };
        let path = normalize_windows_path(&path);
        if path.is_empty() {
            return Ok(None);
        }
        let command = path.rsplit('/').next().unwrap_or_default().to_owned();
        Ok(Some(ProcessMatch::new(
            row.pid,
            command,
            PathBuf::from(path),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Source {
        rows: Vec<IpHelperConnection>,
        path: String,
    }
    impl IpHelperSource for Source {
        fn connections(
            &self,
            proto: SocketProto,
        ) -> Result<Vec<IpHelperConnection>, PlatformError> {
            Ok(self
                .rows
                .iter()
                .filter(|r| r.proto == proto)
                .cloned()
                .collect())
        }
        fn image_path(&self, _: u32) -> Result<Option<String>, PlatformError> {
            Ok(Some(self.path.clone()))
        }
    }
    #[test]
    fn exact_tcp_and_udp_matching_and_path_rules() {
        let local: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        let remote: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let rows = vec![
            IpHelperConnection {
                proto: SocketProto::Tcp,
                local,
                remote: Some("2.2.2.2:443".parse().unwrap()),
                pid: 1,
            },
            IpHelperConnection {
                proto: SocketProto::Tcp,
                local,
                remote: Some(remote),
                pid: 9,
            },
            IpHelperConnection {
                proto: SocketProto::Udp,
                local,
                remote: None,
                pid: 7,
            },
        ];
        let resolver = WindowsProcessResolver::new(Arc::new(Source {
            rows,
            path: r#"C:\Program Files\ChatGPT\ChatGPT.EXE"#.into(),
        }));
        let matched = resolver
            .resolve(&SocketKey::connection(SocketProto::Tcp, local, remote))
            .unwrap()
            .unwrap();
        assert_eq!(matched.pid, 9);
        assert!(matches_exe(&matched, "chatgpt.exe"));
        assert!(matches_path_prefix(&matched, r"c:\program files\chatgpt"));
        assert!(!matches_path_prefix(&matched, r"c:\program files\chat"));
        assert!(resolver
            .resolve(&SocketKey::connection(
                SocketProto::Tcp,
                local,
                "3.3.3.3:443".parse().unwrap()
            ))
            .unwrap()
            .is_none());
        assert_eq!(
            resolver
                .resolve(&SocketKey::connection(SocketProto::Udp, local, remote))
                .unwrap()
                .unwrap()
                .pid,
            7
        );
    }
}

#[cfg(target_os = "windows")]
mod system {
    use super::*;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::ptr;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: u32,
            reserved: u32,
        ) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            handle: *mut c_void,
            flags: u32,
            image: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp4 {
        state: u32,
        local: u32,
        local_port: u32,
        remote: u32,
        remote_port: u32,
        pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp4 {
        local: u32,
        local_port: u32,
        pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp6 {
        local: [u8; 16],
        local_scope: u32,
        local_port: u32,
        remote: [u8; 16],
        remote_scope: u32,
        remote_port: u32,
        state: u32,
        pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp6 {
        local: [u8; 16],
        local_scope: u32,
        local_port: u32,
        pid: u32,
    }
    fn port(raw: u32) -> u16 {
        u16::from_be_bytes([raw as u8, (raw >> 8) as u8])
    }
    fn v4(raw: u32, raw_port: u32) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::from(raw.to_ne_bytes()).into(), port(raw_port))
    }
    fn v6(raw: [u8; 16], scope: u32, raw_port: u32) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(raw),
            port(raw_port),
            0,
            scope,
        ))
    }
    fn table(proto: SocketProto, family: u32) -> Result<Vec<u8>, PlatformError> {
        crate::windows::network::read_ip_table(|ptr, size| {
            // SAFETY: read_ip_table passes null for sizing or an aligned output
            // buffer of at least *size bytes and keeps size writable throughout.
            unsafe {
                match proto {
                    SocketProto::Tcp => GetExtendedTcpTable(ptr, size, 0, family, 5, 0),
                    SocketProto::Udp => GetExtendedUdpTable(ptr, size, 0, family, 1, 0),
                }
            }
        })
    }
    fn rows<T: Copy>(bytes: &[u8]) -> Result<Vec<T>, PlatformError> {
        if bytes.len() < 4 {
            return Err(PlatformError::Plan("truncated IP Helper table".into()));
        }
        let count = u32::from_ne_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
        let len = std::mem::size_of::<T>();
        if count > (bytes.len() - 4) / len {
            return Err(PlatformError::Plan("invalid IP Helper row count".into()));
        }
        Ok((0..count)
            .map(|i| unsafe {
                // SAFETY: bounds checked above; IP Helper's byte buffer need not be T-aligned.
                ptr::read_unaligned(bytes[4 + i * len..].as_ptr().cast::<T>())
            })
            .collect())
    }
    pub fn owns_tcp_listener(
        pid: u32,
        addr: SocketAddr,
        allow_wildcard: bool,
    ) -> Result<bool, PlatformError> {
        let matches = |local: SocketAddr| {
            local == addr
                || (allow_wildcard && local.ip().is_unspecified() && local.port() == addr.port())
        };
        const LISTEN: u32 = 2;
        if addr.is_ipv4() {
            Ok(rows::<Tcp4>(&table(SocketProto::Tcp, 2)?)?
                .iter()
                .any(|r| r.state == LISTEN && r.pid == pid && matches(v4(r.local, r.local_port))))
        } else {
            Ok(rows::<Tcp6>(&table(SocketProto::Tcp, 23)?)?
                .iter()
                .any(|r| {
                    r.state == LISTEN
                        && r.pid == pid
                        && matches(v6(r.local, r.local_scope, r.local_port))
                }))
        }
    }
    /// Production source backed by IP Helper owner-PID tables.
    #[derive(Debug, Default)]
    pub struct SystemIpHelper;
    impl IpHelperSource for SystemIpHelper {
        fn connections(
            &self,
            proto: SocketProto,
        ) -> Result<Vec<IpHelperConnection>, PlatformError> {
            let mut out = self.connections_for_family(proto, Ipv4Addr::UNSPECIFIED.into())?;
            out.extend(self.connections_for_family(proto, Ipv6Addr::UNSPECIFIED.into())?);
            Ok(out)
        }
        fn connections_for_family(&self, proto: SocketProto, ip: std::net::IpAddr) -> Result<Vec<IpHelperConnection>, PlatformError> {
            let mut out = Vec::new();
            match (proto, ip.is_ipv4()) {
                (SocketProto::Tcp, true) => {
                    for r in rows::<Tcp4>(&table(proto, 2)?)? {
                        out.push(IpHelperConnection {
                            proto,
                            local: v4(r.local, r.local_port),
                            remote: Some(v4(r.remote, r.remote_port)),
                            pid: r.pid,
                        });
                    }
                }
                (SocketProto::Tcp, false) => {
                    for r in rows::<Tcp6>(&table(proto, 23)?)? {
                        out.push(IpHelperConnection {
                            proto,
                            local: v6(r.local, r.local_scope, r.local_port),
                            remote: Some(v6(r.remote, r.remote_scope, r.remote_port)),
                            pid: r.pid,
                        });
                    }
                }
                (SocketProto::Udp, true) => {
                    for r in rows::<Udp4>(&table(proto, 2)?)? {
                        out.push(IpHelperConnection {
                            proto,
                            local: v4(r.local, r.local_port),
                            remote: None,
                            pid: r.pid,
                        });
                    }
                }
                (SocketProto::Udp, false) => {
                    for r in rows::<Udp6>(&table(proto, 23)?)? {
                        out.push(IpHelperConnection {
                            proto,
                            local: v6(r.local, r.local_scope, r.local_port),
                            remote: None,
                            pid: r.pid,
                        });
                    }
                }
            }
            Ok(out)
        }
        fn image_path(&self, pid: u32) -> Result<Option<String>, PlatformError> {
            let handle = unsafe { OpenProcess(0x1000, 0, pid) };
            if handle.is_null() {
                return Ok(None);
            }
            let mut image = vec![0u16; 1024];
            let path = loop {
                let mut size = image.len() as u32;
                if unsafe { QueryFullProcessImageNameW(handle, 0, image.as_mut_ptr(), &mut size) } != 0 {
                    break Some(String::from_utf16_lossy(&image[..size as usize]));
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(122) || image.len() >= 32768 { break None; }
                image.resize(image.len() * 2, 0);
            };
            unsafe {
                CloseHandle(handle);
            }
            Ok(path)
        }
    }
}
#[cfg(target_os = "windows")]
pub use system::{owns_tcp_listener, SystemIpHelper};
