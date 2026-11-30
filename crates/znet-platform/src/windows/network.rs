use crate::{
    MonitorHandle, NetworkEvent, NetworkEventSink, NetworkMonitor, PhysicalInterface, PlatformError,
};
use std::sync::Arc;
use std::time::Duration;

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
    const ROW_LEN: usize = 56;
    if bytes.len() < 4 {
        return Err(PlatformError::Plan("truncated IP forward table".into()));
    }
    let count = u32::from_ne_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
    if count > (bytes.len() - 4) / ROW_LEN {
        return Err(PlatformError::Plan("invalid IP forward row count".into()));
    }
    let mut best: Option<(u32, u32)> = None;
    for row in bytes[4..].chunks_exact(ROW_LEN).take(count) {
        let field =
            |offset: usize| u32::from_ne_bytes(row[offset..offset + 4].try_into().expect("DWORD"));
        let (destination, mask, index, metric) = (field(0), field(4), field(16), field(36));
        if destination == 0 && mask == 0 && index != 0 && best.is_none_or(|(_, old)| metric < old) {
            best = Some((index, metric));
        }
    }
    Ok(best.map(|(index, _)| index))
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
}

#[cfg(target_os = "windows")]
mod system {
    use super::*;
    use crate::InterfaceKind;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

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
    #[derive(Debug, Default)]
    pub struct SystemInterfaceSource;
    impl InterfaceSource for SystemInterfaceSource {
        fn current(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
            let mut size = 0u32;
            let rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
            if rc != 122 {
                return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                    rc as i32,
                )));
            }
            let mut bytes = vec![0u8; size as usize];
            let rc = unsafe { GetIpForwardTable(bytes.as_mut_ptr().cast(), &mut size, 0) };
            if rc != 0 {
                return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                    rc as i32,
                )));
            }
            bytes.truncate(size as usize);
            let Some(index) = parse_default_route_table(&bytes)? else {
                return Ok(None);
            };
            Ok(Some(PhysicalInterface::new(
                format!("if{index}"),
                index,
                InterfaceKind::Other,
                None,
            )))
        }
    }
    struct CallbackState {
        source: Arc<dyn InterfaceSource>,
        sink: Arc<dyn NetworkEventSink>,
        previous: Mutex<Option<PhysicalInterface>>,
    }
    unsafe extern "system" fn callback(context: *mut c_void, _row: *mut c_void, _kind: u32) {
        // SAFETY: registration owns this Box until CancelMibChangeNotify2 returns.
        let state = unsafe { &*(context as *const CallbackState) };
        if let Ok(current) = state.source.current() {
            if let Ok(mut previous) = state.previous.lock() {
                if *previous != current {
                    state.sink.on_event(NetworkEvent::InterfaceChanged {
                        previous: previous.clone(),
                        current: current.clone(),
                    });
                    *previous = current;
                }
            }
        }
    }
    pub(super) fn watch(
        source: Arc<dyn InterfaceSource>,
        sink: Arc<dyn NetworkEventSink>,
        interval: Duration,
    ) -> Result<MonitorHandle, PlatformError> {
        let previous = source.current()?;
        let state = Box::new(CallbackState {
            source,
            sink,
            previous: Mutex::new(previous),
        });
        let context = (&*state as *const CallbackState)
            .cast_mut()
            .cast::<c_void>();
        let mut handle = std::ptr::null_mut();
        let rc = unsafe { NotifyIpInterfaceChange(0, Some(callback), context, 0, &mut handle) };
        if rc != 0 {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                rc as i32,
            )));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = handle as usize;
        let thread = std::thread::spawn(move || {
            let _state = state;
            while !thread_stop.load(Ordering::SeqCst) {
                std::thread::sleep(interval.min(Duration::from_millis(100)));
            }
            unsafe {
                CancelMibChangeNotify2(handle as *mut c_void);
            }
        });
        Ok(MonitorHandle::with_thread(stop, thread))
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
    // IPPROTO_IP = 0, IP_UNICAST_IF = 31.
    let rc = unsafe { setsockopt(socket, 0, 31, value.as_ptr().cast(), 4) };
    if rc != 0 {
        let code = unsafe { WSAGetLastError() };
        return Err(PlatformError::Io(std::io::Error::from_raw_os_error(code)));
    }
    Ok(())
}
