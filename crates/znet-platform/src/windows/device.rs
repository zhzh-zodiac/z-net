use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use crate::{FrameError, IpFamily, PlatformError, MAX_PACKET_LEN};

/// Wintun carries a bare IPv4 or IPv6 packet, with no utun address-family prefix.
pub fn decode_packet(packet: &[u8]) -> Result<IpFamily, FrameError> {
    if packet.is_empty() {
        return Err(FrameError::EmptyPacket);
    }
    if packet.len() > MAX_PACKET_LEN {
        return Err(FrameError::TooLarge(packet.len()));
    }
    IpFamily::from_packet(packet)
}

/// Packet boundary preserving I/O used by the daemon's TUN loop.
pub trait PacketIo: Send + Sync {
    fn read_packet(&self) -> Result<Vec<u8>, PlatformError>;
    fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError>;
}

/// Driver session seam. A Windows service can supply a Wintun session here;
/// ownership and driver loading remain with the privileged service.
pub struct WintunDevice {
    io: Arc<dyn PacketIo>,
}
impl WintunDevice {
    pub fn from_session(io: Arc<dyn PacketIo>) -> Self {
        Self { io }
    }
    pub fn read_packet(&self) -> Result<Vec<u8>, PlatformError> {
        let packet = self.io.read_packet()?;
        decode_packet(&packet)?;
        Ok(packet)
    }
    pub fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
        decode_packet(packet)?;
        self.io.write_packet(packet)
    }
}

/// Two-ended in-memory Wintun session. Both ends retain packet boundaries.
pub struct MemoryWintun {
    rx: Mutex<Receiver<Vec<u8>>>,
    tx: Sender<Vec<u8>>,
}
impl MemoryWintun {
    pub fn pair() -> (Arc<Self>, Arc<Self>) {
        let (a_tx, b_rx) = mpsc::channel();
        let (b_tx, a_rx) = mpsc::channel();
        (
            Arc::new(Self {
                rx: Mutex::new(a_rx),
                tx: a_tx,
            }),
            Arc::new(Self {
                rx: Mutex::new(b_rx),
                tx: b_tx,
            }),
        )
    }
}
impl PacketIo for MemoryWintun {
    fn read_packet(&self) -> Result<Vec<u8>, PlatformError> {
        self.rx
            .lock()
            .map_err(|e| PlatformError::Tun(e.to_string()))?
            .recv()
            .map_err(|e| PlatformError::Tun(e.to_string()))
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
        decode_packet(packet)?;
        self.tx
            .send(packet.to_vec())
            .map_err(|e| PlatformError::Tun(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_ipv4_ipv6_packets_roundtrip() {
        let (driver, app) = MemoryWintun::pair();
        let device = WintunDevice::from_session(app);
        for byte in [0x45, 0x60] {
            let packet = vec![byte, 1, 2, 3];
            driver.write_packet(&packet).unwrap();
            assert_eq!(device.read_packet().unwrap(), packet);
            device.write_packet(&packet).unwrap();
            assert_eq!(driver.read_packet().unwrap(), packet);
        }
        assert!(device.write_packet(&[0, 0, 0, 2, 0x45]).is_err());
    }
}

/// Wintun ABI supplied by a privileged Windows service after it loads wintun.dll.
/// The service retains ownership of the adapter and session; this wrapper only
/// borrows the session and calls the documented packet functions.
#[cfg(target_os = "windows")]
pub struct WindowsWintunSession {
    session: usize,
    receive: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8),
    allocate: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> *mut u8,
    send: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8),
    lock: Mutex<()>,
}
#[cfg(target_os = "windows")]
impl WindowsWintunSession {
    /// # Safety
    /// `session` and function pointers must refer to a live Wintun session for
    /// this wrapper's lifetime. The owner must end the session only afterward.
    pub unsafe fn from_raw(
        session: *mut std::ffi::c_void,
        receive: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u32) -> *mut u8,
        release: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8),
        allocate: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> *mut u8,
        send: unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8),
    ) -> Result<Self, PlatformError> {
        if session.is_null() {
            return Err(PlatformError::Tun("null Wintun session".into()));
        }
        Ok(Self {
            session: session as usize,
            receive,
            release,
            allocate,
            send,
            lock: Mutex::new(()),
        })
    }
}
#[cfg(target_os = "windows")]
impl PacketIo for WindowsWintunSession {
    fn read_packet(&self) -> Result<Vec<u8>, PlatformError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|e| PlatformError::Tun(e.to_string()))?;
        let mut length = 0u32;
        let ptr = unsafe { (self.receive)(self.session as *mut _, &mut length) };
        if ptr.is_null() {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let packet = unsafe { std::slice::from_raw_parts(ptr, length as usize) }.to_vec();
        unsafe {
            (self.release)(self.session as *mut _, ptr);
        }
        decode_packet(&packet)?;
        Ok(packet)
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError> {
        decode_packet(packet)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|e| PlatformError::Tun(e.to_string()))?;
        let ptr = unsafe { (self.allocate)(self.session as *mut _, packet.len() as u32) };
        if ptr.is_null() {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
            (self.send)(self.session as *mut _, ptr);
        }
        Ok(())
    }
}
