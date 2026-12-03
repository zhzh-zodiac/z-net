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

#[cfg(any(windows,test))]
pub(super) fn send_allocation_error(error: std::io::Error) -> Result<(), PlatformError> {
    if error.raw_os_error() == Some(111) { Ok(()) } else { Err(error.into()) }
}

/// Packet boundary preserving I/O used by the daemon's TUN loop.
pub trait PacketIo: Send + Sync {
    fn read_packet(&self) -> Result<Vec<u8>, PlatformError>;
    fn read_packet_into(&self, buf: &mut [u8]) -> Result<usize, PlatformError> {
        let packet = self.read_packet()?;
        let dst = buf.get_mut(..packet.len()).ok_or_else(|| PlatformError::Tun("packet buffer too small".into()))?;
        dst.copy_from_slice(&packet);
        Ok(packet.len())
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), PlatformError>;
    /// Ends the session so a reader blocked in [`Self::read_packet`] returns; idempotent.
    fn close(&self) {}
}

/// Driver session seam. A Windows service can supply a Wintun session here;
/// ownership and driver loading remain with the privileged service.
pub struct WintunDevice {
    io: Arc<dyn PacketIo>,
    name: Option<String>,
    interface_index: Option<u32>,
}
impl WintunDevice {
    pub fn from_session(io: Arc<dyn PacketIo>) -> Self {
        Self {
            io,
            name: None,
            interface_index: None,
        }
    }
    #[cfg(windows)]
    pub fn open(
        name: &str,
        tunnel_type: &str,
        dll_path: Option<&std::path::Path>,
    ) -> Result<Self, PlatformError> {
        let session = super::wintun::WintunSession::open(name, tunnel_type, dll_path)?;
        let interface_index = session.interface_index();
        let name = session.name().to_owned();
        Ok(Self {
            io: Arc::new(session),
            name: Some(name),
            interface_index: Some(interface_index),
        })
    }
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn interface_index(&self) -> Option<u32> {
        self.interface_index
    }
    pub fn read_packet(&self, buf: &mut [u8]) -> Result<usize, PlatformError> {
        let size = self.io.read_packet_into(buf)?;
        decode_packet(buf.get(..size).ok_or_else(|| PlatformError::Tun("invalid packet length".into()))?)?;
        Ok(size)
    }
    /// End the session so a reader blocked in [`Self::read_packet`] returns.
    pub fn close(&self) {
        self.io.close();
    }
    /// Netsh address change paired with the previous static address or DHCP state.
    /// Pass this pair to `Takeover::apply` so rollback is recorded.
    pub fn ipv4_address_pair(
        &self,
        address: std::net::Ipv4Addr,
        mask: std::net::Ipv4Addr,
        previous: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
    ) -> Result<crate::CommandPair, PlatformError> {
        let name = self
            .name
            .as_ref()
            .ok_or_else(|| PlatformError::Tun("device has no adapter name".into()))?;
        let target = format!("name={name}");
        let apply = crate::SystemCommand::new(
            "netsh",
            [
                "interface".into(),
                "ipv4".into(),
                "set".into(),
                "address".into(),
                target.clone(),
                "static".into(),
                address.to_string(),
                mask.to_string(),
            ],
        );
        let restore = match previous {
            Some((ip, mask)) => crate::SystemCommand::new(
                "netsh",
                [
                    "interface".into(),
                    "ipv4".into(),
                    "set".into(),
                    "address".into(),
                    target,
                    "static".into(),
                    ip.to_string(),
                    mask.to_string(),
                ],
            ),
            None => crate::SystemCommand::new(
                "netsh",
                [
                    "interface".into(),
                    "ipv4".into(),
                    "set".into(),
                    "address".into(),
                    target,
                    "dhcp".into(),
                ],
            ),
        };
        Ok(crate::CommandPair::new(apply, restore))
    }
    /// Netsh MTU change paired with the original MTU for rollback.
    pub fn mtu_pair(
        &self,
        mtu: u32,
        previous_mtu: u32,
    ) -> Result<crate::CommandPair, PlatformError> {
        if mtu < 576 || previous_mtu < 576 {
            return Err(PlatformError::Plan("IPv4 MTU must be at least 576".into()));
        }
        let name = self
            .name
            .as_ref()
            .ok_or_else(|| PlatformError::Tun("device has no adapter name".into()))?;
        let args = |value| {
            [
                "interface".into(),
                "ipv4".into(),
                "set".into(),
                "subinterface".into(),
                name.clone(),
                format!("mtu={value}"),
                "store=active".into(),
            ]
        };
        Ok(crate::CommandPair::new(
            crate::SystemCommand::new("netsh", args(mtu)),
            crate::SystemCommand::new("netsh", args(previous_mtu)),
        ))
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
    fn full_ring_drops_only_that_packet() {
        assert!(send_allocation_error(std::io::Error::from_raw_os_error(111)).is_ok());
        assert!(send_allocation_error(std::io::Error::from_raw_os_error(6)).is_err());
    }
    #[test]
    fn read_uses_callers_buffer() {
        struct Into;
        impl PacketIo for Into {
            fn read_packet(&self) -> Result<Vec<u8>,PlatformError>{ panic!("unexpected allocation") }
            fn read_packet_into(&self, buf:&mut [u8])->Result<usize,PlatformError>{ buf[0]=0x45; Ok(1) }
            fn write_packet(&self,_:&[u8])->Result<(),PlatformError>{Ok(())}
        }
        assert_eq!(WintunDevice::from_session(Arc::new(Into)).read_packet(&mut [0;2]).unwrap(),1);
    }
    #[test]
    fn raw_ipv4_ipv6_packets_roundtrip() {
        let (driver, app) = MemoryWintun::pair();
        let device = WintunDevice::from_session(app);
        for byte in [0x45, 0x60] {
            let packet = vec![byte, 1, 2, 3];
            driver.write_packet(&packet).unwrap();
            let mut buf = [0u8; 64];
            let len = device.read_packet(&mut buf).unwrap();
            assert_eq!(&buf[..len], packet);
            device.write_packet(&packet).unwrap();
            assert_eq!(driver.read_packet().unwrap(), packet);
        }
        assert!(device.write_packet(&[0, 0, 0, 2, 0x45]).is_err());
    }
}
