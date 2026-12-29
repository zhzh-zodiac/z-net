//! Process-local physical egress policy for z-net managed cores.
//! The daemon supplies the default physical interface. Never infer an interface
//! from a route to a public IP, which may point at the local transparent proxy.
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use std::{
    io::{self, Error, ErrorKind},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::OnceLock,
    time::Duration,
};

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    index: NonZeroU32,
    name: String,
    mac: Option<String>,
    ips: Vec<IpAddr>,
}

static POLICY: OnceLock<Snapshot> = OnceLock::new();

fn unavailable() -> Error {
    Error::new(
        ErrorKind::AddrNotAvailable,
        "z-net physical underlay unavailable or changed",
    )
}

fn usable(ip: &IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
        IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
    }
}

#[cfg(windows)]
fn physical(nic: &NetworkInterface) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: nic.index,
        ..Default::default()
    };
    // SAFETY: valid initialized IP Helper in/out structure with the target index.
    unsafe { GetIfEntry2(&mut row) }.is_ok()
        && row.OperStatus.0 == 1
        && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0 // HardwareInterface
}

#[cfg(target_os = "macos")]
fn physical(nic: &NetworkInterface) -> bool {
    // The parent selects the hardware port. Do not accept utun, bridge, awdl or loopback.
    nic.name
        .strip_prefix("en")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(not(any(target_os = "macos", windows)))]
fn physical(_: &NetworkInterface) -> bool {
    false
}

impl Snapshot {
    fn capture(index: NonZeroU32) -> io::Result<Self> {
        let nic = NetworkInterface::show()
            .map_err(Error::other)?
            .into_iter()
            .find(|n| n.index == index.get() && !n.internal && physical(n))
            .ok_or_else(unavailable)?;
        let mut ips: Vec<_> = nic.addr.iter().map(|a| a.ip()).filter(usable).collect();
        ips.sort_unstable();
        ips.dedup();
        if ips.is_empty() {
            return Err(unavailable());
        }
        Ok(Self {
            index,
            name: nic.name,
            mac: nic.mac_addr,
            ips,
        })
    }

    fn source(&self, requested: SocketAddr) -> io::Result<SocketAddr> {
        let ip = self
            .ips
            .iter()
            .copied()
            .find(|ip| {
                ip.is_ipv4() == requested.is_ipv4()
                    && (requested.ip().is_unspecified() || requested.ip() == *ip)
            })
            .ok_or_else(unavailable)?;
        Ok(SocketAddr::new(ip, requested.port()))
    }

    fn current(&self) -> bool {
        Self::capture(self.index).is_ok_and(|latest| latest == *self)
    }
}

pub fn init(index: NonZeroU32) -> io::Result<()> {
    let snapshot = Snapshot::capture(index)?;
    tracing::info!(?snapshot, "selected z-net underlay");
    POLICY
        .set(snapshot)
        .map_err(|_| Error::other("duplicate z-net underlay policy"))
}

pub fn enabled() -> bool {
    POLICY.get().is_some()
}

pub async fn changed() {
    let Some(snapshot) = POLICY.get() else {
        return std::future::pending().await;
    };
    loop {
        // Wall clock also advances during suspend, unlike some monotonic clocks.
        let before = std::time::SystemTime::now();
        tokio::time::sleep(Duration::from_secs(3)).await;
        if before.elapsed().is_ok_and(|d| d > Duration::from_secs(15)) || !snapshot.current() {
            return;
        }
    }
}

pub fn addresses() -> Option<Vec<IpAddr>> {
    POLICY.get().map(|p| {
        if p.current() {
            p.ips.clone()
        } else {
            Vec::new()
        }
    })
}

// Keep explicit punch ports. On stale or empty policy fail before connect.
pub fn resolve(requested: SocketAddr) -> io::Result<SocketAddr> {
    let Some(p) = POLICY.get() else {
        return Ok(requested);
    };
    if !p.current() {
        return Err(unavailable());
    }
    p.source(requested)
}

pub fn connector(remote: SocketAddr, addrs: &mut Vec<SocketAddr>) -> io::Result<()> {
    if !enabled() {
        return Ok(());
    }
    if remote.ip().is_loopback() {
        addrs.clear();
        return Ok(());
    }
    let port = addrs.first().map_or(0, SocketAddr::port);
    let ips = addresses().ok_or_else(unavailable)?;
    *addrs = candidates(ips, remote, port)?;
    tracing::debug!(?remote, ?addrs, "z-net physical connector");
    Ok(())
}

fn candidates(ips: Vec<IpAddr>, remote: SocketAddr, port: u16) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = ips
        .into_iter()
        .filter(|ip| ip.is_ipv4() == remote.is_ipv4())
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if addrs.is_empty() {
        return Err(unavailable());
    }
    Ok(addrs)
}

pub fn pin(socket: &socket2::Socket, addr: SocketAddr) -> io::Result<()> {
    if let Some(p) = POLICY.get() {
        if !p.ips.contains(&addr.ip()) || !p.current() {
            return Err(unavailable());
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows::Win32::Networking::WinSock::SOCKET;
            crate::arch::windows::set_ip_unicast_index(
                SOCKET(socket.as_raw_socket() as usize),
                &addr,
                &p.name,
                p.index.get(),
            )?;
        }
        #[cfg(target_os = "macos")]
        if addr.is_ipv4() {
            socket.bind_device_by_index_v4(Some(p.index))?;
        } else {
            socket.bind_device_by_index_v6(Some(p.index))?;
        }
    }
    Ok(())
}

pub async fn udp(v6: bool, port: u16) -> io::Result<tokio::net::UdpSocket> {
    let any = if v6 {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    let addr = resolve(SocketAddr::new(any, port))?;
    if !enabled() {
        return tokio::net::UdpSocket::bind(addr).await;
    }
    let s = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        None,
    )?;
    if v6 {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    pin(&s, addr)?;
    s.bind(&addr.into())?;
    tokio::net::UdpSocket::from_std(s.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_other_family_never_means_unbound() {
        let dst = "192.168.2.8:11010".parse().unwrap();
        assert!(candidates(Vec::new(), dst, 0).is_err());
        let mut ips = vec!["2001:db8::1".parse().unwrap()];
        assert!(candidates(ips.clone(), dst, 0).is_err());
        ips.push("192.168.2.1".parse().unwrap());
        assert_eq!(
            candidates(ips, dst, 1212).unwrap(),
            vec!["192.168.2.1:1212".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn physical_addresses_only() {
        for ip in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "169.254.8.2",
            "fe80::1",
            "ff02::1",
            "224.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!usable(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["100.64.3.1", "192.168.1.2", "2001:db8::2"] {
            assert!(usable(&ip.parse().unwrap()));
        }
    }

    #[test]
    fn source_family_port_and_membership() {
        let mut p = Snapshot {
            index: NonZeroU32::new(9).unwrap(),
            name: "wifi".into(),
            mac: None,
            ips: vec!["192.168.1.9".parse().unwrap()],
        };
        let any = "0.0.0.0:4112".parse().unwrap();
        assert_eq!(p.source(any).unwrap(), "192.168.1.9:4112".parse().unwrap());
        assert!(p.source("100.127.255.1:123".parse().unwrap()).is_err());
        assert!(p.source("[::]:9".parse().unwrap()).is_err());
        p.ips = vec!["2001:db8::5".parse().unwrap()];
        assert_eq!(
            p.source("[::]:9".parse().unwrap()).unwrap(),
            "[2001:db8::5]:9".parse().unwrap()
        );
        p.ips.clear();
        assert!(p.source(any).is_err());
    }
}
