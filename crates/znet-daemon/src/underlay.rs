//! Select the EasyTier underlay independently of the proxy's split default routes.
use std::num::NonZeroU32;
use std::time::{Duration, Instant};
use znet_platform::PhysicalInterface;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Egress {
    #[default]
    Unmanaged,
    Offline,
    Physical(PhysicalInterface, Vec<std::net::SocketAddr>),
}

impl Egress {
    pub(super) fn resolvers(
        &self,
        configured: &[std::net::SocketAddr],
    ) -> Vec<std::net::SocketAddr> {
        let Self::Physical(_, dns) = self else {
            return vec![];
        };
        znet_daemon::dns_resolver::build_direct_dns_upstreams(dns, configured)
    }

    pub(super) fn index(&self) -> Result<Option<NonZeroU32>, &'static str> {
        match self {
            Self::Unmanaged => Ok(None),
            Self::Physical(p, _) if p.index != 0 => Ok(NonZeroU32::new(p.index)),
            _ => Err("EasyTier waiting for a physical interface, default routing disabled"),
        }
    }
}

fn probe() -> Option<PhysicalInterface> {
    #[cfg(target_os = "macos")]
    return super::macos_mode::probe_physical_interface();
    #[cfg(windows)]
    {
        use znet_platform::windows::{
            probe_adapter_snapshot, InterfaceSource, SystemInterfaceSource,
        };
        let mut nic = SystemInterfaceSource.current().ok()??;
        nic.address = probe_adapter_snapshot(nic.index)
            .ok()?
            .address
            .map(|(ip, _)| ip.into());
        Some(nic)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    None
}

fn servers(nic: &PhysicalInterface) -> Vec<std::net::SocketAddr> {
    #[cfg(target_os = "macos")]
    {
        use znet_platform::macos::{dns::interface_dns, route::run_network_command};
        run_network_command("networksetup", &["-listnetworkserviceorder"])
            .ok()
            .and_then(|s| znet_platform::parse_network_service_for_device(&s, &nic.name))
            .and_then(|s| interface_dns(&nic.name, &s).ok())
            .unwrap_or_default()
    }
    #[cfg(windows)]
    return super::windows_mode::physical_dns_upstreams(nic.index);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = nic;
        vec![]
    }
}

#[derive(Default)]
pub(super) struct Monitor {
    latest: Egress,
    sampled: Option<Instant>,
    missed: bool,
}

impl Monitor {
    // A single failed OS query should not disrupt a healthy network. The child
    // validates the actual addresses and interface identity before each bind.
    #[cfg(test)]
    fn observe(&mut self, result: Option<PhysicalInterface>) {
        self.observe_path(result.map(|n| (n, vec![])));
    }
    fn observe_path(&mut self, result: Option<(PhysicalInterface, Vec<std::net::SocketAddr>)>) {
        self.sampled = Some(Instant::now());
        if let Some((nic, dns)) = result.filter(|(p, _)| p.index != 0) {
            self.latest = Egress::Physical(nic, dns);
            self.missed = false;
        } else if !self.missed && matches!(self.latest, Egress::Physical(..)) {
            self.missed = true;
        } else {
            self.latest = Egress::Offline;
        }
    }

    pub(super) async fn refresh(&mut self, required: bool, force: bool) -> Egress {
        if !required {
            *self = Self::default();
        } else if force
            || self.missed
            || self
                .sampled
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        {
            self.observe_path(
                tokio::task::spawn_blocking(|| {
                    probe().map(|n| {
                        let dns = servers(&n);
                        (n, dns)
                    })
                })
                .await
                .ok()
                .flatten(),
            );
        }
        self.latest.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use znet_platform::InterfaceKind;

    fn nic(index: u32, last: u8) -> PhysicalInterface {
        PhysicalInterface::new(
            "LAN",
            index,
            InterfaceKind::Wired,
            Some([192, 168, 1, last].into()),
        )
    }

    #[test]
    fn fail_closed_then_recover_and_reselect_on_address_change() {
        let mut m = Monitor::default();
        m.observe(None);
        assert!(m.latest.index().is_err());
        m.observe(Some(nic(0, 1)));
        assert!(m.latest.index().is_err());
        m.observe(Some(nic(2, 1)));
        let original = m.latest.clone();
        assert_eq!(original.index(), Ok(NonZeroU32::new(2)));
        m.observe(None);
        assert_eq!(m.latest, original);
        m.observe(Some(nic(2, 2)));
        assert_ne!(m.latest, original);
        m.observe(Some(nic(3, 1)));
        assert_eq!(m.latest.index(), Ok(NonZeroU32::new(3)));
        m.observe(None);
        m.observe(None);
        assert!(m.latest.index().is_err());
    }

    #[tokio::test]
    async fn disabled_drops_snapshot() {
        let mut m = Monitor::default();
        m.observe(Some(nic(2, 1)));
        assert_eq!(m.refresh(false, true).await.index(), Ok(None));
        assert!(m.sampled.is_none());
    }
}
