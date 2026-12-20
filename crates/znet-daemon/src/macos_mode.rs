//! macOS `utun` 平台后端（实现 [`PlatformBackend`]）。
//!
//! 底层 shell 命令与路由/DNS 解析全部下沉在 [`znet_platform::macos`]，本文件只做薄编排：
//! 1. 启动前清理残留的 `198.18.0.1` DNS 并打开常驻 `utun`；
//! 2. 探测活跃物理出口 `(name, index, gateway, dns_upstreams)`；
//! 3. 下发 `ifconfig` -> `-ifscope` 默认路由 -> `utun` 路由 -> DNS，退出时逆序还原；
//! 4. 巡检 `(name, gateway)` 变化与丢失路由自愈。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::mpsc;

use znet_daemon::config::ZnetConfig;
use znet_daemon::logging;
use znet_daemon::state::DaemonState;
use znet_platform::macos::{
    check_missing_takeover_routes, cleanup_stale_fake_dns, ensure_ifscope_default_route,
    has_ifscope_default_route, macos_gateway_bypass_pair, macos_ifscope_default_pair,
    parse_netstat_ipv4_prefixes, probe_default_gateway, reapply_route_specs, resolve_dns_service,
    snapshot_service_dns, utun_address_pair, DnsPlan, RoutePlan, RouteSpec, TakeoverPlan,
    TunDevice,
};
use znet_platform::{
    ipv4_bypass_cidrs, CommandPair, CommandRunner, MacNetworkMonitor, NetworkMonitor,
    PlatformError, SystemRunner, Takeover, FRAME_HEADER_LEN, MAX_PACKET_LEN,
};

use super::tun_common::{proxy_virtual_routes, FAKE_DNS_IP, PROXY_TUN_IPV4, PROXY_TUN_PREFIX};
use super::tun_runner::{
    HealthCheck, PacketReceiver, PacketWriter, PhysicalEndpoint, PlatformBackend, TakeoverSession,
};

/// 探测当前活跃物理网卡及接口索引（供 `main.rs` 启动初始化使用）。
pub(super) fn probe_physical_interface() -> Option<znet_platform::PhysicalInterface> {
    MacNetworkMonitor::new().probe().ok().flatten()
}

/// 读取当前 macOS 物理网卡的真实 IPv4 上游 DNS。
pub(super) fn physical_dns_upstreams() -> Vec<SocketAddr> {
    znet_platform::macos::physical_dns_upstreams()
}

struct MacTunWriter {
    tun: Arc<TunDevice>,
    dropped: std::sync::atomic::AtomicU64,
}

impl PacketWriter for MacTunWriter {
    fn write_packet(&self, packet: &[u8]) -> Result<(), String> {
        match self.tun.write_packet(packet) {
            Err(err) if znet_platform::macos::tun::is_transient_write_error(&err) => {
                let count = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if count.is_power_of_two() {
                    logging::warn(
                        "utun",
                        format!("dropped {count} packets on utun write errors: {err}"),
                    );
                }
                Ok(())
            }
            result => result.map_err(|err| err.to_string()),
        }
    }
}

struct UtunReader {
    tun: Arc<TunDevice>,
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for UtunReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

fn read_packets(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, PlatformError>,
    tx: mpsc::Sender<Result<Vec<u8>, String>>,
    stop: &AtomicBool,
    failed: &AtomicBool,
) {
    let mut buf = vec![0; FRAME_HEADER_LEN + MAX_PACKET_LEN];
    while !stop.load(Ordering::Acquire) {
        let mut packet = match read(&mut buf) {
            Ok(len) => Ok(buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec()),
            Err(PlatformError::Io(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(PlatformError::Frame(_)) => continue,
            Err(err) => {
                failed.store(true, Ordering::Release);
                let _ = tx.try_send(Err(err.to_string()));
                break;
            }
        };
        while !stop.load(Ordering::Acquire) {
            match tx.try_send(packet) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(value)) => {
                    packet = value;
                    thread::park_timeout(Duration::from_millis(5));
                }
            }
        }
    }
}

fn recover_dns() -> Result<(), String> {
    cleanup_stale_fake_dns(IpAddr::V4(FAKE_DNS_IP))
        .map_err(|err| format!("macOS DNS recovery: {err}"))
        .map(|service| {
            if let Some(service) = service {
                logging::info("macos-dns", format!("restored DNS snapshot for {service}"));
            }
        })
}

pub(super) struct MacosBackend {
    startup_physical_device: Option<String>,
    reader: Mutex<Option<UtunReader>>,
    active_route_specs: RwLock<Vec<RouteSpec>>,
    active_dns: RwLock<Option<DnsPlan>>,
}

impl MacosBackend {
    pub fn new(startup_physical_device: Option<String>) -> Self {
        Self {
            startup_physical_device,
            reader: Mutex::new(None),
            active_route_specs: RwLock::new(Vec::new()),
            active_dns: RwLock::new(None),
        }
    }
    fn ensure_reader(
        &self,
        state: &DaemonState,
        open: impl FnOnce() -> Result<TunDevice, String>,
    ) -> Result<Option<PacketReceiver>, String> {
        let mut reader = self.reader.lock().unwrap_or_else(|e| e.into_inner());
        if reader.as_ref().is_some_and(|reader| {
            !reader.failed.load(Ordering::Acquire)
                && reader
                    .thread
                    .as_ref()
                    .is_some_and(|thread| !thread.is_finished())
        }) {
            return Ok(None);
        }
        drop(reader.take());
        state.clear_tun();
        let tun = Arc::new(open()?);
        tun.set_read_timeout(Duration::from_millis(100))
            .map_err(|err| format!("configure utun read timeout: {err}"))?;
        let (tx, rx) = mpsc::channel(256);
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let thread = thread::Builder::new()
            .name("utun-reader".into())
            .spawn({
                let tun = Arc::clone(&tun);
                let stop = Arc::clone(&stop);
                let failed = Arc::clone(&failed);
                move || {
                    read_packets(
                        |buf| tun.read_frame(buf).map(|(_, len)| len),
                        tx,
                        &stop,
                        &failed,
                    )
                }
            })
            .map_err(|err| format!("spawn utun reader: {err}"))?;
        state.set_tun(tun.name());
        logging::info("macos-tun", format!("opened {}", tun.name()));
        *reader = Some(UtunReader {
            tun,
            stop,
            failed,
            thread: Some(thread),
        });
        Ok(Some(rx))
    }
}

fn physical_changed(previous: Option<&PhysicalEndpoint>, latest: &PhysicalEndpoint) -> bool {
    previous.is_none_or(|prev| prev.name != latest.name || prev.gateway != latest.gateway)
}

impl PlatformBackend for MacosBackend {
    fn label(&self) -> &'static str {
        "macOS"
    }

    #[cfg(target_os = "macos")]
    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        Some(Arc::new(MacNetworkMonitor::new()))
    }

    fn prepare_startup(&self, state: &DaemonState) -> Result<Option<PacketReceiver>, String> {
        if !znet_platform::tun_available() {
            return Err("real TUN is not available on this platform; use --dry-run".into());
        }
        if let Err(err) = recover_dns() {
            logging::error("macos-dns", &err);
            state.retain_failed_restore(err, Box::new(recover_dns));
        }
        self.refresh_persistent_reader(state)
    }

    fn refresh_persistent_reader(
        &self,
        state: &DaemonState,
    ) -> Result<Option<PacketReceiver>, String> {
        self.ensure_reader(state, || {
            TunDevice::open(None).map_err(|err| format!("open utun (need root): {err}"))
        })
    }

    fn probe_physical(&self) -> Option<PhysicalEndpoint> {
        let iface = probe_physical_interface()?;
        let gateway = probe_default_gateway(&iface.name);
        let dns_upstreams = physical_dns_upstreams();
        Some(PhysicalEndpoint {
            name: iface.name,
            index: NonZeroU32::new(iface.index),
            gateway,
            dns_upstreams,
        })
    }

    fn requires_physical_for_capture(&self) -> bool {
        true
    }

    fn platform_takeover_config_changed(&self, installed: &ZnetConfig, next: &ZnetConfig) -> bool {
        next.dns.enabled && installed.daemon.dns_service != next.daemon.dns_service
    }

    fn enter_takeover(
        &self,
        state: &DaemonState,
        config: &ZnetConfig,
        remote_subnets: &[IpNet],
        physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String> {
        let tun = self
            .reader
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|reader| Arc::clone(&reader.tun))
            .ok_or("macOS utun is not initialized")?;

        let _ = remote_subnets;
        let address = PROXY_TUN_IPV4;
        let mask = Ipv4Addr::from(u32::MAX << (32 - PROXY_TUN_PREFIX));

        let active_dev = physical
            .map(|p| p.name.clone())
            .or_else(|| self.startup_physical_device.clone());
        let active_gw = physical
            .and_then(|p| p.gateway)
            .or_else(|| active_dev.as_deref().and_then(probe_default_gateway));

        // 双 TUN 解耦：z-net 代理 TUN 只接管自身链路网段、Fake-IP 网段与互联网 /1；
        // 虚拟网段与对端子网由 EasyTier 原生 TUN 自行维护。
        let route_plan = RoutePlan::build(
            tun.name(),
            proxy_virtual_routes(&config.dns),
            std::iter::empty::<IpNet>(),
            config.daemon.capture_internet,
        )
        .map_err(|err| format!("route plan: {err}"))?;
        let route_specs = route_plan.sorted_specs();

        let dns_plan = if config.dns.enabled {
            let dns_service =
                resolve_dns_service(&config.daemon.dns_service, active_dev.as_deref())
                    .map_err(|err| format!("resolve DNS service: {err}"))?;
            let previous = snapshot_service_dns(&dns_service)
                .map_err(|err| format!("capture original DNS: {err}"))?;
            if previous.contains(&IpAddr::V4(FAKE_DNS_IP)) {
                return Err(format!(
                    "{dns_service} already contains takeover DNS and has no recovery snapshot"
                ));
            }
            let prev_text = if previous.is_empty() {
                "DHCP/Empty".to_owned()
            } else {
                previous
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            println!("dns service  {dns_service} (previous: {prev_text})");
            logging::info(
                "macos-takeover",
                format!("dns service={dns_service} previous={prev_text}"),
            );
            Some(
                DnsPlan::new(dns_service, vec![IpAddr::V4(FAKE_DNS_IP)])
                    .map_err(|err| format!("dns plan: {err}"))?
                    .with_previous(previous),
            )
        } else {
            None
        };

        let mut pairs: Vec<CommandPair> = vec![utun_address_pair(
            tun.name(),
            address,
            mask,
            u32::from(config.daemon.mtu),
        )];
        if config.daemon.capture_internet {
            if let (Some(dev), Some(gw)) = (active_dev.as_deref(), active_gw) {
                if !has_ifscope_default_route(dev) {
                    pairs.push(macos_ifscope_default_pair(gw, dev));
                    logging::info(
                        "macos-takeover",
                        format!("adding ifscope default route: default via {gw} -ifscope {dev}"),
                    );
                }
            }
            if let Some(gw) = active_gw {
                let output = znet_platform::macos::route::run_network_command(
                    "netstat",
                    &["-rn", "-f", "inet"],
                )
                .map_err(|err| format!("snapshot IPv4 routes: {err}"))?;
                let existing = parse_netstat_ipv4_prefixes(&output);
                let fallback_dns;
                let dns_upstreams = if let Some(physical) = physical {
                    &physical.dns_upstreams
                } else {
                    fallback_dns = physical_dns_upstreams();
                    &fallback_dns
                };
                pairs.extend(
                    ipv4_bypass_cidrs(dns_upstreams, &config.network.peers)
                        .into_iter()
                        .filter(|cidr| !existing.contains(cidr))
                        .map(|cidr| macos_gateway_bypass_pair(cidr, gw)),
                );
            }
        }
        let has_dns = dns_plan.is_some();
        if let Some(plan) = &dns_plan {
            plan.persist_snapshot()
                .map_err(|err| format!("persist original DNS: {err}"))?;
        }
        pairs.extend(TakeoverPlan::new(route_plan, dns_plan.clone()).pairs());
        for pair in &pairs {
            logging::debug(
                "macos-takeover",
                format!("apply: {}", pair.apply.display_line()),
            );
        }

        let mut runner = SystemRunner;
        let mut takeover = Takeover::default();
        let apply = takeover.apply_pairs(&pairs, &mut runner);
        let rollback_pending = !takeover.is_empty();
        let mut restore = move || {
            takeover
                .restore(&mut SystemRunner)
                .map_err(|err| format!("macOS restore: {err}"))?;
            if has_dns {
                recover_dns()?;
            }
            Ok(())
        };
        if let Err(err) = apply {
            let message = format!("macOS takeover: {err}");
            if rollback_pending {
                state.retain_failed_restore(message.clone(), Box::new(restore));
            } else if let Err(restore_err) = restore() {
                state.retain_failed_restore(restore_err, Box::new(restore));
            }
            return Err(message);
        }

        let missing_after_apply = check_missing_takeover_routes(
            tun.name(),
            config.dns.enabled,
            config.daemon.capture_internet,
        );
        if !missing_after_apply.is_empty() {
            let summary = missing_after_apply
                .iter()
                .map(|(label, got)| format!("{label} -> {}", got.as_deref().unwrap_or("none")))
                .collect::<Vec<_>>()
                .join(", ");
            logging::warn(
                "macos-route",
                format!("routes missing right after apply ({summary}); reapplying"),
            );
            let (restored, errs) = reapply_route_specs(&route_specs);
            logging::warn(
                "macos-route",
                format!("reapplied {restored} route(s); errors={}", errs.join("; ")),
            );
        }

        *self
            .active_route_specs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = route_specs;
        *self.active_dns.write().unwrap_or_else(|e| e.into_inner()) = dns_plan;
        println!("takeover     {} command(s) applied", pairs.len());

        let active_physical = physical.cloned().or_else(|| {
            active_dev.map(|name| PhysicalEndpoint {
                name,
                index: None,
                gateway: active_gw,
                dns_upstreams: physical_dns_upstreams(),
            })
        });

        Ok(TakeoverSession::new(
            tun.name().to_owned(),
            Arc::new(MacTunWriter {
                tun,
                dropped: Default::default(),
            }),
            active_physical,
            None,
            false,
            restore,
        ))
    }

    fn check_and_heal(
        &self,
        tun_name: &str,
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
        _stop: &AtomicBool,
    ) -> HealthCheck {
        if let Some(latest) = self.probe_physical() {
            if physical_changed(active_physical, &latest) {
                return HealthCheck::NeedReapply {
                    reason: format!(
                        "physical endpoint changed to ({}, {:?})",
                        latest.name, latest.gateway
                    ),
                    next_physical: Some(latest),
                };
            }
        }

        let mut healed_notes = Vec::new();
        let mut mismatches = Vec::new();
        let mut unverified = None;
        if config.daemon.capture_internet {
            if let Some(prev) = active_physical {
                if let Some(gw) = prev.gateway {
                    match ensure_ifscope_default_route(gw, &prev.name) {
                        Ok(true) if has_ifscope_default_route(&prev.name) => healed_notes.push(
                            format!("restored ifscope default via {gw} -ifscope {}", prev.name),
                        ),
                        Ok(false) if has_ifscope_default_route(&prev.name) => {}
                        Ok(_) => mismatches.push(format!(
                            "ifscope default on {} remains unavailable",
                            prev.name
                        )),
                        Err(err) => {
                            mismatches.push(format!("ifscope default on {}: {err}", prev.name))
                        }
                    }
                }
            }
        }

        let missing = check_missing_takeover_routes(
            tun_name,
            config.dns.enabled,
            config.daemon.capture_internet,
        );
        if !missing.is_empty() {
            let summary = missing
                .iter()
                .map(|(label, got)| format!("{label} -> {}", got.as_deref().unwrap_or("none")))
                .collect::<Vec<_>>()
                .join(", ");
            let specs = self
                .active_route_specs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (restored, errs) = reapply_route_specs(&specs);
            let remaining = check_missing_takeover_routes(
                tun_name,
                config.dns.enabled,
                config.daemon.capture_internet,
            );
            if remaining.is_empty() {
                healed_notes.push(format!(
                    "restored {restored} routes onto {tun_name} after drift [{summary}]"
                ));
            } else {
                mismatches.push(format!("routes on {tun_name} still mismatched after repair of [{summary}]: {remaining:?}, {errs:?}"));
            }
        }

        let dns = self
            .active_dns
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(plan) = dns {
            match snapshot_service_dns(plan.service()) {
                Ok(actual) if actual != plan.servers() => {
                    let mut runner = SystemRunner;
                    let repaired = plan
                        .pairs()
                        .iter()
                        .try_for_each(|pair| runner.run(&pair.apply));
                    let verified = snapshot_service_dns(plan.service())
                        .is_ok_and(|servers| servers == plan.servers());
                    let msg = format!("DNS service {} drifted to {actual:?}", plan.service());
                    if repaired.is_ok() && verified {
                        healed_notes.push(msg);
                    } else {
                        mismatches.push(format!("{msg}; repair or verification failed"));
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    unverified = Some(format!(
                        "DNS service {} could not be checked: {err}",
                        plan.service()
                    ))
                }
            }
        }

        if !mismatches.is_empty() {
            HealthCheck::Mismatch(mismatches.join("; "))
        } else if !healed_notes.is_empty() {
            HealthCheck::Healed(healed_notes.join("; "))
        } else if let Some(reason) = unverified {
            HealthCheck::Unverified(reason)
        } else {
            HealthCheck::Healthy
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn capture_waits_for_physical_and_reapplies_on_first_endpoint() {
        let backend = MacosBackend::new(Some("stale0".into()));
        assert!(backend.requires_physical_for_capture());
        let ep = PhysicalEndpoint {
            name: "en0".into(),
            index: None,
            gateway: None,
            dns_upstreams: vec![],
        };
        assert!(physical_changed(None, &ep));
        assert!(!physical_changed(Some(&ep), &ep));
    }

    #[test]
    fn reader_retries_transient_errors_and_reports_terminal_failure() {
        let mut attempts = 0;
        let stop = AtomicBool::new(false);
        let failed = AtomicBool::new(false);
        let (tx, mut rx) = mpsc::channel(2);
        read_packets(
            |buf| {
                attempts += 1;
                match attempts {
                    1 => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                    2 => Err(io::Error::from(io::ErrorKind::WouldBlock).into()),
                    3 => {
                        buf[FRAME_HEADER_LEN] = 42;
                        Ok(1)
                    }
                    _ => Err(PlatformError::Tun("device closed".into())),
                }
            },
            tx,
            &stop,
            &failed,
        );
        assert_eq!(rx.try_recv().unwrap().unwrap(), [42]);
        assert!(rx
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("device closed"));
        assert!(failed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn next_takeover_replaces_terminated_reader_and_receiver() {
        use std::os::unix::net::UnixDatagram;

        let backend = MacosBackend::new(None);
        let state = DaemonState::new();
        let (device, peer) = UnixDatagram::pair().unwrap();
        let mut rx = backend
            .ensure_reader(&state, || Ok(TunDevice::from_fd(device.into(), "utun-old")))
            .unwrap()
            .unwrap();
        assert!(backend
            .ensure_reader(&state, || panic!("reader is healthy"))
            .unwrap()
            .is_none());

        peer.send(&[]).unwrap(); // A zero-length read is terminal for utun.
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .is_err());
        let (device, _peer) = UnixDatagram::pair().unwrap();
        let _rx = backend
            .ensure_reader(&state, || Ok(TunDevice::from_fd(device.into(), "utun-new")))
            .unwrap()
            .unwrap();
        assert_eq!(state.tun().as_deref(), Some("utun-new"));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn reader_stops_while_the_packet_channel_is_full() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::channel(1);
        let (read, packets) = std::sync::mpsc::channel();
        let thread = thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                let failed = AtomicBool::new(false);
                read_packets(
                    |_| {
                        read.send(()).unwrap();
                        Ok(1)
                    },
                    tx,
                    &stop,
                    &failed,
                );
                assert!(!failed.load(Ordering::Acquire));
            }
        });
        packets.recv_timeout(Duration::from_secs(1)).unwrap();
        packets.recv_timeout(Duration::from_secs(1)).unwrap();
        stop.store(true, Ordering::Release);
        thread.thread().unpark();
        thread.join().unwrap();
        assert!(rx.try_recv().is_ok());
    }
}
