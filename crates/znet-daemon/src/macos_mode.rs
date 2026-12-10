//! macOS `utun` 平台后端（实现 [`PlatformBackend`]）。
//!
//! 底层 shell 命令与路由/DNS 解析全部下沉在 [`znet_platform::macos`]，本文件只做薄编排：
//! 1. 启动前清理残留的 `198.18.0.1` DNS 并打开常驻 `utun`；
//! 2. 探测活跃物理出口 `(name, index, gateway, dns_upstreams)`；
//! 3. 下发 `ifconfig` -> `-ifscope` 默认路由 -> `utun` 路由 -> DNS，退出时逆序还原；
//! 4. 巡检 `(name, gateway)` 变化与丢失路由自愈。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, RwLock};

use ipnet::IpNet;
use tokio::sync::mpsc;

use znet_daemon::config::ZnetConfig;
use znet_daemon::logging;
use znet_daemon::state::DaemonState;
use znet_platform::macos::{
    check_missing_takeover_routes, cleanup_stale_fake_dns, ensure_ifscope_default_route,
    has_ifscope_default_route, macos_gateway_bypass_pair, macos_ifscope_default_pair,
    parse_netstat_ipv4_prefixes, probe_default_gateway, reapply_route_specs, resolve_dns_service,
    snapshot_service_dns, utun_address_pair, DnsPlan, RouteKind, RoutePlan, RouteSpec,
    TakeoverPlan, TunDevice,
};
use znet_platform::{
    ipv4_bypass_cidrs, CommandPair, MacNetworkMonitor, NetworkMonitor, SystemRunner, Takeover,
    FRAME_HEADER_LEN, MAX_PACKET_LEN,
};

use super::tun_common::{FAKE_DNS_IP, PROXY_TUN_IPV4, PROXY_TUN_NET, PROXY_TUN_PREFIX};
use super::tun_runner::{
    HealthCheck, PacketWriter, PhysicalEndpoint, PlatformBackend, TakeoverSession,
};

/// 探测当前活跃物理网卡及接口索引（供 `main.rs` 启动初始化使用）。
pub(super) fn probe_physical_interface() -> Option<znet_platform::PhysicalInterface> {
    MacNetworkMonitor::new().probe().ok().flatten()
}

/// 读取当前 macOS 物理网卡的真实 IPv4 上游 DNS。
pub(super) fn physical_dns_upstreams() -> Vec<SocketAddr> {
    znet_platform::macos::physical_dns_upstreams()
}

struct MacTunWriter(Arc<TunDevice>);

impl PacketWriter for MacTunWriter {
    fn write_packet(&self, packet: &[u8]) -> Result<(), String> {
        self.0.write_packet(packet).map_err(|err| err.to_string())
    }
}

pub(super) struct MacosBackend {
    startup_physical_device: Option<String>,
    tun: Mutex<Option<Arc<TunDevice>>>,
    active_route_specs: RwLock<Vec<RouteSpec>>,
}

impl MacosBackend {
    pub fn new(startup_physical_device: Option<String>) -> Self {
        Self {
            startup_physical_device,
            tun: Mutex::new(None),
            active_route_specs: RwLock::new(Vec::new()),
        }
    }
}

impl PlatformBackend for MacosBackend {
    fn label(&self) -> &'static str {
        "macOS"
    }

    #[cfg(target_os = "macos")]
    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        Some(Arc::new(MacNetworkMonitor::new()))
    }

    fn prepare_startup(
        &self,
        state: &DaemonState,
    ) -> Result<Option<mpsc::Receiver<Result<Vec<u8>, String>>>, String> {
        if !znet_platform::tun_available() {
            return Err("real TUN is not available on this platform; use --dry-run".into());
        }
        let cleaned = cleanup_stale_fake_dns(IpAddr::V4(FAKE_DNS_IP));
        if !cleaned.is_empty() {
            logging::warn(
                "macos-dns",
                format!(
                    "cleaned stale 198.18.0.1 DNS on service(s): {}",
                    cleaned.join(", ")
                ),
            );
        }

        let tun = Arc::new(
            TunDevice::open(None).map_err(|err| format!("open utun (need root): {err}"))?,
        );
        state.set_tun(tun.name());
        println!("tun          {}", tun.name());
        logging::info("macos-tun", format!("opened {}", tun.name()));

        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>(256);
        let reader = Arc::clone(&tun);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PACKET_LEN];
            loop {
                match reader.read_frame(&mut buf) {
                    Ok((_, len)) => {
                        if tx
                            .blocking_send(Ok(
                                buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec(),
                            ))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err.to_string()));
                        break;
                    }
                }
            }
        });
        *self.tun.lock().unwrap_or_else(|e| e.into_inner()) = Some(tun);
        Ok(Some(rx))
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

    fn enter_takeover(
        &self,
        config: &ZnetConfig,
        remote_subnets: &[IpNet],
        physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String> {
        let tun = self
            .tun
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        let proxy_net: IpNet = PROXY_TUN_NET.parse().expect("valid proxy tun cidr");
        let mut route_plan = RoutePlan::build(
            tun.name(),
            [proxy_net],
            std::iter::empty::<IpNet>(),
            config.daemon.capture_internet,
        )
        .map_err(|err| format!("route plan: {err}"))?;
        if config.dns.enabled {
            let _ = route_plan.push(config.dns.fake_ip_range, RouteKind::Virtual);
        }
        let route_specs = route_plan.sorted_specs();

        let dns_plan = if config.dns.enabled {
            let dns_service =
                resolve_dns_service(&config.daemon.dns_service, active_dev.as_deref());
            let previous = snapshot_service_dns(&dns_service)
                .into_iter()
                .filter(|ip| *ip != IpAddr::V4(FAKE_DNS_IP))
                .collect::<Vec<_>>();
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

        let mut pairs: Vec<CommandPair> = vec![utun_address_pair(tun.name(), address, mask, 1500)];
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
        pairs.extend(TakeoverPlan::new(route_plan, dns_plan).pairs());
        for pair in &pairs {
            logging::debug(
                "macos-takeover",
                format!("apply: {}", pair.apply.display_line()),
            );
        }

        let mut runner = SystemRunner;
        let mut takeover =
            Takeover::apply(&pairs, &mut runner).map_err(|err| format!("macOS takeover: {err}"))?;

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
            Arc::new(MacTunWriter(tun)),
            active_physical,
            None,
            false,
            move || {
                let mut runner = SystemRunner;
                takeover
                    .restore(&mut runner)
                    .map_err(|err| format!("macOS restore: {err}"))
            },
        ))
    }

    fn check_and_heal(
        &self,
        tun_name: &str,
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
    ) -> HealthCheck {
        if let Some(latest) = self.probe_physical() {
            if let Some(prev) = active_physical {
                if prev.name != latest.name || prev.gateway != latest.gateway {
                    return HealthCheck::NeedReapply {
                        reason: format!(
                            "physical endpoint changed: ({}, {:?}) -> ({}, {:?})",
                            prev.name, prev.gateway, latest.name, latest.gateway
                        ),
                        next_physical: Some(latest),
                    };
                }
            }
        }

        let mut healed_notes = Vec::new();
        if config.daemon.capture_internet {
            if let Some(prev) = active_physical {
                if let Some(gw) = prev.gateway {
                    match ensure_ifscope_default_route(gw, &prev.name) {
                        Ok(true) => healed_notes.push(format!(
                            "restored ifscope default via {gw} -ifscope {}",
                            prev.name
                        )),
                        Ok(false) => {}
                        Err(err) => logging::error(
                            "macos-route",
                            format!("failed to restore ifscope default on {}: {err}", prev.name),
                        ),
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
            if errs.is_empty() {
                healed_notes.push(format!(
                    "detected lost route(s) [{summary}]; restored {restored} route(s) onto {tun_name}"
                ));
            } else {
                logging::error(
                    "macos-route",
                    format!(
                        "detected lost route(s) [{summary}]; restored {restored} with errors: {}",
                        errs.join("; ")
                    ),
                );
            }
        }

        if healed_notes.is_empty() {
            HealthCheck::Healthy
        } else {
            HealthCheck::Healed(healed_notes.join("; "))
        }
    }
}
