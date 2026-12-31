//! Windows Wintun 平台后端（实现 [`PlatformBackend`]）。
//!
//! 只承载 Windows 特有逻辑：
//! 1. 启动前校验 `wintun.dll` 并清理上次异常退出遗留的 z-net NRPT 规则；
//! 2. 探测活跃物理出口网卡索引与物理上游 DNS；
//! 3. 每轮接管创建 Wintun 适配器、下发 IP/MTU/路由/NRPT，暂停时有序关闭并还原；
//! 4. 周期巡检物理网卡变化（热刷新 `IP_UNICAST_IF` 与物理 DNS）以及 Wintun 关键接管路由丢失自愈。

mod restore;
pub(crate) use restore::restore_desktop;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::mpsc;

use znet_daemon::config::ZnetConfig;
use znet_daemon::state::DaemonState;
use znet_platform::windows::{
    cleanup_managed_nrpt, parse_windows_route_prefixes, windows_gateway_bypass_pair,
    AdapterDnsSnapshot, SystemInterfaceSource, WindowsDnsPlan, WindowsNetworkMonitor,
    WindowsRoutePlan, WindowsTakeoverPlan, WintunDevice,
};
use znet_platform::{
    CommandExecutor, CommandPair, CommandRunner, NetworkMonitor, SystemExecutor, SystemRunner,
    MAX_PACKET_LEN,
};

use super::tun_common::{proxy_virtual_routes, FAKE_DNS_IP, PROXY_TUN_IPV4, PROXY_TUN_PREFIX};
use super::tun_runner::{
    HealthCheck, PacketWriter, PhysicalEndpoint, PlatformBackend, TakeoverSession,
};

struct WintunWriter(Arc<WintunDevice>);

impl PacketWriter for WintunWriter {
    fn write_packet(&self, packet: &[u8]) -> Result<(), String> {
        self.0.write_packet(packet).map_err(|e| e.to_string())
    }
}

pub(super) struct WindowsBackend {
    active_wintun_index: RwLock<Option<u32>>,
    active_route_pairs: RwLock<Vec<CommandPair>>,
}

impl WindowsBackend {
    pub fn new() -> Self {
        Self {
            active_wintun_index: RwLock::new(None),
            active_route_pairs: RwLock::new(Vec::new()),
        }
    }
}

fn windows_restore(tun: Arc<WintunDevice>) -> impl FnMut() -> Result<(), String> {
    let mut tun = Some(tun);
    move || {
        // Stop the reader, but keep the adapter available for address/route retries.
        if let Some(tun) = &tun {
            tun.close();
        }
        restore_desktop()?;
        tun.take();
        Ok(())
    }
}

impl PlatformBackend for WindowsBackend {
    fn label(&self) -> &'static str {
        "Windows"
    }

    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        Some(Arc::new(WindowsNetworkMonitor::new(Arc::new(
            SystemInterfaceSource,
        ))))
    }

    fn prepare_startup(
        &self,
        _state: &DaemonState,
    ) -> Result<Option<mpsc::Receiver<Result<Vec<u8>, String>>>, String> {
        let dll = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("wintun.dll");
        if !dll.is_file() {
            return Err(format!(
                "wintun.dll missing beside znetd.exe: {}",
                dll.display()
            ));
        }
        Ok(None)
    }

    fn probe_physical(&self) -> Option<PhysicalEndpoint> {
        let monitor = WindowsNetworkMonitor::new(Arc::new(SystemInterfaceSource));
        let physical = monitor.probe().ok().flatten()?;
        let index = NonZeroU32::new(physical.index)?;
        let dns_upstreams = physical_dns_upstreams(index.get());
        Some(PhysicalEndpoint {
            service: None,
            address: znet_platform::windows::probe_adapter_snapshot(index.get())
                .ok()
                .and_then(|s| s.address)
                .map(|(ip, _)| ip.into()),
            name: physical.name,
            index: Some(index),
            gateway: znet_platform::windows::physical_adapters()
                .ok()?
                .into_iter()
                .find(|a| a.index == index.get())?
                .gateway,
            dns_upstreams,
        })
    }

    fn enter_takeover(
        &self,
        state: &DaemonState,
        config: &ZnetConfig,
        remote_subnets: &[IpNet],
        physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String> {
        let physical = physical.ok_or("no physical default IPv4 interface found")?;
        println!(
            "physical     {} (index {:?})",
            physical.name,
            physical.index.map(NonZeroU32::get)
        );

        let mut runner = SystemRunner;
        runner
            .run(&cleanup_managed_nrpt())
            .map_err(|e| e.to_string())?;
        let mut journal =
            crate::recovery::Journal::<restore::Saved>::begin(&crate::recovery::path()?)?;

        let tun = Arc::new(
            WintunDevice::open("znet0", "z-net", None)
                .map_err(|e| format!("open Wintun znet0 (run as administrator): {e}"))?,
        );
        let index = tun
            .interface_index()
            .ok_or("Wintun interface index unavailable")?;
        let (previous_address, previous_mtu, dns_snapshot) = adapter_snapshot(index)?;
        let _ = remote_subnets;
        let address = PROXY_TUN_IPV4;
        let mask = Ipv4Addr::from(u32::MAX << (32 - PROXY_TUN_PREFIX));
        let mut pairs: Vec<CommandPair> = vec![
            tun.ipv4_address_pair(address, mask, previous_address)
                .map_err(|e| e.to_string())?,
            tun.mtu_pair(u32::from(config.daemon.mtu), previous_mtu)
                .map_err(|e| e.to_string())?,
        ];

        // 双 TUN 解耦：z-net 代理 TUN 只接管自身链路网段、Fake-IP 网段与互联网 /1；
        // EasyTier 虚拟网与对端子网由 EasyTier 原生 TUN 自行维护。
        let routes = WindowsRoutePlan::build(
            index,
            // Assigning the address creates its connected route. It is not
            // an independent resource to add or delete via netsh.
            proxy_virtual_routes(&config.dns)
                .into_iter()
                .filter(|net| net.to_string() != super::tun_common::PROXY_TUN_NET),
            std::iter::empty::<IpNet>(),
            config.daemon.capture_internet,
        )
        .map_err(|e| format!("Windows route plan: {e}"))?;
        let dns = if config.dns.enabled {
            Some(
                WindowsDnsPlan::new(".", vec![IpAddr::V4(FAKE_DNS_IP)], None, dns_snapshot)
                    .map_err(|e| format!("Windows DNS plan: {e}"))?
                    .for_session(&journal.session),
            )
        } else {
            None
        };
        if config.daemon.capture_internet {
            if let Some(physical_index) = physical.index.map(NonZeroU32::get) {
                if let Some(gateway) = physical.gateway {
                    let output = windows_ipv4_route_table(&AtomicBool::new(false))
                        .map_err(|e| format!("read Windows IPv4 route table: {e}"))?;
                    let existing = parse_windows_route_prefixes(&output, physical_index);
                    pairs.extend(
                        znet_daemon::desktop_links::gateway_bypasses(
                            config,
                            &physical.dns_upstreams,
                        )
                        .into_iter()
                        .filter(|cidr| !existing.contains(cidr))
                        .map(|cidr| windows_gateway_bypass_pair(cidr, physical_index, gateway)),
                    );
                }
            }
        }
        pairs.extend(WindowsTakeoverPlan::new(routes, dns).pairs());

        restore::prepare(
            &mut journal,
            index,
            physical.index.ok_or("no physical index")?.get(),
            u32::from(config.daemon.mtu),
            config.dns.enabled,
            &pairs,
        )?;

        // 先起读线程再下发捕获路由与 DNS，尽量压缩接管瞬间的黑洞窗口。
        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>(256);
        let reader = Arc::clone(&tun);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET_LEN];
            loop {
                match reader.read_packet(&mut buf) {
                    Ok(size) => {
                        if tx.blocking_send(Ok(buf[..size].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e.to_string()));
                        break;
                    }
                }
            }
        });

        let applied = pairs
            .iter()
            .try_for_each(|pair| {
                if !state.takeover_requested() || state.phase() == znet_daemon::Phase::Stopping {
                    return Err("takeover cancelled".to_owned());
                }
                runner.run(&pair.apply).map_err(|e| e.to_string())
            })
            .and_then(|_| restore::verify(&journal));
        if let Err(err) = applied {
            let mut restore = windows_restore(tun);
            if let Err(failure) = restore() {
                state.retain_failed_restore(failure, Box::new(restore));
            }
            return Err(format!("Windows takeover: {err}"));
        }
        *self
            .active_wintun_index
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(index);
        *self
            .active_route_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = pairs
            .into_iter()
            .filter(|pair| {
                pair.apply.program == "netsh"
                    && pair.apply.args.get(3).is_some_and(|arg| arg == "route")
            })
            .collect();
        println!("tun          znet0 (index {index})");

        let restore = windows_restore(Arc::clone(&tun));
        Ok(TakeoverSession::new(
            "znet0".to_owned(),
            Arc::new(WintunWriter(tun)),
            Some(physical.clone()),
            Some(rx),
            true,
            restore,
        ))
    }

    fn check_and_heal(
        &self,
        _tun_name: &str,
        _config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
        stop: &AtomicBool,
    ) -> HealthCheck {
        if stop.load(Ordering::Acquire) {
            return HealthCheck::Healthy;
        }
        match self.probe_physical() {
            Some(ep)
                if active_physical.is_none_or(|prev| {
                    prev.index != ep.index || prev.name != ep.name || prev.gateway != ep.gateway
                }) =>
            {
                return HealthCheck::NeedReapply {
                    reason: "physical route changed".into(),
                    next_physical: Some(ep),
                }
            }
            Some(ep) if active_physical != Some(&ep) => return HealthCheck::PhysicalRefreshed(ep),
            None => {
                return HealthCheck::NeedReapply {
                    reason: "physical route offline".into(),
                    next_physical: None,
                }
            }
            _ => {}
        }
        let Some(wintun_index) = *self
            .active_wintun_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
        else {
            return HealthCheck::Unverified("Wintun 接口索引不可用".into());
        };
        match restore::inspect(wintun_index, stop) {
            Ok(missing) if missing.is_empty() => HealthCheck::Healthy,
            Ok(_) => HealthCheck::RepairNeeded,
            Err(err) => HealthCheck::Unverified(err),
        }
    }

    // The adapter plan and its rollback record both require the primary GUID,
    // even when the profile only captures DNS and the virtual subnets.
    fn requires_physical(&self, _config: &ZnetConfig) -> bool {
        true
    }

    fn repair_missing(&self, valid: &dyn Fn() -> bool) -> HealthCheck {
        let Some(index) = *self
            .active_wintun_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
        else {
            return HealthCheck::Unverified("Wintun offline".into());
        };
        let pairs = self
            .active_route_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let stop = AtomicBool::new(false);
        let mut repaired = 0;
        loop {
            if !valid() {
                return HealthCheck::Unverified("cancelled".into());
            }
            let missing = match restore::inspect(index, &stop) {
                Ok(missing) => missing,
                Err(e) => return HealthCheck::Unverified(e),
            };
            let Some((iface, prefix)) = missing.first() else {
                return HealthCheck::Healed(format!("verified {repaired} repaired Windows routes"));
            };
            let Some(pair) = pairs.iter().find(|pair| {
                let args = &pair.apply.args;
                args.iter().any(|a| a == &format!("interface={iface}"))
                    && args.iter().any(|a| a == &format!("prefix={prefix}"))
            }) else {
                return HealthCheck::Mismatch("no matching route in the active takeover".into());
            };
            if repaired >= pairs.len() || !valid() {
                return HealthCheck::Unverified("route restoration cancelled or unverified".into());
            }
            if let Err(e) = SystemRunner.run(&pair.apply) {
                return HealthCheck::Mismatch(e.to_string());
            }
            repaired += 1;
        }
    }
}

fn health_powershell(
    script: &str,
    stop: &AtomicBool,
) -> Result<String, znet_platform::PlatformError> {
    SystemExecutor.run_cancellable(
        "powershell.exe",
        &[
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            script.into(),
        ],
        Duration::from_secs(15),
        stop,
    )
}

fn windows_ipv4_route_table(stop: &AtomicBool) -> Result<String, znet_platform::PlatformError> {
    SystemExecutor.run_cancellable(
        "netsh",
        &["interface", "ipv4", "show", "route", "store=active"].map(String::from),
        Duration::from_secs(3),
        stop,
    )
}

/// Capture the values that the platform command pairs must restore via native Win32 IP Helper API.
fn adapter_snapshot(
    index: u32,
) -> Result<(Option<(Ipv4Addr, Ipv4Addr)>, u32, AdapterDnsSnapshot), String> {
    let snapshot = znet_platform::windows::probe_adapter_snapshot(index)
        .map_err(|e| format!("read Wintun settings: {e}"))?;
    Ok((
        snapshot.address,
        snapshot.mtu,
        AdapterDnsSnapshot {
            interface_index: index,
            servers: if snapshot.dns_servers.is_empty() {
                None
            } else {
                Some(snapshot.dns_servers)
            },
        },
    ))
}

/// 读取物理网卡自己的 IPv4 DNS 服务器（接管前调用，走原生 Win32 IP Helper API，避免 PowerShell 冷启动超时）。
pub(super) fn physical_dns_upstreams(index: u32) -> Vec<SocketAddr> {
    let mut servers: Vec<SocketAddr> = Vec::new();
    for v4 in znet_platform::windows::probe_adapter_ipv4_dns(index) {
        if v4.is_loopback()
            || v4.is_unspecified()
            || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
        {
            continue;
        }
        let addr = SocketAddr::new(IpAddr::V4(v4), 53);
        if !servers.contains(&addr) {
            servers.push(addr);
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_health_skips_adapter_and_nrpt_probes() {
        let stop = AtomicBool::new(true);
        assert_eq!(restore::inspect(0, &stop).unwrap_err(), "cancelled");
        assert!(health_powershell("throw 'must not execute'", &stop)
            .unwrap_err()
            .to_string()
            .contains("cancelled"));
    }

    #[test]
    fn shutdown_interrupts_powershell() {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let started = std::time::Instant::now();
        let task =
            std::thread::spawn(move || health_powershell("Start-Sleep -Seconds 15", &signal));
        std::thread::sleep(Duration::from_millis(300));
        stop.store(true, Ordering::Release);
        assert!(task
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled"));
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
