//! Windows Wintun 平台后端（实现 [`PlatformBackend`]）。
//!
//! 只承载 Windows 特有逻辑：
//! 1. 启动前校验 `wintun.dll` 并清理上次异常退出遗留的 z-net NRPT 规则；
//! 2. 探测活跃物理出口网卡索引与物理上游 DNS；
//! 3. 每轮接管创建 Wintun 适配器、下发 IP/MTU/路由/NRPT，暂停时有序关闭并还原；
//! 4. 周期巡检物理网卡变化（热刷新 `IP_UNICAST_IF` 与物理 DNS）以及 Wintun 关键接管路由丢失自愈。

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
    ipv4_bypass_cidrs, CommandExecutor, CommandPair, CommandRunner, NetworkMonitor, SystemCommand,
    SystemExecutor, SystemRunner, Takeover, MAX_PACKET_LEN,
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
    active_dns: RwLock<Option<WindowsDnsPlan>>,
}

impl WindowsBackend {
    pub fn new() -> Self {
        Self {
            active_wintun_index: RwLock::new(None),
            active_route_pairs: RwLock::new(Vec::new()),
            active_dns: RwLock::new(None),
        }
    }
}

fn windows_restore(
    mut takeover: Takeover,
    tun: Arc<WintunDevice>,
) -> impl FnMut() -> Result<(), String> {
    let mut tun = Some(tun);
    move || {
        // Stop the reader, but keep the adapter available for address/route retries.
        if let Some(tun) = &tun {
            tun.close();
        }
        takeover
            .restore(&mut SystemRunner)
            .map_err(|err| format!("Windows restore: {err}"))?;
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
        let mut runner = SystemRunner;
        let _ = runner.run(&cleanup_managed_nrpt());
        Ok(None)
    }

    fn probe_physical(&self) -> Option<PhysicalEndpoint> {
        let monitor = WindowsNetworkMonitor::new(Arc::new(SystemInterfaceSource));
        let physical = monitor.probe().ok().flatten()?;
        let index = NonZeroU32::new(physical.index)?;
        let dns_upstreams = physical_dns_upstreams(index.get());
        Some(PhysicalEndpoint {
            name: physical.name,
            index: Some(index),
            gateway: None,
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
        let _ = runner.run(&cleanup_managed_nrpt());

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
            proxy_virtual_routes(&config.dns),
            std::iter::empty::<IpNet>(),
            config.daemon.capture_internet,
        )
        .map_err(|e| format!("Windows route plan: {e}"))?;
        let route_pairs = routes.pairs();
        let dns = if config.dns.enabled {
            Some(
                WindowsDnsPlan::new(".", vec![IpAddr::V4(FAKE_DNS_IP)], None, dns_snapshot)
                    .map_err(|e| format!("Windows DNS plan: {e}"))?,
            )
        } else {
            None
        };
        if config.daemon.capture_internet {
            if let Some(physical_index) = physical.index.map(NonZeroU32::get) {
                if let Some(gateway) = physical
                    .gateway
                    .or_else(|| physical_gateway(physical_index))
                {
                    let output = windows_ipv4_route_table(&AtomicBool::new(false))
                        .map_err(|e| format!("read Windows IPv4 route table: {e}"))?;
                    let existing = parse_windows_route_prefixes(&output, physical_index);
                    pairs.extend(
                        ipv4_bypass_cidrs(&physical.dns_upstreams, &config.network.peers)
                            .into_iter()
                            .filter(|cidr| !existing.contains(cidr))
                            .map(|cidr| windows_gateway_bypass_pair(cidr, physical_index, gateway)),
                    );
                }
            }
        }
        pairs.extend(WindowsTakeoverPlan::new(routes, dns.clone()).pairs());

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

        let mut takeover = Takeover::default();
        if let Err(err) = takeover.apply_pairs(&pairs, &mut runner) {
            tun.close();
            let message = format!("Windows takeover: {err}");
            if !takeover.is_empty() {
                state.retain_failed_restore(
                    message.clone(),
                    Box::new(windows_restore(takeover, tun)),
                );
            }
            return Err(message);
        }
        *self
            .active_wintun_index
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(index);
        *self
            .active_route_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = route_pairs;
        *self.active_dns.write().unwrap_or_else(|e| e.into_inner()) = dns;
        println!("tun          znet0 (index {index})");

        let restore = windows_restore(takeover, Arc::clone(&tun));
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
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
        stop: &AtomicBool,
    ) -> HealthCheck {
        if stop.load(Ordering::Acquire) {
            return HealthCheck::Healthy;
        }
        let repair = |cmd: &SystemCommand| {
            SystemExecutor.run_cancellable(&cmd.program, &cmd.args, Duration::from_secs(10), stop)
        };
        // 1) 物理网卡变化时热刷新 IP_UNICAST_IF 与上游物理 DNS，不断开 Wintun。
        if let Some(latest) = self.probe_physical() {
            let changed = match active_physical {
                Some(prev) => prev.index != latest.index || prev.name != latest.name,
                None => true,
            };
            if changed {
                return HealthCheck::PhysicalRefreshed(latest);
            }
        }

        // 2) 检查 Wintun 关键接管路由是否丢失，缺失则自动补回。
        let Some(wintun_index) = *self
            .active_wintun_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
        else {
            return HealthCheck::Healthy;
        };
        let missing = check_missing_windows_routes(
            stop,
            wintun_index,
            config.dns.enabled,
            config.daemon.capture_internet,
        );
        let mut healed = Vec::new();
        let mut mismatches = Vec::new();
        let mut unverified = None;
        if !missing.is_empty() {
            let pairs = self
                .active_route_pairs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            for pair in &pairs {
                if stop.load(Ordering::Acquire) {
                    return HealthCheck::Healthy;
                }
                let _ = repair(&pair.apply);
            }
            let remaining = check_missing_windows_routes(
                stop,
                wintun_index,
                config.dns.enabled,
                config.daemon.capture_internet,
            );
            if remaining.is_empty() {
                healed.push(format!(
                    "restored Windows routes {missing:?} on index {wintun_index}"
                ));
            } else {
                mismatches.push(format!("Windows routes still mismatched after repair on index {wintun_index}: {remaining:?}"));
            }
        }
        let dns = self
            .active_dns
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(plan) = dns {
            match windows_dns_health(wintun_index, stop) {
                Ok((true, true, true)) => {}
                Ok((nrpt_ok, managed_ok, adapter_ok)) => {
                    let pairs = plan.pairs();
                    // Repair only z-net's own rule and adapter. The takeover journal
                    // already holds the original adapter DNS settings for rollback.
                    if stop.load(Ordering::Acquire) {
                        return HealthCheck::Healthy;
                    }
                    if !managed_ok
                        && pairs[0]
                            .restore
                            .as_ref()
                            .is_some_and(|cmd| repair(cmd).is_ok())
                    {
                        let _ = repair(&pairs[0].apply);
                    }
                    if !adapter_ok {
                        let _ = repair(&pairs[1].apply);
                    }
                    let msg = format!("Windows DNS drift on index {wintun_index} (effective NRPT .: {nrpt_ok}, z-net rule: {managed_ok}, adapter: {adapter_ok})");
                    if matches!(
                        windows_dns_health(wintun_index, stop),
                        Ok((true, true, true))
                    ) {
                        healed.push(msg);
                    } else {
                        mismatches.push(format!("{msg}; repair could not be verified"));
                    }
                }
                Err(error) => unverified = Some(error),
            }
        }
        if !mismatches.is_empty() {
            HealthCheck::Mismatch(mismatches.join("; "))
        } else if !healed.is_empty() {
            HealthCheck::Healed(healed.join("; "))
        } else if let Some(reason) = unverified {
            HealthCheck::Unverified(reason)
        } else {
            HealthCheck::Healthy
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

fn windows_dns_health(index: u32, stop: &AtomicBool) -> Result<(bool, bool, bool), String> {
    if stop.load(Ordering::Acquire) {
        return Err("cancelled".into());
    }
    let adapter = znet_platform::windows::probe_adapter_snapshot(index)
        .map_err(|error| format!("read Wintun DNS on index {index}: {error}"))?;
    let script = "$ErrorActionPreference = 'Stop';         $effective = Get-DnsClientNrptPolicy -Effective | Where-Object { $_.Namespace -contains '.' };         $managed = Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'z-net-managed' -and $_.Namespace -contains '.' };         Write-Output ('effective=' + ($effective.NameServers -join ','));         Write-Output ('managed=' + ($managed.NameServers -join ','));";
    let output = health_powershell(script, stop)
        .map_err(|error| format!("read effective Windows NRPT policy: {error}"))?;
    let expected_dns = FAKE_DNS_IP.to_string();
    let matches = |key: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .map(|values| {
                let mut servers = values
                    .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                    .filter(|value| !value.is_empty())
                    .peekable();
                servers.peek().is_some() && servers.all(|server| server == expected_dns)
            })
            .ok_or_else(|| format!("Windows NRPT output missing {key}"))
    };
    let adapter_matches = adapter.dns_servers.contains(&IpAddr::V4(FAKE_DNS_IP))
        && adapter
            .dns_servers
            .iter()
            .filter(|ip| ip.is_ipv4())
            .all(|ip| *ip == IpAddr::V4(FAKE_DNS_IP));
    Ok((
        matches("effective=")?,
        matches("managed=")?,
        adapter_matches,
    ))
}

/// Look up the IPv4 default next hop on the selected physical adapter.
fn physical_gateway(index: u32) -> Option<Ipv4Addr> {
    let script = format!(
        "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {index} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.NextHop -ne '0.0.0.0' }} | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop"
    );
    let output = znet_platform::macos::route::run_network_command_with_timeout(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        std::time::Duration::from_secs(15),
    )
    .ok()?;
    output.trim().parse().ok()
}

fn windows_ipv4_route_table(stop: &AtomicBool) -> Result<String, znet_platform::PlatformError> {
    SystemExecutor.run_cancellable(
        "netsh",
        &["interface", "ipv4", "show", "route", "store=active"].map(String::from),
        Duration::from_secs(3),
        stop,
    )
}

fn check_missing_windows_routes(
    stop: &AtomicBool,
    wintun_index: u32,
    dns_enabled: bool,
    capture_internet: bool,
) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if dns_enabled
        && fake_dns_route_index(stop).is_some_and(|index| index != i64::from(wintun_index))
    {
        missing.push("198.18.0.1");
    }
    if capture_internet {
        if let Ok(output) = windows_ipv4_route_table(stop) {
            let prefixes = parse_windows_route_prefixes(&output, wintun_index);
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                if !prefixes.contains(&prefix.parse().expect("valid capture prefix")) {
                    missing.push(prefix);
                }
            }
        }
    }
    missing
}

fn fake_dns_route_index(stop: &AtomicBool) -> Option<i64> {
    let script = "$r = Find-NetRoute -RemoteIPAddress '198.18.0.1' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($r) { $r.InterfaceIndex } else { -1 }";
    let Ok(output) = health_powershell(script, stop) else {
        return None;
    };
    output.trim().parse().ok()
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
        assert_eq!(windows_dns_health(0, &stop).unwrap_err(), "cancelled");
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
