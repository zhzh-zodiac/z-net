//! Windows Wintun 平台后端（实现 [`PlatformBackend`]）。
//!
//! 只承载 Windows 特有逻辑：
//! 1. 启动前校验 `wintun.dll` 并清理上次异常退出遗留的 z-net NRPT 规则；
//! 2. 探测活跃物理出口网卡索引与物理上游 DNS；
//! 3. 每轮接管创建 Wintun 适配器、下发 IP/MTU/路由/NRPT，暂停时有序关闭并还原；
//! 4. 周期巡检物理网卡变化（热刷新 `IP_UNICAST_IF` 与物理 DNS）以及 Wintun 关键接管路由丢失自愈。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};

use ipnet::IpNet;
use tokio::sync::mpsc;

use znet_daemon::config::ZnetConfig;
use znet_daemon::logging;
use znet_daemon::state::{normalize_virtual_cidr, DaemonState};
use znet_platform::windows::{
    cleanup_managed_nrpt, AdapterDnsSnapshot, SystemInterfaceSource, WindowsDnsPlan,
    WindowsNetworkMonitor, WindowsRoutePlan, WindowsTakeoverPlan, WintunDevice,
};
use znet_platform::{
    CommandPair, CommandRunner, NetworkMonitor, SystemRunner, Takeover, MAX_PACKET_LEN,
};

use super::tun_common::FAKE_DNS_IP;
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

impl PlatformBackend for WindowsBackend {
    fn label(&self) -> &'static str {
        "Windows"
    }

    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        Some(Arc::new(WindowsNetworkMonitor::new(Arc::new(SystemInterfaceSource))))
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
        let address = match config.network.virtual_ipv4.addr() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return Err("Windows Wintun requires a virtual IPv4 address".into()),
        };
        let prefix = config.network.virtual_ipv4.prefix_len();
        let mask = Ipv4Addr::from(if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        });
        let mut pairs: Vec<CommandPair> = vec![
            tun.ipv4_address_pair(address, mask, previous_address)
                .map_err(|e| e.to_string())?,
            tun.mtu_pair(1500, previous_mtu)
                .map_err(|e| e.to_string())?,
        ];

        let mut virtual_nets = vec![normalize_virtual_cidr(config.network.virtual_ipv4)];
        if config.dns.enabled {
            let fake_cidr = config.dns.fake_ip_range.trunc();
            if !virtual_nets.contains(&fake_cidr) {
                virtual_nets.push(fake_cidr);
            }
        }
        let routes = WindowsRoutePlan::build(
            index,
            virtual_nets,
            remote_subnets.iter().copied(),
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
        pairs.extend(WindowsTakeoverPlan::new(routes, dns).pairs());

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

        let mut takeover = match Takeover::apply(&pairs, &mut runner) {
            Ok(takeover) => takeover,
            Err(err) => {
                tun.close();
                drop(tun);
                return Err(format!("Windows takeover: {err}"));
            }
        };
        *self
            .active_wintun_index
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(index);
        *self
            .active_route_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = route_pairs;
        println!("tun          znet0 (index {index})");

        let restore_tun = Arc::clone(&tun);
        Ok(TakeoverSession::new(
            "znet0".to_owned(),
            Arc::new(WintunWriter(tun)),
            Some(physical.clone()),
            Some(rx),
            true,
            move || {
                // 先通知读线程退出，趁 znet0 适配器仍在时执行路由与 NRPT 还原，最后销毁适配器。
                restore_tun.close();
                let mut runner = SystemRunner;
                let restore = takeover
                    .restore(&mut runner)
                    .map_err(|e| format!("Windows restore: {e}"));
                drop(restore_tun);
                restore
            },
        ))
    }

    fn check_and_heal(
        &self,
        _tun_name: &str,
        config: &ZnetConfig,
        active_physical: Option<&PhysicalEndpoint>,
    ) -> HealthCheck {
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
            wintun_index,
            config.dns.enabled,
            config.daemon.capture_internet,
        );
        if missing.is_empty() {
            return HealthCheck::Healthy;
        }
        let pairs = self
            .active_route_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut runner = SystemRunner;
        let mut restored = 0usize;
        for pair in &pairs {
            if runner.run(&pair.apply).is_ok() {
                restored += 1;
            }
        }
        let msg = format!(
            "detected lost Windows route(s) [{}]; reapplied {restored} route(s) onto index {wintun_index}",
            missing.join(", ")
        );
        logging::warn("windows-route", &msg);
        HealthCheck::Healed(msg)
    }
}

/// 批量探测指定目标 IP 的最佳路由出口索引是否仍指向 `wintun_index`。
fn check_missing_windows_routes(
    wintun_index: u32,
    dns_enabled: bool,
    capture_internet: bool,
) -> Vec<&'static str> {
    let mut probes: Vec<(&'static str, &'static str)> = Vec::new();
    if dns_enabled {
        probes.push(("198.18.0.1", "198.18.0.1"));
    }
    if capture_internet {
        probes.push(("0.0.0.0/1", "1.1.1.1"));
        probes.push(("128.0.0.0/1", "128.1.1.1"));
    }
    if probes.is_empty() {
        return Vec::new();
    }
    let ips = probes
        .iter()
        .map(|(_, ip)| format!("'{ip}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "@({ips}) | ForEach-Object {{ $r = Find-NetRoute -RemoteIPAddress $_ -ErrorAction SilentlyContinue | Select-Object -First 1; if ($r) {{ $r.InterfaceIndex }} else {{ -1 }} }}"
    );
    let Ok(output) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let indices: Vec<i64> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<i64>().ok())
        .collect();
    if indices.len() != probes.len() {
        return Vec::new();
    }
    probes
        .into_iter()
        .zip(indices)
        .filter_map(|((label, _), idx)| (idx != wintun_index as i64).then_some(label))
        .collect()
}

/// Capture the values that the platform command pairs must restore.
fn adapter_snapshot(
    index: u32,
) -> Result<(Option<(Ipv4Addr, Ipv4Addr)>, u32, AdapterDnsSnapshot), String> {
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'; $i={index}; $a=Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; $m=Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction Stop; $d=Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction Stop; [pscustomobject]@{{Address=$a.IPAddress;Prefix=$a.PrefixLength;Mtu=$m.NlMtu;Dns=@($d.ServerAddresses)}} | ConvertTo-Json -Compress"#
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("read Wintun settings: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "read Wintun settings: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("parse Wintun settings: {e}"))?;
    let previous = match (value["Address"].as_str(), value["Prefix"].as_u64()) {
        (Some(addr), Some(prefix)) if prefix <= 32 => {
            let address = addr
                .parse()
                .map_err(|e| format!("previous Wintun address: {e}"))?;
            let mask = Ipv4Addr::from(if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            });
            Some((address, mask))
        }
        _ => None,
    };
    let mtu = value["Mtu"].as_u64().ok_or("Wintun MTU missing")? as u32;
    let dns = match &value["Dns"] {
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|x| x.as_str())
            .map(|x| x.parse().map_err(|e| format!("Dns: {e}")))
            .collect::<Result<Vec<IpAddr>, String>>()?,
        serde_json::Value::String(s) => vec![s.parse().map_err(|e| format!("Dns: {e}"))?],
        _ => Vec::new(),
    };
    Ok((
        previous,
        mtu,
        AdapterDnsSnapshot {
            interface_index: index,
            servers: if dns.is_empty() { None } else { Some(dns) },
        },
    ))
}

/// 读取物理网卡自己的 IPv4 DNS 服务器（接管前调用）。
pub(super) fn physical_dns_upstreams(index: u32) -> Vec<SocketAddr> {
    let fallback = SocketAddr::from(([223, 5, 5, 5], 53));
    let script = format!(
        "$i={index}; @(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses"
    );
    let mut servers: Vec<SocketAddr> = Vec::new();
    if let Ok(output) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Ok(ip) = line.trim().parse::<IpAddr>() else {
                    continue;
                };
                let IpAddr::V4(v4) = ip else { continue };
                if v4.is_loopback()
                    || v4.is_unspecified()
                    || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                {
                    continue;
                }
                let addr = SocketAddr::new(ip, 53);
                if !servers.contains(&addr) {
                    servers.push(addr);
                }
            }
        }
    }
    if !servers.contains(&fallback) {
        servers.push(fallback);
    }
    servers
}
