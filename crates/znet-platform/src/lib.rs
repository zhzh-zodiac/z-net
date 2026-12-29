//! # znet-platform
//!
//! 平台抽象层（Wave 1 / 任务 A2）。
//!
//! 三个关注点，全部尽量做成**纯函数 + 可注入执行器**，以便在没有 root、
//! 不动真实系统路由表的前提下完整单测：
//!
//! | 模块 | 职责 | 可测性 |
//! | --- | --- | --- |
//! | [`frame`] | macOS `utun` 帧编解码（4 字节地址族头 + IP 报文） | 纯函数，全量单测 |
//! | [`tun`] | `utun` 设备：`from_fd`（helper 交付）/ `open`（root）+ 帧读写 | `UnixDatagram::pair` 模拟内核侧 |
//! | [`route`] | 路由规划：虚拟网 > 家庭子网 > `0.0.0.0/1` + `128.0.0.0/1` | 命令逐字断言 |
//! | [`dns`] | DNS 接管与快照还原 | `networksetup` 输出解析单测 |
//! | [`restore`] | 接管日志：中途失败自动逆序回滚 | [`DryRun`] 记录 + 注入失败 |
//! | [`plan`] | 路由 + DNS 合成计划，整体 dry-run / 还原 | 顺序与逐项还原断言 |
//!
//! ## 全局约束
//!
//! - **退出时必须逐项还原**（`ARCHITECTURE.md` §4）：任何接管动作都必须有对应还原
//!   动作，由 [`restore::CommandPair`] 在类型层面强制；
//! - **永不修改默认路由**：互联网接管只用两条 `/1`，不碰 `default`；
//! - **unsafe 隔离**：系统调用只在 `tun.rs` 与 `windows/` 的平台接缝中使用。
//!
//! 顶层拓扑（`znet-daemon`）拿到的是 [`TakeoverPlan`]，落盘/执行由特权 helper 完成。

mod error;
mod frame;
mod ifstats;
pub mod macos;
mod netmon;
mod process;
mod restore;
pub mod windows;

pub use error::PlatformError;
pub use frame::{
    decode_frame, encode_frame, FrameError, IpFamily, FRAME_HEADER_LEN, HEADER_IPV4, HEADER_IPV6,
    MAX_PACKET_LEN,
};
pub use ifstats::{
    aggregate_interface_bytes, classify_interface, sample_interface_bytes, sample_layered_bytes,
    InterfaceBytes, InterfaceRole, LayeredInterfaceBytes,
};
pub use macos::{
    flush_cache_pairs, macos_ifscope_default_pair, parse_networksetup_dnsservers,
    parse_scutil_dns_ipv4, utun_address_pair, DnsPlan, RouteKind, RoutePlan, RouteSpec,
    TakeoverPlan, TunDevice, CAPTURE_ROUTE_A, CAPTURE_ROUTE_B, DEFAULT_SERVICE,
};
#[cfg(target_os = "macos")]
pub use netmon::active_ipv4_interfaces;
pub use netmon::{
    find_interface_index_by_ipv4, kind_for_port_label, parse_default_route_interface,
    parse_hardware_ports, parse_ifconfig_inet, parse_network_service_for_device,
    parse_proc_net_route_default, parse_resolv_conf_nameservers, probe_linux_default_interface,
    probe_linux_dns_upstreams, InterfaceKind, MacNetworkMonitor, MockNetworkMonitor, MonitorHandle,
    NetworkEvent, NetworkEventSink, NetworkMonitor, PhysicalInterface, RecoveryLog, RecoverySink,
    RecoverySnapshot, RecoverySupervisor, DEFAULT_POLL_INTERVAL,
};
pub use process::{
    app_bundle_of, list_active_network_processes, parse_lsof_path, parse_lsof_sockets,
    CachedProcessResolver, CommandExecutor, LsofSocket, MacProcessResolver, MockProcessResolver,
    ProcessMatch, ProcessResolver, SocketKey, SocketProto, SystemExecutor,
};
pub use restore::{
    run_best_effort, CommandPair, CommandRunner, DryRun, NetworkResetReport, SystemCommand,
    SystemRunner, Takeover,
};

/// 按当前编译目标平台返回无状态强制网络还原命令清单。
pub fn emergency_reset_commands() -> Vec<SystemCommand> {
    #[cfg(windows)]
    {
        windows::emergency_reset_commands()
    }
    #[cfg(target_os = "macos")]
    {
        macos::emergency_reset_commands()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

/// 按当前编译目标平台执行无状态强制网络还原。
pub fn emergency_reset_network(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    #[cfg(target_os = "macos")]
    {
        macos::emergency_reset(runner)
    }
    #[cfg(not(target_os = "macos"))]
    run_best_effort(&emergency_reset_commands(), runner)
}

/// 按当前编译目标平台返回刷新操作系统 DNS 缓存的命令清单。
///
/// 用于场景/出口切换时清除操作系统侧的公网 `NXDOMAIN` 负缓存，
/// 不影响 `znet-stack` 内存中的 `FakeIpPool` 反查映射。
pub fn dns_flush_commands() -> Vec<SystemCommand> {
    #[cfg(windows)]
    {
        vec![SystemCommand::new("ipconfig", ["/flushdns"])]
    }
    #[cfg(target_os = "macos")]
    {
        macos::flush_cache_pairs()
            .into_iter()
            .map(|pair| pair.apply)
            .collect()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

/// 按当前编译目标平台 best-effort 刷新操作系统 DNS 缓存。
pub fn flush_system_dns_cache(runner: &mut dyn CommandRunner) -> NetworkResetReport {
    run_best_effort(&dns_flush_commands(), runner)
}

/// 本 crate 当前实现的平台形态。
pub const PLATFORM_IMPL: &str = "macos-utun";

/// 传输层是否已能在本平台创建真实 TUN。
///
/// macOS 可创建 utun；Windows 可动态加载 Wintun。iOS 的 packetFlow 由扩展提供。
pub const fn tun_available() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}
#[cfg(windows)]
pub use windows::{WintunAdapter, WintunDevice, WintunSession};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_system_dns_cache_matches_platform_commands() {
        let mut runner = DryRun::new();
        let report = flush_system_dns_cache(&mut runner);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(report.executed.len(), 2);
            assert_eq!(report.executed[0], "dscacheutil -flushcache");
            assert_eq!(report.executed[1], "killall -HUP mDNSResponder");
        }
        #[cfg(windows)]
        {
            assert_eq!(report.executed, vec!["ipconfig /flushdns"]);
        }
        assert!(report.warnings.is_empty());
    }
}

/// IPv4 routes that should use the physical gateway during Internet capture.
/// Keep RFC1918 first, then DNS and peer hosts in first-seen order.
pub fn ipv4_bypass_cidrs(
    dns_upstreams: &[std::net::SocketAddr],
    peers: &[String],
) -> Vec<ipnet::Ipv4Net> {
    use std::net::{IpAddr, SocketAddrV4};

    let mut cidrs: Vec<ipnet::Ipv4Net> = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        .map(|cidr| cidr.parse().expect("static RFC1918 CIDR"))
        .into();
    let fake_ip: ipnet::Ipv4Net = "198.18.0.0/15".parse().expect("static Fake-IP CIDR");
    let dns_ips = dns_upstreams.iter().filter_map(|addr| match addr.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    });
    let peer_ips = peers.iter().filter_map(|peer| {
        let peer = peer.trim();
        let endpoint = peer
            .split_once("://")
            .map_or(peer, |(_, endpoint)| endpoint);
        let addr: SocketAddrV4 = endpoint.parse().ok()?;
        let ip = *addr.ip();
        (addr.port() != 0 && !ip.is_private()).then_some(ip)
    });
    for ip in dns_ips.chain(peer_ips) {
        if !ip.is_loopback() && !ip.is_unspecified() && !fake_ip.contains(&ip) {
            let host = ipnet::Ipv4Net::from(ip);
            if !cidrs.contains(&host) {
                cidrs.push(host);
            }
        }
    }
    cidrs
}

#[cfg(test)]
mod bypass_tests {
    use super::ipv4_bypass_cidrs;

    #[test]
    fn plans_private_networks_dns_and_literal_peers_in_stable_order() {
        let dns = [
            "192.168.1.53:53",
            "8.8.8.8:53",
            "8.8.8.8:5353",
            "127.0.0.2:53",
            "0.0.0.0:53",
            "198.18.0.1:53",
            "198.19.255.255:53",
            "[::1]:53",
        ]
        .map(|addr| addr.parse().unwrap());
        let peers = [
            "tcp://42.192.37.88:11010",
            "udp://42.192.37.88:11010",
            "tcp://peer.example:11010",
            "tcp://[::1]:11010",
            "tcp://127.0.0.1:11010",
            "udp://0.0.0.0:11010",
            "tcp://10.144.144.1:11010",
            "tcp://172.20.0.120:441",
            "tcp://192.168.1.48:11010",
            "tcp://8.8.8.8:11010",
            " 123.249.30.95:11010 ",
        ]
        .map(str::to_owned);
        assert_eq!(
            ipv4_bypass_cidrs(&dns, &peers),
            [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "192.168.1.53/32",
                "8.8.8.8/32",
                "42.192.37.88/32",
                "123.249.30.95/32"
            ]
            .map(|cidr| cidr.parse::<ipnet::Ipv4Net>().unwrap())
        );
    }
}
