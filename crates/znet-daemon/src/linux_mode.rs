//! Linux 无头（Headless / 出口节点）平台后端（实现 [`PlatformBackend`]）。
//!
//! 适用场景：无 GUI 的 Linux 服务器接入 EasyTier 虚拟网，并通过
//! `enable_exit_node` / `shared_exits` 对本机与其他 PC 提供出口线路，同时保留完整的
//! 实时流量监控、历史统计、控制面 UDS 与可选内嵌 Web 监控面板。
//!
//! 职责边界：
//! - 不创建本机代理 TUN，不修改服务器路由表与 `/etc/resolv.conf`；
//! - `prepare_startup` 返回 `Ok(None)`，使 `znetd` 稳定运行在 `Paused` 状态，
//!   由 `supervise_overlay` 托管 EasyTier 组网与 `ExitServerManager` 共享出口；
//! - 通过 `/proc/net/route` 与 `/etc/resolv.conf` 探测物理出口网卡与上游 DNS，
//!   供监控物理网卡分层统计与出口直连解析使用。

use std::net::SocketAddr;

use ipnet::IpNet;
use tokio::sync::mpsc;

use znet_daemon::config::ZnetConfig;
use znet_daemon::logging;
use znet_daemon::state::DaemonState;

use super::tun_runner::{HealthCheck, PhysicalEndpoint, PlatformBackend, TakeoverSession};

/// 探测 Linux 当前默认物理出口（网卡名、索引、网关、DNS）。
pub(super) fn probe_physical_endpoint() -> Option<PhysicalEndpoint> {
    let (name, index, gateway) = znet_platform::probe_linux_default_interface()?;
    let dns_upstreams = znet_platform::probe_linux_dns_upstreams();
    Some(PhysicalEndpoint {
        service: None,
        address: None,
        name,
        index,
        gateway,
        dns_upstreams,
    })
}

/// 读取 Linux `/etc/resolv.conf` 上游 DNS 列表。
pub(super) fn physical_dns_upstreams() -> Vec<SocketAddr> {
    znet_platform::probe_linux_dns_upstreams()
}

pub(super) struct LinuxHeadlessBackend;

impl LinuxHeadlessBackend {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformBackend for LinuxHeadlessBackend {
    fn label(&self) -> &'static str {
        "Linux-headless"
    }

    fn prepare_startup(
        &self,
        state: &DaemonState,
    ) -> Result<Option<mpsc::Receiver<Result<Vec<u8>, String>>>, String> {
        if state.takeover_desired() {
            let msg = "Linux headless mode does not support local TUN takeover; disabling auto_takeover and serving overlay/shared exits only";
            eprintln!("znetd: warning: {msg}");
            logging::warn("linux-headless", msg);
            state.set_takeover_desired(false);
        }
        logging::info(
            "linux-headless",
            "started in headless exit-node mode (no local TUN takeover)",
        );
        Ok(None)
    }

    fn probe_physical(&self) -> Option<PhysicalEndpoint> {
        probe_physical_endpoint()
    }

    fn enter_takeover(
        &self,
        _state: &DaemonState,
        _config: &ZnetConfig,
        _remote_subnets: &[IpNet],
        _physical: Option<&PhysicalEndpoint>,
    ) -> Result<TakeoverSession, String> {
        Err(
            "Linux headless mode only supports EasyTier overlay and shared exit serving; local TUN takeover is not yet implemented"
                .to_owned(),
        )
    }

    fn check_and_heal(
        &self,
        _tun_name: &str,
        _config: &ZnetConfig,
        _active_physical: Option<&PhysicalEndpoint>,
        _stop: &std::sync::atomic::AtomicBool,
    ) -> HealthCheck {
        HealthCheck::Healthy
    }
}
