//! EasyTier 实例生命周期封装。
//!
//! 上层（`znet-daemon`）只需要「启动 / 停止 / 读对端与子网路由」三件事，
//! 不应该关心 EasyTier 是进程内嵌入还是子进程。本模块把这份状态机收在一处：
//!
//! - 启动前**强制** [`EasyTierConfig::validate`]，非法配置不会触达 provider；
//! - `stop` 幂等；
//! - `restart` 用于切网 / 休眠唤醒后重探（见 `ARCHITECTURE.md` §2.3）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use znet_core::NetResult;
use znet_transport::BoxTransport;

use crate::config::EasyTierConfig;
use crate::provider::{EasyTierProvider, OverlayStatus, PeerInfo};
use crate::routes::OverlayRoutes;
use crate::transport::OverlayTransport;

/// 一个受管 EasyTier 实例。
pub struct EasyTierInstance<P: EasyTierProvider> {
    provider: Arc<P>,
    config: EasyTierConfig,
    running: AtomicBool,
}

impl<P: EasyTierProvider> EasyTierInstance<P> {
    /// 构造实例：**先校验配置**，不合法直接返回错误。
    pub fn new(provider: Arc<P>, config: EasyTierConfig) -> NetResult<Self> {
        config.validate()?;
        Ok(Self {
            provider,
            config,
            running: AtomicBool::new(false),
        })
    }

    /// 当前配置。
    pub fn config(&self) -> &EasyTierConfig {
        &self.config
    }

    /// provider 引用（测试与调试用）。
    pub fn provider(&self) -> &Arc<P> {
        &self.provider
    }

    /// 是否已启动。
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// 启动；重复启动是幂等的（不重复调用 provider）。
    pub fn start(&self) -> NetResult<()> {
        if self.is_running() {
            return Ok(());
        }
        self.provider.start(&self.config)?;
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// 停止；未启动时直接返回 `Ok`。
    pub fn stop(&self) -> NetResult<()> {
        if !self.is_running() {
            return Ok(());
        }
        let result = self.provider.stop();
        // 无论 provider 是否报错，本地状态都必须回到「未运行」，
        // 否则上层会以为数据面还在而继续往里发包。
        self.running.store(false, Ordering::SeqCst);
        result
    }

    /// 重启（切网 / 唤醒后重新打洞）。
    pub fn restart(&self) -> NetResult<()> {
        self.stop()?;
        self.start()
    }

    /// 状态快照。
    pub fn status(&self) -> NetResult<OverlayStatus> {
        if !self.is_running() {
            return Ok(OverlayStatus::stopped(Some(self.config.ipv4.trunc())));
        }
        self.provider.status()
    }

    /// 对端列表。
    pub fn peers(&self) -> NetResult<Vec<PeerInfo>> {
        if !self.is_running() {
            return Ok(Vec::new());
        }
        self.provider.peers()
    }

    /// 汇总出覆盖网路由表（虚拟网 CIDR + 对端子网 + 出口 `/1` 路由）。
    ///
    /// 两条来源都要并进去：对端列表用来推断「谁是出口节点」从而补出 `/1`
    /// 接管路由，provider 的路由表则可能带出上游直出、不挂在 peer 上的条目。
    pub fn routes(&self) -> NetResult<OverlayRoutes> {
        let peers = self.peers()?;
        let mut table = OverlayRoutes::from_peers(&peers, Some(self.config.ipv4.trunc()));
        for route in self.provider.subnet_routes()? {
            table.insert(route);
        }
        Ok(table)
    }

    /// 取得覆盖网 `Transport`；未启动返回 `Unsupported`。
    pub fn transport(&self) -> NetResult<BoxTransport> {
        if !self.is_running() {
            return Err(znet_core::NetError::Unsupported(
                "overlay instance is not running".into(),
            ));
        }
        Ok(Box::new(OverlayTransport::from_provider(&*self.provider)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use ipnet::IpNet;

    use crate::mock::MockEasyTierProvider;
    use crate::provider::PeerInfo;

    fn config() -> EasyTierConfig {
        let ipv4: IpNet = "10.144.0.3/24".parse().unwrap();
        EasyTierConfig::new("mac-a", "rea-home", ipv4)
            .with_peers(["tcp://router.lan:11010"])
            .unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn provider() -> Arc<MockEasyTierProvider> {
        Arc::new(
            MockEasyTierProvider::new().with_peers([
                PeerInfo::new(1, "router")
                    .with_vip(ip("10.144.0.2"))
                    .with_subnets(["192.168.1.0/24".parse().unwrap()]),
                PeerInfo::new(2, "pc").with_exit_node(true),
            ]),
        )
    }

    #[test]
    fn invalid_config_never_reaches_provider() {
        let provider = provider();
        let mut bad = config();
        bad.rpc_portal = "0.0.0.0:15888".into();
        let err = EasyTierInstance::new(Arc::clone(&provider), bad)
            .err()
            .unwrap();
        assert!(err.to_string().contains("loopback"));
        assert_eq!(provider.start_calls(), 0);
    }

    #[test]
    fn lifecycle_is_idempotent() {
        let provider = provider();
        let instance = EasyTierInstance::new(Arc::clone(&provider), config()).unwrap();
        assert!(!instance.is_running());

        instance.start().unwrap();
        instance.start().unwrap();
        assert_eq!(provider.start_calls(), 1, "double start must be idempotent");
        assert!(instance.is_running());

        instance.stop().unwrap();
        instance.stop().unwrap();
        assert_eq!(provider.stop_calls(), 1, "double stop must be idempotent");
        assert!(!instance.is_running());
    }

    #[test]
    fn start_failure_keeps_instance_stopped() {
        let provider = Arc::new(MockEasyTierProvider::new().failing_start("no route to peer"));
        let instance = EasyTierInstance::new(Arc::clone(&provider), config()).unwrap();
        let err = instance.start().unwrap_err();
        assert!(err.to_string().contains("no route to peer"));
        assert!(!instance.is_running());
        assert!(instance.transport().is_err());
    }

    #[test]
    fn routes_merge_virtual_and_peer_subnets() {
        let instance = EasyTierInstance::new(provider(), config()).unwrap();
        // 未启动时没有任何对端路由，但虚拟网 CIDR 始终已知
        let table = instance.routes().unwrap();
        assert_eq!(table.virtual_ipv4(), Some("10.144.0.0/24".parse().unwrap()));
        assert!(table.as_slice().is_empty());

        instance.start().unwrap();
        let table = instance.routes().unwrap();
        assert!(table.contains_overlay(ip("192.168.1.9")));
        assert!(table.is_virtual(ip("10.144.0.7")));
        // 对端 2 是出口节点，补出两条 /1 接管路由
        assert!(table.as_slice().iter().filter(|r| r.is_capture()).count() == 2);
    }

    #[test]
    fn restart_reuses_provider_and_keeps_config() {
        let provider = provider();
        let instance = EasyTierInstance::new(Arc::clone(&provider), config()).unwrap();
        instance.start().unwrap();
        instance.restart().unwrap();
        assert_eq!(provider.start_calls(), 2);
        assert_eq!(provider.stop_calls(), 1);
        assert!(instance.is_running());
        assert_eq!(provider.started_config().unwrap().network_name, "rea-home");
    }

    #[test]
    fn status_reports_stopped_without_provider_call() {
        let instance = EasyTierInstance::new(provider(), config()).unwrap();
        let status = instance.status().unwrap();
        assert!(!status.running);
        assert_eq!(status.virtual_ipv4, Some("10.144.0.0/24".parse().unwrap()));
        assert_eq!(status.peer_count, 0);
        // provider 未启动过，因此 start_calls 仍为 0
        assert!(!instance.is_running());
    }

    #[test]
    fn status_and_peers_reflect_running_instance() {
        let instance = EasyTierInstance::new(provider(), config()).unwrap();
        instance.start().unwrap();
        let status = instance.status().unwrap();
        assert!(status.running);
        assert_eq!(status.peer_count, 2);
        assert_eq!(instance.peers().unwrap().len(), 2);
        assert!(instance.transport().is_ok());
    }
}
