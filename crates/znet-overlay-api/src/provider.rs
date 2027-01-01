//! EasyTier 适配层契约。
//!
//! 这里只定义**接口**，不绑定上游实现。动机有两条（见 `ARCHITECTURE.md` §3.2/§5）：
//!
//! 1. **上游仍在迭代**：`portable-core` / `DATA_PLANE_ABI` 还在变，
//!    把接入面收在一个 trait 后面，上游漂移的影响面就只在这一个模块；
//! 2. **可测试**：`znet-daemon` 的编排、`OverlayTransport` 的桥接都能在没有 EasyTier
//!    的情况下用 `znet_overlay::mock::MockEasyTierProvider` 跑通。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use znet_core::NetResult;
use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn};

use crate::config::EasyTierConfig;
use crate::routes::SubnetRoute;

/// 本机节点实时信息（来自 `easytier-cli -o json node`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalNodeInfo {
    /// 仅在上游明确提供节点 ID 时用于本机视图。
    pub peer_id: Option<PeerId>,
    /// 实时虚拟 IP（静态或 DHCP 分配，含前缀，如 `10.144.144.10/24`）。
    pub vip: Option<IpNet>,
    /// 实例名 / 主机名。
    pub hostname: Option<String>,
    /// 上游版本号。
    pub version: Option<String>,
    /// NAT 类型。
    pub nat_type: Option<String>,
}

/// EasyTier 对端 ID（上游 `peer_id`，`u64`）。
pub type PeerId = u64;

/// 到对端的链路代价类型。
///
/// EasyTier 上游用字符串表达，这里给枚举以固定取值集合，未知取值落到
/// [`PeerCost::Unknown`] 并保留原始标签，避免丢信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerCost {
    /// 直连（P2P 打洞成功）。
    P2p,
    /// 经中继转发。
    Relay,
    /// 本机自己。
    Local,
    /// 上游新增或未识别的取值。
    Unknown(String),
}

impl PeerCost {
    /// 由上游标签构造（兼容 `easytier-cli` 的 `relay` 与 `relay(2)` 等带跳数格式）。
    pub fn from_label(label: &str) -> Self {
        let normalized = label.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "p2p" => PeerCost::P2p,
            "relay" => PeerCost::Relay,
            s if s.starts_with("relay(") && s.ends_with(')') => PeerCost::Relay,
            "local" => PeerCost::Local,
            _ => PeerCost::Unknown(normalized),
        }
    }

    /// 上游标签。
    pub fn as_str(&self) -> &str {
        match self {
            PeerCost::P2p => "p2p",
            PeerCost::Relay => "relay",
            PeerCost::Local => "local",
            PeerCost::Unknown(label) => label,
        }
    }
}

/// 根据实际启动策略选择的本机路径。连接类别和路径彼此独立。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshRoute {
    #[default]
    Unknown,
    Direct,
    Relay(Option<PeerId>),
}

/// 仅包含本机拓扑需要的字段。ID 按十进制字符串传给客户端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeshReport {
    pub node_id: String,
    pub hostname: String,
    pub ipv4: String,
    pub direct_peers: Vec<MeshNeighbor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeshNeighbor {
    pub node_id: String,
    pub hostname: String,
    pub ipv4: String,
    pub latency_ms: Option<u32>,
}

/// 组网内一个对端。
///
/// 不含 `Eq`：`loss_rate` 是浮点探测值，只保证 `PartialEq`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// 不进入已有序列化或远程协议。由本地 status 显式投影。
    #[serde(skip)]
    pub mesh_route: MeshRoute,
    pub peer_id: PeerId,
    /// 对端实例名（`hostname`）。
    pub hostname: String,
    /// 对端虚拟 IP（未分配到 VIP 时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip: Option<IpAddr>,
    /// 链路代价类型。
    pub cost: PeerCost,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_proto: Option<String>,
    /// 下一跳对端 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_peer_id: Option<PeerId>,
    /// 下一跳对端名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_hostname: Option<String>,
    /// 探测延迟（毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// 丢包率（0.0 ~ 1.0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_rate: Option<f32>,
    /// NAT 类型标签（上游直传）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_type: Option<String>,
    /// 该对端是否声明自己为 L3 出口节点。
    #[serde(default)]
    pub is_exit_node: bool,
    /// 该对端发布的子网（旁路由共享的家庭网段等）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnet_routes: Vec<IpNet>,
    /// 上游版本号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl PeerInfo {
    /// 最小构造：只给定 ID 与实例名。
    pub fn new(peer_id: PeerId, hostname: impl Into<String>) -> Self {
        Self {
            mesh_route: MeshRoute::Unknown,
            peer_id,
            hostname: hostname.into(),
            vip: None,
            cost: PeerCost::P2p,
            tunnel_proto: None,
            next_hop_peer_id: None,
            next_hop_hostname: None,
            latency_ms: None,
            loss_rate: None,
            nat_type: None,
            is_exit_node: false,
            subnet_routes: Vec::new(),
            version: None,
        }
    }

    pub fn with_vip(mut self, vip: IpAddr) -> Self {
        self.vip = Some(vip);
        self
    }

    pub fn with_subnets<I>(mut self, subnets: I) -> Self
    where
        I: IntoIterator<Item = IpNet>,
    {
        self.subnet_routes.extend(subnets);
        self
    }

    pub fn with_exit_node(mut self, is_exit: bool) -> Self {
        self.is_exit_node = is_exit;
        self
    }
}

/// 覆盖网运行状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayStatus {
    /// 实例是否在运行。
    pub running: bool,
    /// 本机虚拟网 CIDR（`10.144.0.3/24` 里的 `10.144.0.0/24` 由调用方拼装时自行归一）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<IpNet>,
    /// 在线对端数量。
    pub peer_count: usize,
    /// 已发现的子网路由数量。
    pub subnet_route_count: usize,
}

impl OverlayStatus {
    /// 未启动时的状态。
    pub fn stopped(virtual_ipv4: Option<IpNet>) -> Self {
        Self {
            running: false,
            virtual_ipv4,
            peer_count: 0,
            subnet_route_count: 0,
        }
    }
}

/// EasyTier 虚拟 Socket 数据面。
///
/// 对应上游 `DATA_PLANE_ABI` 的 `data_plane_tcp_connect` / `data_plane_tcp_accept` /
/// `data_plane_udp_bind`。`OverlayTransport` 只依赖本 trait，因此**没有 EasyTier 也能测**。
pub trait OverlayDataPlane: Send + Sync {
    /// 发起一条虚拟 TCP 连接（目标是组网内 VIP，不是物理地址）。
    fn connect_tcp(&self, dst: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamConn>>;

    /// 监听一个虚拟 TCP 端口（出口机暴露 SOCKS5 / HTTP 端口用）。
    fn listen_tcp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamAcceptor>>;

    /// 绑定一个虚拟 UDP 通道。
    fn bind_udp(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<BoxDatagram>>;
}

/// EasyTier 实例提供方。
///
/// 实现方负责**进程内**（`easytier-core`）或**子进程**（`easytier-core --no-tun`）的
/// 生命周期，上层（`znet-daemon`）只认这个接口。
pub trait EasyTierProvider: Send + Sync {
    /// Managed desktop cores require an independently verified physical interface.
    fn requires_physical_underlay(&self) -> bool {
        false
    }

    /// 提供方名（日志与 CLI 展示）。
    fn name(&self) -> &str {
        "easytier"
    }

    /// 启动实例。调用前上层已完成 [`EasyTierConfig::validate`]。
    fn start(&self, config: &EasyTierConfig) -> NetResult<()>;

    /// 停止实例；必须幂等（未启动时返回 `Ok`）。
    fn stop(&self) -> NetResult<()>;

    /// 运行状态。
    fn status(&self) -> NetResult<OverlayStatus>;

    /// 对端列表。
    fn peers(&self) -> NetResult<Vec<PeerInfo>>;

    /// 仅供 supervisor 刷新，避免子网等普通查询重复执行详细选路命令。
    fn topology_peers(&self) -> NetResult<Vec<PeerInfo>> {
        self.peers()
    }

    /// 当前实例的有向直连记录。仅由本机前台按需读取。
    fn peer_center(&self) -> NetResult<Vec<MeshReport>> {
        Err(znet_core::NetError::Unsupported("peer-center".into()))
    }

    /// 子网路由（对端发布的 CIDR）。
    ///
    /// 默认实现从 [`Self::peers`] 汇总——上游路由表本身也是按 peer 汇报的。
    fn subnet_routes(&self) -> NetResult<Vec<SubnetRoute>> {
        let peers = self.peers()?;
        let mut routes = Vec::new();
        for peer in &peers {
            for cidr in &peer.subnet_routes {
                routes.push(SubnetRoute::new(*cidr, peer.peer_id, peer.vip));
            }
        }
        Ok(routes)
    }

    /// 实例进程是否仍存活（用于后台 supervisor 及时发现子进程异常退出并自动拉起）。
    fn is_alive(&self) -> bool {
        true
    }

    /// 本机节点实时信息（含 DHCP 分配后的真实 VIP 等）；默认返回 `None`。
    fn local_node(&self) -> NetResult<Option<LocalNodeInfo>> {
        Ok(None)
    }

    /// 虚拟 Socket 数据面；未运行时或使用原生 OS TUN 模式时返回 `None`。
    fn data_plane(&self) -> Option<Arc<dyn OverlayDataPlane>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::PeerCost;

    #[test]
    fn peer_cost_parses_relay_with_hop_count() {
        assert_eq!(PeerCost::from_label("p2p"), PeerCost::P2p);
        assert_eq!(PeerCost::from_label("P2P"), PeerCost::P2p);
        assert_eq!(PeerCost::from_label("relay"), PeerCost::Relay);
        assert_eq!(PeerCost::from_label("relay(2)"), PeerCost::Relay);
        assert_eq!(PeerCost::from_label("Relay(3)"), PeerCost::Relay);
        assert_eq!(PeerCost::from_label("Local"), PeerCost::Local);
        assert_eq!(
            PeerCost::from_label("custom"),
            PeerCost::Unknown("custom".to_owned())
        );
    }
}
