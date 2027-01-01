//! 覆盖网模型、路由与数据面契约。

pub mod config;
pub mod provider;
pub mod routes;

pub use config::{EasyTierConfig, PeerScheme, PeerUri, DEFAULT_MTU, DEFAULT_RPC_PORTAL};
pub use provider::{
    EasyTierProvider, LocalNodeInfo, MeshNeighbor, MeshReport, MeshRoute, OverlayDataPlane,
    OverlayStatus, PeerCost, PeerId, PeerInfo,
};
pub use routes::{
    parse_cidr, OverlayRoutes, RouteKind, SubnetRoute, CAPTURE_ROUTE_A, CAPTURE_ROUTE_B,
};

use znet_core::NetResult;

/// 移动端单 TUN 的 L3 数据面。每次调用收发一个完整的 IP 包，不含链路层头。
pub trait OverlayPacketPlane {
    fn inject_ip(&mut self, packet: &[u8]) -> NetResult<()>;
    /// 非阻塞读取。无包时返回 None，缓冲区过小时返回错误，不截断包。
    fn poll_ip(&mut self, output: &mut [u8]) -> NetResult<Option<usize>>;
    fn routes(&self) -> OverlayRoutes;
    fn status(&self) -> OverlayStatus;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Loopback(VecDeque<Vec<u8>>);

    impl OverlayPacketPlane for Loopback {
        fn inject_ip(&mut self, packet: &[u8]) -> NetResult<()> {
            self.0.push_back(packet.to_vec());
            Ok(())
        }

        fn poll_ip(&mut self, output: &mut [u8]) -> NetResult<Option<usize>> {
            let Some(packet) = self.0.front() else {
                return Ok(None);
            };
            let len = packet.len();
            let dst = output
                .get_mut(..len)
                .ok_or_else(|| znet_core::NetError::Config("short buffer".into()))?;
            dst.copy_from_slice(packet);
            self.0.pop_front();
            Ok(Some(len))
        }

        fn routes(&self) -> OverlayRoutes {
            OverlayRoutes::default()
        }
        fn status(&self) -> OverlayStatus {
            OverlayStatus {
                running: true,
                ..OverlayStatus::stopped(None)
            }
        }
    }

    #[test]
    fn packet_plane_preserves_packets_through_dyn_dispatch() -> NetResult<()> {
        let plane: &mut dyn OverlayPacketPlane = &mut Loopback::default();
        let mut buf = [0; 64];
        assert!(plane.status().running);
        assert_eq!(plane.routes(), OverlayRoutes::default());
        for packet in [&[0x45; 20][..], &[0x60; 40][..]] {
            plane.inject_ip(packet)?;
            assert!(plane.poll_ip(&mut buf[..1]).is_err());
            assert_eq!(plane.poll_ip(&mut buf)?, Some(packet.len()));
            assert_eq!(&buf[..packet.len()], packet);
        }
        assert_eq!(plane.poll_ip(&mut buf)?, None);
        Ok(())
    }
}
