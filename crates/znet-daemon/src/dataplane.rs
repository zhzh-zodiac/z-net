//! 单 TUN 数据面编排骨架。
//!
//! 一个包的生命周期（`ARCHITECTURE.md` §2.2）：
//!
//! ```text
//! TUN 读帧  ->  取目的 IP  ->  Dispatcher 判定
//!                                    ├─ Overlay -> EasyTier 虚拟 Socket
//!                                    └─ Stack   -> znet-stack 四元组终结 -> znet-proxy 线路
//! ```
//!
//! Wave 1 只落**骨架 + 可测的编排**：`FrameSource` / `PacketSink` 两个 trait 把
//! 「真实 utun 与两个数据面」隔在外面，因此 `pump_once` 可以用合成报文完整单测。
//! 真实收发循环（`tokio::select!` 双向 + 背压）在联调阶段接上这两个 trait。

use znet_core::{NetError, NetResult};
use znet_platform::{IpFamily, PlatformError, FRAME_HEADER_LEN};
use znet_transport::BoxTransport;

use crate::dispatch::{Dispatcher, Egress};
use crate::packet;

/// TUN 读端。
pub trait FrameSource {
    /// 读一帧到 `buf`（含 4 字节地址族头），返回 `(地址族, IP 报文长度)`。
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<(IpFamily, usize), PlatformError>;
}

/// 出站投递端。
pub trait PacketSink {
    /// 投递一个 IP 报文到指定方向。
    fn deliver(&mut self, egress: Egress, family: IpFamily, packet: &[u8]) -> NetResult<()>;
}

/// 两条传输通道。
///
/// 编排层不关心它们具体是 EasyTier 虚拟 Socket 还是物理网卡，
/// 只按 [`Egress`] 选一条（这正是 `Transport` 抽象的价值）。
pub struct TransportSet {
    pub os: BoxTransport,
    pub overlay: BoxTransport,
}

impl TransportSet {
    pub fn new(os: BoxTransport, overlay: BoxTransport) -> Self {
        Self { os, overlay }
    }

    /// 按方向取传输实现名（日志 / `status` 用）。
    pub fn name_for(&self, egress: Egress) -> &str {
        match egress {
            Egress::Overlay => self.overlay.name(),
            Egress::Stack => self.os.name(),
        }
    }
}

/// 数据面计数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DataPlaneStats {
    pub overlay_packets: u64,
    pub stack_packets: u64,
    /// 目的地址不可解析 / 版本不符而丢弃的包。
    pub dropped: u64,
}

impl DataPlaneStats {
    pub fn total(&self) -> u64 {
        self.overlay_packets + self.stack_packets
    }
}

/// 单 TUN 编排器。
pub struct DataPlane {
    dispatcher: Dispatcher,
    stats: DataPlaneStats,
}

impl DataPlane {
    pub fn new(dispatcher: Dispatcher) -> Self {
        Self {
            dispatcher,
            stats: DataPlaneStats::default(),
        }
    }

    pub fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    pub fn stats(&self) -> DataPlaneStats {
        self.stats
    }

    /// 处理一帧。
    ///
    /// 返回 `Ok(None)` 表示该帧被丢弃（畸形报文），收发循环应继续而不是退出：
    /// 一个坏包不该让整条隧道重启。
    pub fn pump_once(
        &mut self,
        source: &mut dyn FrameSource,
        sink: &mut dyn PacketSink,
        buf: &mut [u8],
    ) -> NetResult<Option<Egress>> {
        let (family, len) = source
            .read_frame(buf)
            .map_err(|err| NetError::Io(std::io::Error::other(err.to_string())))?;

        if buf.len() < FRAME_HEADER_LEN + len {
            return Err(NetError::Protocol(format!(
                "frame claims {len} payload bytes but buffer holds {}",
                buf.len().saturating_sub(FRAME_HEADER_LEN)
            )));
        }
        let packet = &buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len];

        let Some(dst) = packet::dst_ip(family, packet) else {
            self.stats.dropped += 1;
            return Ok(None);
        };

        let egress = self.dispatcher.decide(dst);
        sink.deliver(egress, family, packet)?;
        match egress {
            Egress::Overlay => self.stats.overlay_packets += 1,
            Egress::Stack => self.stats.stack_packets += 1,
        }
        Ok(Some(egress))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::net::IpAddr;
    use std::sync::Arc;

    use ipnet::IpNet;
    use znet_overlay::mock::MockDataPlane;
    use znet_overlay::{OverlayRoutes, OverlayTransport, SubnetRoute};
    use znet_platform::encode_frame;

    use crate::dispatch::Dispatcher;

    /// 由内存队列驱动的假 TUN。
    struct FakeSource {
        frames: VecDeque<Vec<u8>>,
        /// 记录调用方给的缓冲区是否够用（回归：不能只看 payload 长度）。
        short_reads: usize,
    }

    impl FakeSource {
        fn new(frames: Vec<Vec<u8>>) -> Self {
            Self {
                frames: frames.into(),
                short_reads: 0,
            }
        }
    }

    impl FrameSource for FakeSource {
        fn read_frame(&mut self, buf: &mut [u8]) -> Result<(IpFamily, usize), PlatformError> {
            let frame = self
                .frames
                .pop_front()
                .ok_or_else(|| PlatformError::Tun("fake source exhausted".into()))?;
            if buf.len() < FRAME_HEADER_LEN {
                self.short_reads += 1;
                return Err(PlatformError::Tun("buffer too short".into()));
            }
            let copy = frame.len().min(buf.len());
            buf[..copy].copy_from_slice(&frame[..copy]);
            let (family, payload) = znet_platform::decode_frame(&frame)?;
            Ok((family, payload.len()))
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        delivered: Vec<(Egress, IpFamily, Vec<u8>)>,
    }

    impl PacketSink for RecordingSink {
        fn deliver(&mut self, egress: Egress, family: IpFamily, packet: &[u8]) -> NetResult<()> {
            self.delivered.push((egress, family, packet.to_vec()));
            Ok(())
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ipv4_to(dst: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&dst);
        packet
    }

    fn dispatcher(capture: bool) -> Dispatcher {
        let mut routes = OverlayRoutes::new(Some(net("10.144.0.0/24")));
        routes.insert(SubnetRoute::new(
            net("192.168.1.0/24"),
            1,
            Some(ip("10.144.0.2")),
        ));
        Dispatcher::new(routes, capture).with_default_bypass()
    }

    fn buf() -> Vec<u8> {
        vec![0u8; FRAME_HEADER_LEN + 0xffff]
    }

    #[test]
    fn virtual_and_home_packets_go_overlay() {
        let mut source = FakeSource::new(vec![
            encode_frame(&ipv4_to([10, 144, 0, 5])).unwrap(),
            encode_frame(&ipv4_to([192, 168, 1, 20])).unwrap(),
        ]);
        let mut sink = RecordingSink::default();
        let mut plane = DataPlane::new(dispatcher(false));
        let mut buffer = buf();

        assert_eq!(
            plane
                .pump_once(&mut source, &mut sink, &mut buffer)
                .unwrap(),
            Some(Egress::Overlay)
        );
        assert_eq!(
            plane
                .pump_once(&mut source, &mut sink, &mut buffer)
                .unwrap(),
            Some(Egress::Overlay)
        );
        assert_eq!(sink.delivered.len(), 2);
        assert!(sink
            .delivered
            .iter()
            .all(|(egress, ..)| *egress == Egress::Overlay));
        assert_eq!(plane.stats().overlay_packets, 2);
        assert_eq!(plane.stats().stack_packets, 0);
    }

    #[test]
    fn public_packets_follow_capture_setting() {
        let mut sink = RecordingSink::default();
        let mut buffer = buf();

        let mut no_capture = FakeSource::new(vec![encode_frame(&ipv4_to([1, 1, 1, 1])).unwrap()]);
        let mut plane = DataPlane::new(dispatcher(false));
        assert_eq!(
            plane
                .pump_once(&mut no_capture, &mut sink, &mut buffer)
                .unwrap(),
            Some(Egress::Stack)
        );

        let mut capture = FakeSource::new(vec![encode_frame(&ipv4_to([1, 1, 1, 1])).unwrap()]);
        let mut plane = DataPlane::new(dispatcher(true));
        assert_eq!(
            plane
                .pump_once(&mut capture, &mut sink, &mut buffer)
                .unwrap(),
            Some(Egress::Overlay)
        );

        assert_eq!(sink.delivered[0].0, Egress::Stack);
        assert_eq!(sink.delivered[1].0, Egress::Overlay);
    }

    #[test]
    fn loopback_is_never_tunneled() {
        let mut source = FakeSource::new(vec![encode_frame(&ipv4_to([127, 0, 0, 1])).unwrap()]);
        let mut sink = RecordingSink::default();
        let mut plane = DataPlane::new(dispatcher(true));
        let mut buffer = buf();
        assert_eq!(
            plane
                .pump_once(&mut source, &mut sink, &mut buffer)
                .unwrap(),
            Some(Egress::Stack)
        );
        assert_eq!(sink.delivered[0].0, Egress::Stack);
    }

    #[test]
    fn malformed_packet_is_dropped_not_fatal() {
        // 4 字节帧头 + 3 字节"报文"：目的地址不可解析
        let frame = vec![0, 0, 0, 2, 0x45, 0, 0];
        let mut source = FakeSource::new(vec![frame]);
        let mut sink = RecordingSink::default();
        let mut plane = DataPlane::new(dispatcher(false));
        let mut buffer = buf();

        assert_eq!(
            plane
                .pump_once(&mut source, &mut sink, &mut buffer)
                .unwrap(),
            None
        );
        assert!(sink.delivered.is_empty());
        assert_eq!(plane.stats().dropped, 1);
        assert_eq!(plane.stats().total(), 0);
    }

    #[test]
    fn source_error_propagates() {
        let mut source = FakeSource::new(Vec::new());
        let mut sink = RecordingSink::default();
        let mut plane = DataPlane::new(dispatcher(false));
        let mut buffer = buf();
        let err = plane
            .pump_once(&mut source, &mut sink, &mut buffer)
            .unwrap_err();
        assert!(matches!(err, NetError::Io(_)), "{err}");
    }

    #[test]
    fn inconsistent_frame_length_is_protocol_error() {
        // 帧头声明有报文（buf 里有 20 字节），但调用方只给了 4+10 的缓冲
        let frame = encode_frame(&ipv4_to([10, 144, 0, 5])).unwrap();
        let mut source = FakeSource::new(vec![frame]);
        let mut sink = RecordingSink::default();
        let mut plane = DataPlane::new(dispatcher(false));
        let mut small = vec![0u8; FRAME_HEADER_LEN + 10];
        let err = plane
            .pump_once(&mut source, &mut sink, &mut small)
            .unwrap_err();
        assert!(matches!(err, NetError::Protocol(_)), "{err}");
    }

    #[test]
    fn transport_set_dispatches_by_egress() {
        let plane = Arc::new(MockDataPlane::new());
        let overlay: BoxTransport = Box::new(OverlayTransport::new(plane.clone()));
        let os: BoxTransport = Box::new(OverlayTransport::new(plane));
        let set = TransportSet::new(os, overlay);
        assert_eq!(set.name_for(Egress::Overlay), "overlay");
        assert_eq!(set.name_for(Egress::Stack), "overlay");
    }

    #[test]
    fn stats_total_sums_both_directions() {
        let stats = DataPlaneStats {
            overlay_packets: 3,
            stack_packets: 4,
            dropped: 2,
        };
        assert_eq!(stats.total(), 7);
    }
}
