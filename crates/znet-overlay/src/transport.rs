//! `OverlayTransport`：把 EasyTier 虚拟 Socket 桥接成 [`znet_transport::Transport`]。
//!
//! 在代理引擎眼里，覆盖网与物理网卡是**同一个接口**的两种实现（`ARCHITECTURE.md` §3.1）：
//!
//! ```text
//! Endpoint::Direct  -> OsTransport      （物理网卡 / 回环）
//! Endpoint::Overlay -> OverlayTransport （EasyTier 虚拟 Socket）
//! ```
//!
//! 本实现刻意**只接受** [`Endpoint::Overlay`]：虚拟 VIP 绝不能交给内核路由
//! （见 `znet-core::Endpoint` 的文档），静默接受 `Direct` 会把组网流量漏到物理网卡。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult};
use znet_transport::{
    BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, InterfaceBinding,
    OsTransport, Transport,
};

use crate::provider::{EasyTierProvider, OverlayDataPlane};

/// 传输实现名。
pub const OVERLAY_TRANSPORT_NAME: &str = "overlay";

/// 基于 EasyTier 虚拟 Socket 的 `Transport` 实现。
pub struct OverlayTransport {
    plane: Arc<dyn OverlayDataPlane>,
}

impl OverlayTransport {
    /// 直接用一个数据面构造。
    pub fn new(plane: Arc<dyn OverlayDataPlane>) -> Self {
        Self { plane }
    }

    /// 从 provider 取数据面构造；实例未运行时返回 `Unsupported`。
    pub fn from_provider(provider: &dyn EasyTierProvider) -> NetResult<Self> {
        provider
            .data_plane()
            .map(Self::new)
            .ok_or_else(|| NetError::Unsupported("overlay provider is not running".into()))
    }

    /// 底层数据面。
    pub fn data_plane(&self) -> &Arc<dyn OverlayDataPlane> {
        &self.plane
    }

    /// 端点归一：只允许 `Endpoint::Overlay`，且端口必须有效。
    fn overlay_addr(endpoint: Endpoint, role: &str) -> NetResult<SocketAddr> {
        match endpoint {
            Endpoint::Overlay { ip, port } => {
                if port == 0 && role != "bind_udp" {
                    return Err(NetError::InvalidEndpoint(format!(
                        "overlay {role} requires a non-zero port"
                    )));
                }
                Ok(SocketAddr::new(ip, port))
            }
            Endpoint::Direct { addr } => Err(NetError::InvalidEndpoint(format!(
                "overlay transport only accepts Endpoint::Overlay, got direct:{addr} while {role}"
            ))),
        }
    }
}

impl Transport for OverlayTransport {
    fn name(&self) -> &str {
        OVERLAY_TRANSPORT_NAME
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        let plane = Arc::clone(&self.plane);
        let result = Self::overlay_addr(dst, "dial");
        Box::pin(async move {
            let dst = result?;
            plane.connect_tcp(dst).await.map_err(NetError::Io)
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        let plane = Arc::clone(&self.plane);
        let result = Self::overlay_addr(local, "listen");
        Box::pin(async move {
            let local = result?;
            plane.listen_tcp(local).await.map_err(NetError::Io)
        })
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
        let plane = Arc::clone(&self.plane);
        let result = Self::overlay_addr(local, "bind_udp");
        Box::pin(async move {
            let local = result?;
            plane.bind_udp(local).await.map_err(NetError::Io)
        })
    }
}

/// 基于 EasyTier 原生系统 TUN 的 `Transport` 实现（双 TUN 解耦架构）。
///
/// - 只接受 `Endpoint::Overlay`；
/// - 必须显式绑定到 EasyTier 原生 TUN 的接口索引（`IP_BOUND_IF` / `IP_UNICAST_IF`）；
/// - 当 EasyTier 未就绪或断线（接口索引为空）时，**直接快速失败**，绝不回落到系统默认路由，
///   彻底杜绝 `capture_internet = true` 时的断线环路风暴。
pub struct OverlayOsTransport {
    inner: OsTransport,
    bound: AtomicBool,
}

impl OverlayOsTransport {
    /// 构造一个初始未绑定（安全拦截）的传输实例。
    pub fn new() -> Self {
        Self {
            inner: OsTransport::new(),
            bound: AtomicBool::new(false),
        }
    }

    /// 更新 EasyTier 原生 TUN 接口绑定；传入 `None` 立即开启防环路拦截。
    pub fn update_interface(&self, binding: Option<InterfaceBinding>) {
        let is_bound = binding.is_some();
        self.inner.update_interface(binding);
        self.bound.store(is_bound, Ordering::Release);
    }

    /// 当前是否已绑定到有效的 EasyTier 网卡接口。
    pub fn is_bound(&self) -> bool {
        self.bound.load(Ordering::Acquire)
    }

    fn require_bound(&self, role: &str) -> NetResult<()> {
        if !self.is_bound() {
            return Err(NetError::Unsupported(format!(
                "overlay interface not ready for {role} (anti-loop guard)"
            )));
        }
        Ok(())
    }
}

impl Default for OverlayOsTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for OverlayOsTransport {
    fn name(&self) -> &str {
        "overlay-os"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        let result = self
            .require_bound("dial")
            .and_then(|()| OverlayTransport::overlay_addr(dst, "dial"));
        Box::pin(async move {
            let addr = result?;
            self.inner.dial(Endpoint::direct(addr)).await
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        let result = OverlayTransport::overlay_addr(local, "listen");
        Box::pin(async move {
            let addr = result?;
            self.inner.listen(Endpoint::direct(addr)).await
        })
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
        let result = self
            .require_bound("bind_udp")
            .and_then(|()| OverlayTransport::overlay_addr(local, "bind_udp"));
        Box::pin(async move {
            let addr = result?;
            let bind_addr = if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let inner = self.inner.bind_udp(Endpoint::direct(bind_addr)).await?;
            Ok(Box::new(OverlayOsDatagram(inner)) as BoxDatagram)
        })
    }
}

/// 将底层 `OsDatagram` 的 `Endpoint::Direct` 与上层 `Endpoint::Overlay` 互相翻译，
/// 使 MagicDNS、组网 SOCKS5 UDP 等上层调用方可以透明向 `Endpoint::Overlay` 收发 UDP。
struct OverlayOsDatagram(BoxDatagram);

impl Datagram for OverlayOsDatagram {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        let translated = match dst {
            Endpoint::Overlay { ip, port } => Ok(Endpoint::direct(SocketAddr::new(ip, port))),
            Endpoint::Direct { addr } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("overlay-os datagram only accepts Endpoint::Overlay, got direct:{addr}"),
            )),
        };
        Box::pin(async move {
            let dst = translated?;
            self.0.send_to(buf, dst).await
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (n, src) = self.0.recv_from(buf).await?;
            let overlay_src = match src {
                Endpoint::Direct { addr } => Endpoint::overlay(addr.ip(), addr.port()),
                other => other,
            };
            Ok((n, overlay_src))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.0.local_endpoint().map(|ep| match ep {
            Endpoint::Direct { addr } => Endpoint::overlay(addr.ip(), addr.port()),
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use znet_transport::{Datagram, StreamAcceptor, StreamConn};

    use crate::mock::MockDataPlane;

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn transport() -> (OverlayTransport, Arc<MockDataPlane>) {
        let plane = Arc::new(MockDataPlane::new());
        (OverlayTransport::new(plane.clone()), plane)
    }

    #[tokio::test]
    async fn dial_roundtrips_through_virtual_socket() {
        let (t, plane) = transport();
        let mut conn = t
            .dial(Endpoint::overlay(ip("10.144.0.2"), 8080))
            .await
            .unwrap();
        assert_eq!(t.name(), "overlay");
        assert_eq!(
            plane.last_dial(),
            Some(SocketAddr::new(ip("10.144.0.2"), 8080))
        );

        conn.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
    }

    #[tokio::test]
    async fn direct_endpoint_is_rejected() {
        let (t, _) = transport();
        for call in ["dial", "listen", "udp"] {
            let err = match call {
                "dial" => t.dial(Endpoint::loopback(1080)).await.err().unwrap(),
                "listen" => t.listen(Endpoint::loopback(1080)).await.err().unwrap(),
                _ => t.bind_udp(Endpoint::loopback(1080)).await.err().unwrap(),
            };
            assert!(
                matches!(err, NetError::InvalidEndpoint(_)),
                "{call} should reject direct endpoint, got {err}"
            );
            assert!(err.to_string().contains("only accepts Endpoint::Overlay"));
        }
    }

    #[tokio::test]
    async fn zero_port_is_rejected() {
        let (t, _) = transport();
        let err = t
            .dial(Endpoint::overlay(ip("10.144.0.2"), 0))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, NetError::InvalidEndpoint(_)));
    }

    #[tokio::test]
    async fn listen_accepts_injected_inbound_connection() {
        let (t, plane) = transport();
        let mut acceptor = t
            .listen(Endpoint::overlay(ip("10.144.0.3"), 1080))
            .await
            .unwrap();
        assert_eq!(
            acceptor.local_endpoint(),
            Some(Endpoint::overlay(ip("10.144.0.3"), 1080))
        );

        let conn: BoxStreamConn = Box::<crate::mock::MockStream>::default();
        let target = znet_core::Target::domain("intranet.corp", 443).unwrap();
        assert!(plane.enqueue_inbound(1080, conn, target.clone()));

        let (mut accepted, got_target) = acceptor.accept().await.unwrap();
        assert_eq!(got_target, target);
        accepted.write_all(b"ok").await.unwrap();
    }

    #[tokio::test]
    async fn udp_roundtrip_between_two_virtual_ports() {
        let (t, _) = transport();
        let mut a = t
            .bind_udp(Endpoint::overlay(ip("10.144.0.3"), 5001))
            .await
            .unwrap();
        let mut b = t
            .bind_udp(Endpoint::overlay(ip("10.144.0.4"), 5002))
            .await
            .unwrap();

        let dst = Endpoint::overlay(ip("10.144.0.4"), 5002);
        assert_eq!(a.send_to(b"ping", dst).await.unwrap(), 4);

        let mut buf = [0u8; 16];
        let (n, src) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src, Endpoint::overlay(ip("10.144.0.3"), 5001));
        assert_eq!(
            a.local_endpoint(),
            Some(Endpoint::overlay(ip("10.144.0.3"), 5001))
        );
    }

    #[tokio::test]
    async fn from_provider_requires_running_instance() {
        let provider = crate::mock::MockEasyTierProvider::new();
        let err = OverlayTransport::from_provider(&provider).err().unwrap();
        assert!(matches!(err, NetError::Unsupported(_)));
    }

    #[test]
    fn overlay_addr_helpers() {
        let addr = OverlayTransport::overlay_addr(Endpoint::overlay(ip("10.144.0.9"), 443), "dial")
            .unwrap();
        assert_eq!(addr, SocketAddr::new(ip("10.144.0.9"), 443));

        let v6 = OverlayTransport::overlay_addr(
            Endpoint::overlay(Ipv4Addr::LOCALHOST.into(), 1),
            "dial",
        )
        .unwrap();
        assert_eq!(v6.port(), 1);
    }

    #[tokio::test]
    async fn overlay_os_transport_guards_against_loop_when_unbound() {
        let t = OverlayOsTransport::new();
        assert!(!t.is_bound());
        let err = t
            .dial(Endpoint::overlay(ip("10.144.0.2"), 7893))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, NetError::Unsupported(_)));
        assert!(err.to_string().contains("anti-loop guard"));

        let udp_err = t
            .bind_udp(Endpoint::overlay(ip("10.144.0.2"), 53))
            .await
            .err()
            .unwrap();
        assert!(matches!(udp_err, NetError::Unsupported(_)));

        // Direct endpoint is rejected even after binding.
        t.update_interface(Some(InterfaceBinding::Name("et0".into())));
        assert!(t.is_bound());
        let direct_err = t.dial(Endpoint::loopback(1080)).await.err().unwrap();
        assert!(matches!(direct_err, NetError::InvalidEndpoint(_)));

        t.update_interface(None);
        assert!(!t.is_bound());
    }
}
