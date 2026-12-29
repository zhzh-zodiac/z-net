//! UDP 拨号、协议适配、连接登记和 NAT 中继。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_proxy::anytls::AnyTlsClient;
use znet_proxy::hysteria2::Hysteria2Client;
use znet_proxy::ss::SsClient;
use znet_proxy::trojan::TrojanClient;
use znet_proxy::vless::VlessClient;
use znet_proxy::vmess::VmessClient;
use znet_proxy::Socks5Client;
use znet_stack::{UdpDatagram, UdpKey, UdpNat};
use znet_transport::{
    BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, StreamConn, Transport,
};

use super::line::resolve_direct;
use super::{DirectFilter, Line};
use crate::conns::{Cancellation, ConnectionId, ConnectionRecord, ConnectionRegistry};

impl Line {
    /// 建立一条 UDP 出站通道（UoT / SOCKS5 UDP ASSOCIATE / 直连）。
    ///
    /// `remote` 是 NAT 会话固定下来的真实目标；HTTP CONNECT 没有 UDP 语义，
    /// 明确报 [`NetError::Unsupported`]，不静默丢弃。
    pub async fn connect_udp(&self, remote: SocketAddr) -> NetResult<BoxDatagram> {
        self.connect_udp_target(&Target::Ip(remote), remote).await
    }

    pub fn supports_udp(&self) -> bool {
        match self {
            Line::Direct { .. } | Line::Interface { .. } | Line::OverlayDirect { .. } => true,
            Line::Socks5 { udp, .. } => *udp,
            Line::AnyTls { udp, .. }
            | Line::Shadowsocks { udp, .. }
            | Line::Trojan { udp, .. }
            | Line::Vmess { udp, .. }
            | Line::Vless { udp, .. } => *udp,
            Line::Hysteria2 { obfs, .. } => obfs.is_none(),
            Line::Http { .. } => false,
        }
    }

    pub async fn connect_udp_target(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<BoxDatagram> {
        self.connect_udp_filtered(target, logical_dest, None).await
    }

    pub(crate) async fn connect_udp_filtered(
        &self,
        target: &Target,
        logical_dest: SocketAddr,
        filter: Option<DirectFilter>,
    ) -> NetResult<BoxDatagram> {
        match self {
            Line::OverlayDirect { transport } => {
                let Target::Ip(remote) = target else {
                    return Err(NetError::Unsupported(
                        "overlay direct requires an IP".into(),
                    ));
                };
                let remote = Endpoint::overlay(remote.ip(), remote.port());
                let inner = transport.bind_udp(remote).await?;
                Ok(Box::new(FixedRemoteDatagram {
                    inner,
                    remote,
                    logical_dest,
                }))
            }
            Line::Direct { .. } | Line::Interface { .. } => {
                let (transport, resolver, path) = self.direct_path(target)?;
                let generation = resolver.as_ref().map(|r| r.generation());
                let resolved = resolve_direct(target, resolver.as_deref(), filter).await?;
                if let Some(p) = path {
                    p.check(resolved.ip())?;
                }
                if resolver.as_ref().map(|r| r.generation()) != generation {
                    return Err(NetError::Dns(
                        "network changed before direct UDP bind".into(),
                    ));
                }
                let local = if resolved.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 8], 0))
                };
                let inner = transport.bind_udp(Endpoint::direct(local)).await?;
                if resolver.as_ref().map(|r| r.generation()) != generation {
                    return Err(NetError::Dns(
                        "network changed during direct UDP bind".into(),
                    ));
                }
                Ok(Box::new(FixedRemoteDatagram {
                    inner,
                    remote: Endpoint::direct(resolved),
                    logical_dest,
                }))
            }
            Line::Socks5 { udp: false, .. } => {
                Err(NetError::Unsupported("SOCKS5 UDP disabled".into()))
            }
            Line::Socks5 {
                udp: true,
                transport,
                proxy,
                resolver,
                auth,
            } => {
                let mut client =
                    Socks5Client::new(Arc::clone(transport), proxy.clone(), auth.clone());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                let association = client.associate_udp().await?;
                Ok(Box::new(Socks5Datagram {
                    inner: association,
                    target: target.clone(),
                    logical_dest,
                }))
            }
            Line::AnyTls {
                transport,
                server,
                resolver,
                sni,
                password,
                skip_cert_verify,
                alpn,
                udp,
            } => {
                if !udp {
                    return Err(NetError::Unsupported("AnyTLS node has UDP disabled".into()));
                }
                let lifetime = UdpStreamLifetime(Cancellation::new());
                let transport = Arc::new(UdpStreamTransport {
                    inner: Arc::clone(transport),
                    cancellation: Arc::clone(&lifetime.0),
                });
                let mut client = AnyTlsClient::new(transport, server.clone(), password.clone());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                let socket = client
                    .with_alpn(alpn.clone())
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect_udp_target(target, logical_dest)
                    .await?;
                Ok(Box::new(ScopedUdpDatagram {
                    socket,
                    _lifetime: lifetime,
                }))
            }
            Line::Http { .. } => Err(NetError::Unsupported(
                "http connect lines do not support udp".into(),
            )),
            Line::Shadowsocks {
                transport,
                server,
                resolver,
                cipher,
                password,
                udp,
            } => {
                if !udp {
                    return Err(NetError::Unsupported(
                        "shadowsocks node has UDP disabled".into(),
                    ));
                }
                let mut client = SsClient::new(
                    Arc::clone(transport),
                    server.clone(),
                    cipher,
                    password.clone(),
                )?;
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                Ok(Box::new(client.connect_udp(target, logical_dest).await?))
            }
            Line::Trojan {
                transport,
                server,
                resolver,
                password,
                sni,
                skip_cert_verify,
                alpn,
                ws_path,
                ws_host,
                udp,
            } => {
                if !udp {
                    return Err(NetError::Unsupported("trojan node has UDP disabled".into()));
                }
                let lifetime = UdpStreamLifetime(Cancellation::new());
                let transport = Arc::new(UdpStreamTransport {
                    inner: Arc::clone(transport),
                    cancellation: Arc::clone(&lifetime.0),
                });
                let mut client = TrojanClient::new(transport, server.clone(), password.clone());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                if let (Some(path), host) = (ws_path, ws_host.clone().unwrap_or_default()) {
                    client = client.with_ws(path.clone(), host);
                }
                let socket = client
                    .with_alpn(alpn.clone())
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect_udp(target, logical_dest)
                    .await?;
                Ok(Box::new(ScopedUdpDatagram {
                    socket,
                    _lifetime: lifetime,
                }))
            }
            Line::Vmess {
                transport,
                server,
                resolver,
                uuid,
                security,
                tls,
                sni,
                skip_cert_verify,
                ws_path,
                ws_host,
                udp,
            } => {
                if !udp {
                    return Err(NetError::Unsupported("vmess node has UDP disabled".into()));
                }
                let lifetime = UdpStreamLifetime(Cancellation::new());
                let transport = Arc::new(UdpStreamTransport {
                    inner: Arc::clone(transport),
                    cancellation: Arc::clone(&lifetime.0),
                });
                let mut client = VmessClient::new(transport, server.clone(), uuid, security)?;
                client = client.with_tls(*tls);
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                if let Some(path) = ws_path {
                    let host = ws_host.clone().unwrap_or_default();
                    client = client.with_ws(path.clone(), host);
                }
                let socket = client
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect_udp(target, logical_dest)
                    .await?;
                Ok(Box::new(ScopedUdpDatagram {
                    socket,
                    _lifetime: lifetime,
                }))
            }
            Line::Vless {
                transport,
                server,
                resolver,
                uuid,
                flow: _,
                tls,
                sni,
                skip_cert_verify,
                alpn,
                ws_path,
                ws_host,
                udp,
            } => {
                if !udp {
                    return Err(NetError::Unsupported("vless node has UDP disabled".into()));
                }
                let lifetime = UdpStreamLifetime(Cancellation::new());
                let transport = Arc::new(UdpStreamTransport {
                    inner: Arc::clone(transport),
                    cancellation: Arc::clone(&lifetime.0),
                });
                let mut client = VlessClient::new(transport, server.clone(), uuid);
                client = client
                    .with_tls(*tls)
                    .with_skip_cert_verify(*skip_cert_verify)
                    .with_alpn(alpn.iter().cloned());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                if let Some(path) = ws_path {
                    let host = ws_host.clone().unwrap_or_default();
                    client = client.with_ws(path.clone(), host);
                }
                let socket = client.connect_udp(target, logical_dest).await?;
                Ok(Box::new(ScopedUdpDatagram {
                    socket,
                    _lifetime: lifetime,
                }))
            }
            Line::Hysteria2 {
                transport,
                server,
                resolver,
                password,
                sni,
                skip_cert_verify,
                obfs,
                obfs_password,
                up_mbps,
                down_mbps,
            } => {
                let mut outbound =
                    znet_core::Hysteria2Outbound::new("", server.clone(), password.clone());
                outbound.sni = sni.clone();
                outbound.skip_cert_verify = *skip_cert_verify;
                outbound.obfs = obfs.clone();
                outbound.obfs_password = obfs_password.clone();
                outbound.up_mbps = *up_mbps;
                outbound.down_mbps = *down_mbps;
                let mut client = Hysteria2Client::from_outbound(Arc::clone(transport), &outbound);
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                Ok(Box::new(client.connect_udp(target, logical_dest).await?))
            }
        }
    }
}

/// TLS and WebSocket can bridge TCP in background tasks. Tie both halves to the UDP socket so
/// dropping it also closes a stalled upstream connection, including during handshake.
struct UdpStreamLifetime(Arc<Cancellation>);

impl Drop for UdpStreamLifetime {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct ScopedUdpDatagram<D> {
    socket: D,
    _lifetime: UdpStreamLifetime,
}

impl<D: Datagram> Datagram for ScopedUdpDatagram<D> {
    fn send_to<'a>(&'a mut self, buf: &'a [u8], dst: Endpoint) -> BoxFuture<'a, io::Result<usize>> {
        self.socket.send_to(buf, dst)
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        self.socket.recv_from(buf)
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.socket.local_endpoint()
    }
}

struct UdpStreamTransport {
    inner: Arc<dyn Transport>,
    cancellation: Arc<Cancellation>,
}

impl Transport for UdpStreamTransport {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            let inner = self.inner.dial(dst).await?;
            Ok(Box::new(UdpStreamConn {
                inner,
                cancellation: Arc::clone(&self.cancellation),
            }) as BoxStreamConn)
        })
    }

    fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        self.inner.listen(local)
    }

    fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
        self.inner.bind_udp(local)
    }
}

struct UdpStreamConn {
    inner: BoxStreamConn,
    cancellation: Arc<Cancellation>,
}

impl StreamConn for UdpStreamConn {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.cancellation.cancelled() => Ok(0),
                result = self.inner.read(buf) => result,
            }
        })
    }

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.cancellation.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
                result = self.inner.write_all(buf) => result,
            }
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            tokio::time::timeout(Duration::from_millis(200), self.inner.shutdown())
                .await
                .unwrap_or(Ok(()))
        })
    }

    fn split_conn(self: Box<Self>) -> Option<(BoxStreamConn, BoxStreamConn)> {
        let (read, write) = self.inner.split_conn()?;
        Some((
            Box::new(Self {
                inner: read,
                cancellation: Arc::clone(&self.cancellation),
            }),
            Box::new(Self {
                inner: write,
                cancellation: self.cancellation,
            }),
        ))
    }
}

/// Adapt a fixed upstream endpoint to the original TUN destination.
struct FixedRemoteDatagram {
    inner: BoxDatagram,
    remote: Endpoint,
    logical_dest: SocketAddr,
}

impl Datagram for FixedRemoteDatagram {
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        _dst: Endpoint,
    ) -> BoxFuture<'a, io::Result<usize>> {
        self.inner.send_to(buf, self.remote)
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            loop {
                let (len, source) = self.inner.recv_from(buf).await?;
                if source == self.remote {
                    return Ok((len, Endpoint::direct(self.logical_dest)));
                }
            }
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.inner.local_endpoint()
    }
}

/// 把 `Socks5UdpAssociation` 适配成 [`Datagram`]（daemon 内部类型）。
struct Socks5Datagram {
    inner: znet_proxy::Socks5UdpAssociation,
    target: Target,
    logical_dest: SocketAddr,
}

impl Datagram for Socks5Datagram {
    fn send_to<'a>(
        &'a mut self,
        buf: &'a [u8],
        _dst: Endpoint,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.inner
                .send_to(&self.target, buf)
                .await
                .map_err(io::Error::other)
        })
    }

    fn recv_from<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, Endpoint)>> {
        Box::pin(async move {
            let (_, len) = self.inner.recv_from(buf).await.map_err(io::Error::other)?;
            Ok((len, Endpoint::direct(self.logical_dest)))
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        None
    }
}

/// UDP routing starts before the scene is known, so convergence must also see pending flows.
pub struct UdpRegistration {
    registry: Arc<ConnectionRegistry>,
    id: ConnectionId,
    pub cancellation: Arc<Cancellation>,
    target: String,
}

impl UdpRegistration {
    pub fn new(registry: Arc<ConnectionRegistry>, target: &Target) -> Self {
        let target = format!("udp:{target}");
        let (id, cancellation) = registry.register_pending(target.clone());
        Self {
            registry,
            id,
            cancellation,
            target,
        }
    }

    pub fn finish_routing(&self, scene: Option<String>, outbound: String) -> bool {
        let mut record = ConnectionRecord::new(self.target.clone())
            .with_protocol("udp")
            .with_outbound(outbound);
        if let Some(sc) = scene {
            record = record.with_scene(sc);
        }
        self.registry.finish_routing(self.id, record)
    }

    pub fn finish_route(
        &self,
        route: Option<&crate::pipeline::SceneRoute>,
        outbound: String,
        member: String,
        interface: Option<String>,
    ) -> bool {
        let mut record = ConnectionRecord::new(self.target.clone())
            .with_protocol("udp")
            .with_outbound(outbound);
        record.member = Some(member);
        record.interface = interface;
        if let Some(route) = route {
            record.scene = route.scene.clone();
            record.process_name = route.process.clone();
            record.rule = route.rule.clone();
            record.domain = route.domain.clone();
        }
        self.registry.finish_routing(self.id, record)
    }

    pub fn metric_handle(&self) -> Option<crate::metrics::MetricHandle> {
        self.registry.metric_handle(self.id)
    }

    pub fn remove(&self) {
        self.registry.remove(self.id);
    }
}

/// UDP 数据面：`UdpNat` 会话表。
pub struct UdpRelay {
    nat: UdpNat,
    sents: u64,
    received: u64,
}

impl UdpRelay {
    /// 用给定传输构造。
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            nat: UdpNat::new(transport),
            sents: 0,
            received: 0,
        }
    }

    /// 上行：TUN 数据报 -> 真实目标。
    pub async fn outbound(&mut self, datagram: &UdpDatagram, now_millis: i64) -> NetResult<usize> {
        let written = self
            .nat
            .outbound(datagram, now_millis)
            .await
            .map_err(|err| NetError::Other(err.to_string()))?;
        self.sents += 1;
        Ok(written)
    }

    /// 下行：从会话通道取一个数据报，返回完整 IP 包。
    pub async fn inbound(&mut self, key: UdpKey, now_millis: i64) -> NetResult<Vec<u8>> {
        let packet = self
            .nat
            .inbound(key, now_millis)
            .await
            .map_err(|err| NetError::Other(err.to_string()))?;
        self.received += 1;
        Ok(packet)
    }

    /// 回收空闲会话。
    pub fn purge_idle(&mut self, now_millis: i64) -> usize {
        self.nat.purge_idle(now_millis)
    }

    /// 会话数。
    pub fn sessions(&self) -> usize {
        self.nat.len()
    }

    /// `(上行报文数, 下行报文数)`。
    pub fn stats(&self) -> (u64, u64) {
        (self.sents, self.received)
    }

    /// 某会话的出站本地端点（诊断）。
    pub fn local_endpoint(&self, key: &UdpKey) -> Option<Endpoint> {
        self.nat.local_endpoint(key)
    }
}

#[cfg(test)]
mod tests;
