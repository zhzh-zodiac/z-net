//! SOCKS5 客户端：完全基于 [`Transport`] 建连。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, ServerAddr, Target};
use znet_transport::{resolve_server, BoxStreamConn, HostResolver, Transport};

use super::udp::Socks5UdpAssociation;
use super::{
    client_negotiate, encode_address, read_reply, write_all, Auth, CMD_CONNECT, CMD_UDP_ASSOCIATE,
    VER,
};

/// SOCKS5 客户端。
///
/// `proxy` 既可以是本机 `127.0.0.1:1080`（`docker-atrust`），也可以是 EasyTier
/// 虚拟网内的出口端口——区别只在 [`Transport`] 与 `Endpoint` 的选择，协议本身不变。
#[derive(Clone)]
pub struct Socks5Client {
    transport: Arc<dyn Transport>,
    proxy: ServerAddr,
    resolver: Option<Arc<dyn HostResolver>>,
    auth: Auth,
}

impl Socks5Client {
    pub fn new(transport: Arc<dyn Transport>, proxy: impl Into<ServerAddr>, auth: Auth) -> Self {
        Self {
            transport,
            proxy: proxy.into(),
            resolver: None,
            auth,
        }
    }

    pub fn from_outbound_with_resolver(
        transport: Arc<dyn Transport>,
        outbound: &znet_core::Socks5Outbound,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self::new(
            transport,
            outbound.server.clone(),
            outbound
                .username
                .as_ref()
                .map(|username| Auth::UsernamePassword {
                    username: username.clone(),
                    password: outbound.password.clone().unwrap_or_default(),
                })
                .unwrap_or(Auth::None),
        )
        .with_resolver(resolver)
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// 无认证客户端。
    pub fn no_auth(transport: Arc<dyn Transport>, proxy: impl Into<ServerAddr>) -> Self {
        Self::new(transport, proxy, Auth::None)
    }

    /// 代理端点。
    pub fn proxy(&self) -> ServerAddr {
        self.proxy.clone()
    }

    /// 建立 TCP CONNECT 隧道，返回已完成握手的字节流。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        let mut conn = self
            .transport
            .dial(resolve_server(&self.proxy, self.resolver.as_deref()).await?)
            .await?;
        client_negotiate(&mut conn, &self.auth).await?;
        send_connect_request(&mut conn, target).await?;

        let (rep, _bind) = read_reply(&mut conn).await?;
        if rep != super::reply::SUCCEEDED {
            return Err(NetError::Protocol(format!(
                "socks5 CONNECT to {target} rejected with code {rep}"
            )));
        }
        Ok(conn)
    }

    /// 建立 UDP ASSOCIATE 会话。
    ///
    /// 控制连接在返回的 [`Socks5UdpAssociation`] 里保持存活——RFC 1928 规定
    /// 关联随控制连接关闭而结束。中继地址若为 `0.0.0.0`，按代理实际地址补齐。
    pub async fn associate_udp(&self) -> NetResult<Socks5UdpAssociation> {
        let proxy = resolve_server(&self.proxy, self.resolver.as_deref()).await?;
        let mut conn = self.transport.dial(proxy).await?;
        client_negotiate(&mut conn, &self.auth).await?;

        // 请求里的地址是本端预期发 UDP 的地址；`0.0.0.0:0` 表示由服务端决定。
        let unspecified = Target::Ip(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
        let mut request = Vec::with_capacity(10);
        request.push(VER);
        request.push(CMD_UDP_ASSOCIATE);
        request.push(0x00);
        encode_address(&mut request, &unspecified)?;
        write_all(&mut conn, &request).await?;

        let (rep, bind) = read_reply(&mut conn).await?;
        if rep != super::reply::SUCCEEDED {
            return Err(NetError::Protocol(format!(
                "socks5 UDP ASSOCIATE rejected with code {rep}"
            )));
        }
        let relay = relay_endpoint(proxy, &bind)?;
        let local = unspecified_for(relay.ip());
        let local = match proxy {
            Endpoint::Direct { .. } => Endpoint::direct(local),
            Endpoint::Overlay { .. } => Endpoint::overlay(local.ip(), local.port()),
        };
        let datagram = self.transport.bind_udp(local).await?;
        Ok(Socks5UdpAssociation::new(conn, datagram, relay))
    }
}

async fn send_connect_request(conn: &mut BoxStreamConn, target: &Target) -> NetResult<()> {
    let mut request = Vec::with_capacity(22);
    request.push(VER);
    request.push(CMD_CONNECT);
    request.push(0x00);
    encode_address(&mut request, target)?;
    write_all(conn, &request).await
}

/// 服务端返回的中继地址若为通配地址，按代理实际地址补齐。
fn relay_endpoint(proxy: Endpoint, bind: &Target) -> NetResult<Endpoint> {
    let Target::Ip(addr) = bind else {
        return Err(NetError::Protocol(
            "socks5 UDP relay returned a domain address".into(),
        ));
    };
    let addr = if addr.ip().is_unspecified() {
        SocketAddr::new(proxy.ip(), addr.port())
    } else {
        *addr
    };
    Ok(match proxy {
        Endpoint::Direct { .. } => Endpoint::direct(addr),
        Endpoint::Overlay { .. } => Endpoint::overlay(addr.ip(), addr.port()),
    })
}

fn unspecified_for(ip: IpAddr) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, MockTransport};

    #[derive(Default)]
    struct OverlayMock(MockTransport);

    impl Transport for OverlayMock {
        fn name(&self) -> &str {
            "overlay-mock"
        }

        fn dial(&self, remote: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
            self.0.dial_addr(remote.as_overlay_addr().unwrap())
        }

        fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
            self.0.listen_addr(local.as_overlay_addr().unwrap())
        }

        fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxDatagram>> {
            assert_eq!(
                local.as_overlay_addr().unwrap(),
                "0.0.0.0:0".parse().unwrap()
            );
            Box::pin(async move {
                let socket = self
                    .0
                    .bind_udp_addr("10.144.0.3:0".parse().unwrap())
                    .await?;
                Ok(Box::new(OverlayDatagram(socket)) as BoxDatagram)
            })
        }
    }

    struct OverlayDatagram(BoxDatagram);

    impl znet_transport::Datagram for OverlayDatagram {
        fn send_to<'a>(
            &'a mut self,
            buf: &'a [u8],
            dst: Endpoint,
        ) -> BoxFuture<'a, std::io::Result<usize>> {
            self.0
                .send_to(buf, Endpoint::direct(dst.as_overlay_addr().unwrap()))
        }

        fn recv_from<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::io::Result<(usize, Endpoint)>> {
            Box::pin(async move {
                let (len, source) = self.0.recv_from(buf).await?;
                Ok((len, Endpoint::overlay(source.ip(), source.port())))
            })
        }
    }

    #[tokio::test]
    async fn overlay_udp_association_uses_overlay_for_concrete_and_unspecified_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for advertised in [[10, 144, 0, 4], [0, 0, 0, 0]] {
                let transport = Arc::new(OverlayMock::default());
                let proxy = Endpoint::overlay("10.144.0.2".parse().unwrap(), 1080);
                let vip = if advertised == [0; 4] {
                    proxy.ip()
                } else {
                    Ipv4Addr::from(advertised).into()
                };
                let mut listener = transport.listen(proxy).await.unwrap();
                let mut relay = transport
                    .0
                    .bind_udp_addr(SocketAddr::new(vip, 54321))
                    .await
                    .unwrap();
                let server = tokio::spawn(async move {
                    let (mut conn, _) = listener.accept().await.unwrap();
                    super::super::negotiate_auth(&mut conn, &Auth::None)
                        .await
                        .unwrap();
                    let mut request = [0; 10];
                    super::super::read_exact(&mut conn, &mut request)
                        .await
                        .unwrap();
                    assert_eq!(request[1], CMD_UDP_ASSOCIATE);
                    let mut reply = vec![5, 0, 0, 1];
                    reply.extend_from_slice(&advertised);
                    reply.extend_from_slice(&54321u16.to_be_bytes());
                    conn.write_all(&reply).await.unwrap();

                    let mut packet = [0; 256];
                    let (len, source) = relay.recv_from(&mut packet).await.unwrap();
                    relay.send_to(&packet[..len], source).await.unwrap();
                });
                let mut assoc = Socks5Client::no_auth(transport, proxy)
                    .associate_udp()
                    .await
                    .unwrap();
                assert_eq!(assoc.relay_endpoint(), Endpoint::overlay(vip, 54321));
                let target = Target::Ip("192.0.2.5:53".parse().unwrap());
                assoc.send_to(&target, b"ping").await.unwrap();
                let mut buf = [0; 4];
                assert_eq!(assoc.recv_from(&mut buf).await.unwrap(), (target, 4));
                assert_eq!(&buf, b"ping");
                server.await.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
