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
        let datagram = self.transport.bind_udp(Endpoint::direct(local)).await?;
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
    if !addr.ip().is_unspecified() {
        return Ok(Endpoint::direct(*addr));
    }
    Ok(match proxy {
        Endpoint::Direct { addr: proxy } => {
            Endpoint::direct(SocketAddr::new(proxy.ip(), addr.port()))
        }
        Endpoint::Overlay { ip, .. } => Endpoint::overlay(ip, addr.port()),
    })
}

fn unspecified_for(ip: IpAddr) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}
