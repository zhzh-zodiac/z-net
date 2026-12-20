//! SOCKS5 服务端：TCP CONNECT 转发与 UDP ASSOCIATE 中继。
//!
//! 与参考实现最大的不同：`accept` 不再绑定 `TokioTcp`，连接是
//! [`StreamConn`]，拨号走 [`Transport`]。因此同一个服务端既能监听物理网卡，
//! 也能监听 EasyTier 虚拟 Socket 或内存虚拟网。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, Transport};

use super::udp::{decode_datagram, encode_datagram};
use super::{
    reply, reply_for_error, send_reply, Auth, CMD_CONNECT, CMD_UDP_ASSOCIATE,
    METHOD_NONE_ACCEPTABLE, USER_PASS_VERSION, VER,
};
use crate::relay::relay_bidirectional;
use crate::util::{read_exact, write_all};

/// 客户端请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub command: u8,
    pub target: Target,
}

/// 完成 SOCKS5 方法协商及所需的认证。失败后调用方必须关闭连接。
pub async fn negotiate_auth(conn: &mut BoxStreamConn, auth: &Auth) -> NetResult<()> {
    let mut head = [0u8; 2];
    read_exact(conn, &mut head).await?;
    if head[0] != VER {
        return Err(NetError::Protocol(format!(
            "unexpected socks5 version {:#x}",
            head[0]
        )));
    }
    let method_count = head[1] as usize;
    let mut methods = vec![0u8; method_count];
    read_exact(conn, &mut methods).await?;

    let want = auth.method();
    if !methods.contains(&want) {
        // 0xff 明确告知「没有可接受的方法」，客户端才知道不是网络问题。
        let _ = write_all(conn, &[VER, METHOD_NONE_ACCEPTABLE]).await;
        return Err(NetError::Auth(
            "socks5 client offered no acceptable authentication method".into(),
        ));
    }
    write_all(conn, &[VER, want]).await?;

    authenticate(conn, auth).await
}

async fn authenticate(conn: &mut BoxStreamConn, auth: &Auth) -> NetResult<()> {
    let (expect_user, expect_pass) = match auth {
        Auth::None => return Ok(()),
        Auth::UsernamePassword { username, password } => {
            (username.as_bytes(), password.as_bytes())
        }
    };

    let mut version = [0u8; 1];
    read_exact(conn, &mut version).await?;
    if version[0] != USER_PASS_VERSION {
        let _ = write_all(conn, &[USER_PASS_VERSION, 0x01]).await;
        return Err(NetError::Protocol(format!(
            "unsupported username/password sub-negotiation version {:#x}",
            version[0]
        )));
    }

    let mut len = [0u8; 1];
    read_exact(conn, &mut len).await?;
    let mut user = vec![0u8; len[0] as usize];
    read_exact(conn, &mut user).await?;

    read_exact(conn, &mut len).await?;
    let mut pass = vec![0u8; len[0] as usize];
    read_exact(conn, &mut pass).await?;

    let ok = constant_time_eq::constant_time_eq(&user, expect_user)
        & constant_time_eq::constant_time_eq(&pass, expect_pass);
    write_all(conn, &[USER_PASS_VERSION, if ok { 0x00 } else { 0x01 }]).await?;
    if ok {
        Ok(())
    } else {
        Err(NetError::Auth(
            "socks5 username/password authentication failed".into(),
        ))
    }
}

/// SOCKS5 服务端。
pub struct Socks5Server {
    transport: Arc<dyn Transport>,
    auth: Auth,
}

impl Socks5Server {
    pub fn new(transport: Arc<dyn Transport>, auth: Auth) -> Self {
        Self { transport, auth }
    }

    /// 无认证服务端。
    pub fn no_auth(transport: Arc<dyn Transport>) -> Self {
        Self::new(transport, Auth::None)
    }

    /// 完成方法协商、认证与请求解析，返回客户端要连接的目标。
    pub async fn negotiate(&self, conn: &mut BoxStreamConn) -> NetResult<Socks5Request> {
        negotiate_auth(conn, &self.auth).await?;

        let mut request = [0u8; 4];
        read_exact(conn, &mut request).await?;
        if request[0] != VER {
            return Err(NetError::Protocol(format!(
                "unexpected socks5 version {:#x} in request",
                request[0]
            )));
        }
        let target = match super::read_address(conn, request[3]).await {
            Ok(target) => target,
            Err(err) => {
                let _ = send_reply(conn, reply::ADDRESS_TYPE_NOT_SUPPORTED, None).await;
                return Err(err);
            }
        };
        Ok(Socks5Request {
            command: request[1],
            target,
        })
    }

    /// 处理一条已完成传输层接受的连接。
    pub async fn serve_conn(&self, conn: BoxStreamConn) -> NetResult<()> {
        self.serve_conn_with_peer(conn, None).await
    }

    /// 收到 TCP 对端地址时，UDP 数据报只能来自同一 IP。
    pub async fn serve_conn_with_peer(
        &self,
        mut conn: BoxStreamConn,
        peer: Option<IpAddr>,
    ) -> NetResult<()> {
        let request = self.negotiate(&mut conn).await?;
        match request.command {
            CMD_CONNECT => self.handle_connect(conn, request.target).await,
            CMD_UDP_ASSOCIATE => self.handle_udp_associate(conn, peer).await,
            other => {
                let _ = send_reply(&mut conn, reply::COMMAND_NOT_SUPPORTED, None).await;
                Err(NetError::Protocol(format!(
                    "unsupported socks5 command {other:#x}"
                )))
            }
        }
    }

    async fn handle_connect(&self, mut conn: BoxStreamConn, target: Target) -> NetResult<()> {
        // 出口侧若拿到域名，需要本地解析；znet-proxy 本身不含 DNS（fake-ip 在
        // Wave 2 的 znet-stack），因此这里显式拒绝而不是假装成功。
        let Some(addr) = target.as_socket_addr() else {
            let _ = send_reply(&mut conn, reply::HOST_UNREACHABLE, None).await;
            return Err(NetError::Unsupported(
                "socks5 exit cannot resolve domain targets yet; dial an IP target".into(),
            ));
        };

        match self.transport.dial(Endpoint::direct(addr)).await {
            Ok(upstream) => {
                send_reply(&mut conn, reply::SUCCEEDED, None).await?;
                relay_bidirectional(conn, upstream).await
            }
            Err(err) => {
                let _ = send_reply(&mut conn, reply_for_error(&err), None).await;
                Err(err)
            }
        }
    }

    /// UDP ASSOCIATE：控制连接保活，数据报在独立 UDP 通道上中继。
    ///
    /// 客户端发来的数据报带 SOCKS5 报头（含目标），服务端剥头后发往真实目标；
    /// 回程数据报再补上报头发回客户端。控制连接一关，中继即结束。
    async fn handle_udp_associate(
        &self,
        mut control: BoxStreamConn,
        peer: Option<IpAddr>,
    ) -> NetResult<()> {
        let unspecified = Endpoint::direct(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
        let mut relay = match self.transport.bind_udp(unspecified).await {
            Ok(relay) => relay,
            Err(err) => {
                let _ = send_reply(&mut control, reply_for_error(&err), None).await;
                return Err(err);
            }
        };
        let relay_endpoint = relay.local_endpoint().ok_or_else(|| {
            NetError::Unsupported("socks5 udp relay has no local endpoint".into())
        })?;
        send_reply(
            &mut control,
            reply::SUCCEEDED,
            Some(endpoint_target(relay_endpoint)),
        )
        .await?;

        let mut outbound = self.transport.bind_udp(unspecified).await?;
        let mut client_addr: Option<Endpoint> = None;
        let mut relay_buf = vec![0u8; 65536];
        let mut outbound_buf = vec![0u8; 65536];
        let mut control_buf = [0u8; 64];

        loop {
            tokio::select! {
                // 控制连接关闭 → 关联结束。
                result = control.read(&mut control_buf) => {
                    match result {
                        Ok(0) => return Ok(()),
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => return Ok(()),
                        Err(err) => return Err(NetError::Io(err)),
                    }
                }
                // 客户端 → 目标。
                result = relay.recv_from(&mut relay_buf) => {
                    let (len, from) = result.map_err(NetError::Io)?;
                    if peer.is_some_and(|ip| ip.to_canonical() != from.ip().to_canonical())
                        || client_addr.is_some_and(|addr| addr != from)
                    {
                        continue;
                    }
                    let Ok((target, payload)) = decode_datagram(&relay_buf[..len]) else {
                        continue;
                    };
                    let Some(addr) = target.as_socket_addr() else {
                        // 域名目标需要解析；跳过而不是中断整条关联。
                        continue;
                    };
                    if addr.port() == 0 {
                        continue;
                    }
                    client_addr = Some(from);
                    outbound
                        .send_to(payload, Endpoint::direct(addr))
                        .await
                        .map_err(NetError::Io)?;
                }
                // 目标 → 客户端。
                result = outbound.recv_from(&mut outbound_buf) => {
                    let (len, from) = result.map_err(NetError::Io)?;
                    let Some(client) = client_addr else {
                        continue;
                    };
                    let packet = encode_datagram(&endpoint_target(from), &outbound_buf[..len])?;
                    relay.send_to(&packet, client).await.map_err(NetError::Io)?;
                }
            }
        }
    }

    /// 接受循环：每条连接一个任务，单条失败不影响其它连接。
    pub async fn serve(self: Arc<Self>, mut acceptor: BoxStreamAcceptor) -> NetResult<()> {
        loop {
            let (conn, peer) = acceptor.accept().await.map_err(NetError::Io)?;
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let ip = peer.as_socket_addr().map(|addr| addr.ip());
                let _ = server.serve_conn_with_peer(conn, ip).await;
            });
        }
    }
}

fn endpoint_target(endpoint: Endpoint) -> Target {
    match endpoint {
        Endpoint::Direct { addr } => Target::Ip(addr),
        Endpoint::Overlay { ip, port } => Target::Ip(SocketAddr::new(ip, port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_relay_ignores_foreign_and_malformed_packets_before_pinning_port() {
        let net = Arc::new(znet_transport::MockTransport::new());
        let addr = "127.0.0.1:1080".parse().unwrap();
        let mut listener = net.listen_addr(addr).await.unwrap();
        let mut control = net.dial_addr(addr).await.unwrap();
        let (conn, _) = listener.accept().await.unwrap();
        let server = Socks5Server::no_auth(net.clone());
        let task =
            tokio::spawn(async move { server.handle_udp_associate(conn, Some(addr.ip())).await });
        let mut reply = [0; 10];
        read_exact(&mut control, &mut reply).await.unwrap();
        let relay = Endpoint::loopback(u16::from_be_bytes([reply[8], reply[9]]));
        let mut foreign = net
            .bind_udp_addr("192.0.2.1:1001".parse().unwrap())
            .await
            .unwrap();
        let mut other = net.bind_udp(Endpoint::loopback(1002)).await.unwrap();
        let mut peer = net.bind_udp(Endpoint::loopback(1003)).await.unwrap();
        let mut sink = net.bind_udp(Endpoint::loopback(1004)).await.unwrap();
        let target = endpoint_target(sink.local_endpoint().unwrap());
        let bad = encode_datagram(&target, b"bad").unwrap();
        let good = encode_datagram(&target, b"good").unwrap();
        foreign.send_to(&bad, relay).await.unwrap();
        other.send_to(b"bad", relay).await.unwrap();
        peer.send_to(&good, relay).await.unwrap();
        other.send_to(&bad, relay).await.unwrap();
        peer.send_to(&good, relay).await.unwrap();
        for _ in 0..2 {
            let mut buf = [0; 16];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(1), sink.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], b"good");
        }
        drop(control);
        task.await.unwrap().unwrap();
    }
}
