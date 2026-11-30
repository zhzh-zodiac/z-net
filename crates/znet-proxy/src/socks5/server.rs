//! SOCKS5 服务端：TCP CONNECT 转发与 UDP ASSOCIATE 中继。
//!
//! 与参考实现最大的不同：`accept` 不再绑定 `TokioTcp`，连接是
//! [`StreamConn`]，拨号走 [`Transport`]。因此同一个服务端既能监听物理网卡，
//! 也能监听 EasyTier 虚拟 Socket 或内存虚拟网。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, Transport};

use super::udp::{decode_datagram, encode_datagram};
use super::{
    reply, reply_for_error, send_reply, Auth, CMD_CONNECT, CMD_UDP_ASSOCIATE, METHOD_NO_AUTH,
    METHOD_NONE_ACCEPTABLE, METHOD_USER_PASS, USER_PASS_VERSION, VER,
};
use crate::relay::relay_bidirectional;
use crate::util::{read_exact, write_all};

/// 客户端请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub command: u8,
    pub target: Target,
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

        let want = match self.auth {
            Auth::None => METHOD_NO_AUTH,
            Auth::UsernamePassword { .. } => METHOD_USER_PASS,
        };
        if !methods.contains(&want) {
            // 0xff 明确告知「没有可接受的方法」，客户端才知道不是网络问题。
            let _ = write_all(conn, &[VER, METHOD_NONE_ACCEPTABLE]).await;
            return Err(NetError::Auth(
                "socks5 client offered no acceptable authentication method".into(),
            ));
        }
        write_all(conn, &[VER, want]).await?;

        if matches!(self.auth, Auth::UsernamePassword { .. }) {
            self.authenticate(conn).await?;
        }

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

    async fn authenticate(&self, conn: &mut BoxStreamConn) -> NetResult<()> {
        let (expect_user, expect_pass) = match &self.auth {
            Auth::None => return Ok(()),
            Auth::UsernamePassword {
                username,
                password,
            } => (username.as_bytes(), password.as_bytes()),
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

        let ok = user == expect_user && pass == expect_pass;
        write_all(conn, &[USER_PASS_VERSION, if ok { 0x00 } else { 0x01 }]).await?;
        if ok {
            Ok(())
        } else {
            Err(NetError::Auth(
                "socks5 username/password authentication failed".into(),
            ))
        }
    }

    /// 处理一条已完成传输层接受的连接。
    pub async fn serve_conn(&self, conn: BoxStreamConn) -> NetResult<()> {
        let mut conn = conn;
        let request = self.negotiate(&mut conn).await?;
        match request.command {
            CMD_CONNECT => self.handle_connect(conn, request.target).await,
            CMD_UDP_ASSOCIATE => self.handle_udp_associate(conn).await,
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
    async fn handle_udp_associate(&self, mut control: BoxStreamConn) -> NetResult<()> {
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
                    client_addr = Some(from);
                    let (target, payload) = decode_datagram(&relay_buf[..len])?;
                    let Some(addr) = target.as_socket_addr() else {
                        // 域名目标需要解析；跳过而不是中断整条关联。
                        continue;
                    };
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
            let (conn, _peer) = acceptor.accept().await.map_err(NetError::Io)?;
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = server.serve_conn(conn).await;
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