//! SOCKS5 CONNECT service reachable only through an EasyTier virtual TCP listener.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::forward::LineRouter;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use znet_core::DEFAULT_EXIT_DISCOVERY_PORT;
use znet_core::{Endpoint, Target};
use znet_proxy::exit::ExitAcl;
use znet_proxy::socks5::negotiate_auth;
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, Transport};

struct Duplex {
    read: Box<dyn AsyncRead + Send + Unpin>,
    write: Box<dyn AsyncWrite + Send + Unpin>,
}

impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}
impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

async fn read_exact(conn: &mut BoxStreamConn, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = conn.read(buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

async fn reply(conn: &mut BoxStreamConn, code: u8) -> io::Result<()> {
    conn.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn target(conn: &mut BoxStreamConn) -> io::Result<Target> {
    let mut header = [0; 4];
    read_exact(conn, &mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    if header[1] != 1 {
        reply(conn, 7).await?;
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let result = match header[3] {
        1 => {
            let mut ip = [0; 4];
            read_exact(conn, &mut ip).await?;
            Some((Some(IpAddr::V4(Ipv4Addr::from(ip))), None))
        }
        4 => {
            let mut ip = [0; 16];
            read_exact(conn, &mut ip).await?;
            Some((Some(IpAddr::V6(Ipv6Addr::from(ip))), None))
        }
        3 => {
            let mut len = [0];
            read_exact(conn, &mut len).await?;
            if len[0] == 0 {
                None
            } else {
                let mut name = vec![0; len[0] as usize];
                read_exact(conn, &mut name).await?;
                Some((
                    None,
                    Some(String::from_utf8(name).map_err(|_| io::ErrorKind::InvalidData)?),
                ))
            }
        }
        _ => None,
    };
    let Some((ip, name)) = result else {
        reply(conn, 8).await?;
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    };
    let mut port = [0; 2];
    read_exact(conn, &mut port).await?;
    let port = u16::from_be_bytes(port);
    Ok(match ip {
        Some(ip) => Target::Ip(SocketAddr::new(ip, port)),
        None => Target::Domain {
            host: name.unwrap(),
            port,
        },
    })
}

/// Serve one SOCKS5 connection through the selected named outbound.
async fn serve_routed_connection(
    mut client: BoxStreamConn,
    router: Arc<LineRouter>,
    outbound: String,
    acl: Arc<ExitAcl>,
) -> io::Result<()> {
    negotiate_auth(&mut client, &acl.socks5_auth())
        .await
        .map_err(io::Error::other)?;
    let target = target(&mut client).await?;
    let upstream = match router.dial(Some(&outbound), &target).await {
        Ok((_, conn)) => conn,
        Err(err) => {
            reply(&mut client, 5).await?;
            return Err(io::Error::other(err.to_string()));
        }
    };
    reply(&mut client, 0).await?;
    let (client_read, client_write) = client.into_split().ok_or(io::ErrorKind::Unsupported)?;
    let (upstream_read, upstream_write) =
        upstream.into_split().ok_or(io::ErrorKind::Unsupported)?;
    let mut client = Duplex {
        read: client_read,
        write: client_write,
    };
    let mut upstream = Duplex {
        read: upstream_read,
        write: upstream_write,
    };
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Resolve a shared exit’s peer policy against the global sharing ACL.
pub fn shared_exit_acl(global: Option<&ExitAcl>, allowed_peers: &[IpAddr]) -> ExitAcl {
    let Some(global) = global else {
        // Invalid global policy must also close exits with a peer override.
        return ExitAcl::deny_all();
    };
    if allowed_peers.is_empty() {
        return global.clone();
    }
    let mut acl =
        match ExitAcl::deny_all().with_peers(allowed_peers.iter().map(ToString::to_string)) {
            Ok(acl) => acl,
            Err(err) => {
                eprintln!("znetd: invalid shared exit peer list, denying all peers: {err}");
                return ExitAcl::deny_all();
            }
        };
    if let Some(credential) = global.credential() {
        acl = acl.with_credential(&credential.username, &credential.password);
    }
    acl
}

pub async fn serve_routed(
    mut listener: BoxStreamAcceptor,
    router: Arc<LineRouter>,
    outbound: String,
    acl: Arc<ExitAcl>,
) -> io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (client, peer_addr) = listener.accept().await?;
        while connections.try_join_next().is_some() {}
        if acl.check_peer(&peer_addr).is_err() {
            continue;
        }
        let router = Arc::clone(&router);
        let outbound = outbound.clone();
        let acl = Arc::clone(&acl);
        connections.spawn(async move {
            if let Err(err) = serve_routed_connection(client, router, outbound, acl).await {
                eprintln!("znetd: shared exit connection: {err}");
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeerExit {
    pub id: String,
    pub name: String,
    pub outbound: String,
    pub port: u16,
}

#[derive(Serialize, Deserialize)]
struct ExitCatalog {
    hostname: String,
    exits: Vec<DiscoveredPeerExit>,
}

pub async fn serve_discovery(
    mut listener: BoxStreamAcceptor,
    hostname: String,
    exits: Vec<DiscoveredPeerExit>,
) -> io::Result<()> {
    let catalog = serde_json::to_vec(&ExitCatalog { hostname, exits }).map_err(io::Error::other)?;
    if catalog.len() > 16 * 1024 {
        return Err(io::Error::other("exit catalog too large"));
    }
    let mut line = catalog;
    line.push(b'\n');
    loop {
        let (mut conn, _) = listener.accept().await?;
        let line = line.clone();
        tokio::spawn(async move {
            let _ = conn.write_all(&line).await;
        });
    }
}

pub async fn discover_peer_exits(
    transport: &dyn Transport,
    peer_vip: IpAddr,
    timeout: Duration,
) -> io::Result<Vec<DiscoveredPeerExit>> {
    tokio::time::timeout(timeout, async {
        let mut conn = transport
            .dial(Endpoint::overlay(peer_vip, DEFAULT_EXIT_DISCOVERY_PORT))
            .await
            .map_err(|err| io::Error::other(err.to_string()))?;
        let mut bytes = Vec::new();
        loop {
            let mut byte = [0];
            read_exact(&mut conn, &mut byte).await?;
            if byte[0] == b'\n' {
                break;
            }
            if bytes.len() >= 16 * 1024 {
                return Err(io::Error::other("exit catalog too large"));
            }
            bytes.push(byte[0]);
        }
        let catalog: ExitCatalog = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        Ok(catalog.exits)
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::Line;
    use znet_proxy::socks5::Socks5Server;
    use znet_transport::{BoxFuture, Datagram, MockTransport};

    #[derive(Clone)]
    struct MeshMock(MockTransport);
    impl Transport for MeshMock {
        fn name(&self) -> &str {
            "mesh-mock"
        }
        fn dial(&self, dst: Endpoint) -> BoxFuture<'_, znet_core::NetResult<BoxStreamConn>> {
            let addr = dst.as_socket_addr().unwrap_or_else(|| match dst {
                Endpoint::Overlay { ip, port } => SocketAddr::new(ip, port),
                _ => unreachable!(),
            });
            self.0.dial_addr(addr)
        }
        fn listen(
            &self,
            local: Endpoint,
        ) -> BoxFuture<'_, znet_core::NetResult<BoxStreamAcceptor>> {
            self.0.listen_addr(local.as_socket_addr().unwrap())
        }
        fn bind_udp(
            &self,
            local: Endpoint,
        ) -> BoxFuture<'_, znet_core::NetResult<Box<dyn Datagram>>> {
            self.0.bind_udp_addr(local.as_socket_addr().unwrap())
        }
    }

    #[tokio::test]
    async fn discovery_round_trip() {
        let mesh = MeshMock(MockTransport::new());
        let vip: IpAddr = "10.144.0.2".parse().unwrap();
        let listener = mesh
            .0
            .listen_addr(SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT))
            .await
            .unwrap();
        let exits = vec![DiscoveredPeerExit {
            id: "atrust".into(),
            name: "Office".into(),
            outbound: "atrust".into(),
            port: 10802,
        }];
        let expected = exits.clone();
        let task = tokio::spawn(serve_discovery(listener, "node".into(), exits));
        assert_eq!(
            discover_peer_exits(&mesh, vip, Duration::from_secs(2))
                .await
                .unwrap(),
            expected
        );
        task.abort();
    }

    struct MeshPeerAcceptor {
        inner: BoxStreamAcceptor,
        peer: IpAddr,
    }

    impl MeshPeerAcceptor {
        async fn listen(mesh: &MeshMock, addr: SocketAddr, peer: IpAddr) -> BoxStreamAcceptor {
            Box::new(Self {
                inner: mesh.0.listen_addr(addr).await.unwrap(),
                peer,
            })
        }
    }

    impl znet_transport::StreamAcceptor for MeshPeerAcceptor {
        fn accept(&mut self) -> BoxFuture<'_, io::Result<(BoxStreamConn, Target)>> {
            Box::pin(async move {
                let (conn, target) = self.inner.accept().await?;
                let Target::Ip(addr) = target else {
                    unreachable!("mock transport should supply a socket address");
                };
                Ok((conn, Target::Ip(SocketAddr::new(self.peer, addr.port()))))
            })
        }
    }

    #[tokio::test]
    async fn legacy_shared_exit_is_discoverable_but_needs_peer_permission_to_dial() {
        use crate::config::{ExitAclConfig, SharedExitConfig};
        use znet_proxy::socks5::Socks5Client;

        tokio::time::timeout(Duration::from_secs(3), async {
            let mut exit: SharedExitConfig = serde_json::from_value(serde_json::json!({
                "id": "legacy",
                "name": "Legacy exit",
                "outbound": "direct",
                "port": 10802
            }))
            .unwrap();
            assert!(exit.allowed_peers.is_empty());
            let global_acl = ExitAclConfig::default().to_exit_acl().unwrap();
            let vip = IpAddr::from([10, 144, 0, 2]);
            let peer = IpAddr::from([10, 144, 0, 9]);
            let mesh = Arc::new(MeshMock(MockTransport::new()));
            let advertised = DiscoveredPeerExit {
                id: exit.id.clone(),
                name: exit.name.clone(),
                outbound: exit.outbound.clone(),
                port: exit.port,
            };
            let discovery = tokio::spawn(serve_discovery(
                MeshPeerAcceptor::listen(
                    &mesh,
                    SocketAddr::new(vip, DEFAULT_EXIT_DISCOVERY_PORT),
                    peer,
                )
                .await,
                "node".into(),
                vec![advertised.clone()],
            ));

            let outbound = MockTransport::new();
            let mut router = LineRouter::new();
            router.insert(
                &exit.outbound,
                Line::direct_with_dns_list(Arc::new(outbound.clone()), vec![]),
            );
            let router = Arc::new(router);
            let denied = tokio::spawn(serve_routed(
                MeshPeerAcceptor::listen(&mesh, SocketAddr::new(vip, exit.port), peer).await,
                Arc::clone(&router),
                exit.outbound.clone(),
                Arc::new(shared_exit_acl(Some(&global_acl), &exit.allowed_peers)),
            ));
            let catalog = discover_peer_exits(mesh.as_ref(), vip, Duration::from_secs(1))
                .await
                .unwrap();
            assert_eq!(catalog, vec![advertised]);
            let proxy_addr = SocketAddr::new(vip, catalog[0].port);
            let mut client = mesh.0.dial_addr(proxy_addr).await.unwrap();
            // The ACL closes the TCP stream before SOCKS5 negotiation.
            let _ = client.write_all(&[5, 1, 0]).await;
            assert_eq!(client.read(&mut [0; 2]).await.unwrap(), 0);
            denied.abort();
            assert!(denied.await.unwrap_err().is_cancelled());

            // MockTransport keeps port registrations after listener drop.
            let mesh = Arc::new(MeshMock(MockTransport::new()));
            let target_addr: SocketAddr = "127.0.0.1:34567".parse().unwrap();
            let mut echo = outbound.listen_addr(target_addr).await.unwrap();
            let echo_task = tokio::spawn(async move {
                let (mut conn, _) = echo.accept().await.unwrap();
                let mut data = [0; 5];
                read_exact(&mut conn, &mut data).await.unwrap();
                conn.write_all(&data).await.unwrap();
            });
            exit.allowed_peers.push(peer);
            let allowed = tokio::spawn(serve_routed(
                MeshPeerAcceptor::listen(&mesh, proxy_addr, peer).await,
                router,
                exit.outbound,
                Arc::new(shared_exit_acl(Some(&global_acl), &exit.allowed_peers)),
            ));
            let mut conn = Socks5Client::no_auth(mesh.clone(), Endpoint::direct(proxy_addr))
                .connect(&Target::Ip(target_addr))
                .await
                .unwrap();
            conn.write_all(b"hello").await.unwrap();
            let mut echoed = [0; 5];
            read_exact(&mut conn, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
            echo_task.await.unwrap();
            allowed.abort();
            discovery.abort();
        })
        .await
        .expect("shared exit regression test timed out");
    }

    #[tokio::test]
    async fn routed_socks5_and_peer_acl() {
        let mock = MockTransport::new();
        let echo_addr: SocketAddr = "127.0.0.1:34569".parse().unwrap();
        let proxy_addr: SocketAddr = "127.0.0.1:34568".parse().unwrap();
        let mut echo = mock.listen_addr(echo_addr).await.unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut conn, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0; 128];
                    while let Ok(n) = conn.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        conn.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let proxy_listener = mock.listen_addr(proxy_addr).await.unwrap();
        let transport: Arc<dyn Transport> = Arc::new(mock.clone());
        let proxy = Arc::new(Socks5Server::no_auth(Arc::clone(&transport)));
        let proxy_task = tokio::spawn(async move { proxy.serve(proxy_listener).await });
        let mut router = LineRouter::new();
        router.insert(
            "atrust",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(proxy_addr)),
        );
        for (port, acl) in [
            (10802, ExitAcl::deny_all()),
            (
                10804,
                ExitAcl::deny_all().with_peers(["10.144.0.99"]).unwrap(),
            ),
        ] {
            let exit_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
            let denied = tokio::spawn(serve_routed(
                exit_listener,
                Arc::new(router.clone()),
                "atrust".into(),
                Arc::new(acl),
            ));
            let mut client = mock.dial_addr(exit_addr).await.unwrap();
            let mut response = [0; 2];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), client.read(&mut response))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            denied.abort();
            let _ = denied.await;
        }
        let exit_addr: SocketAddr = "127.0.0.1:10803".parse().unwrap();
        let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
        let allowed = tokio::spawn(serve_routed(
            exit_listener,
            Arc::new(router),
            "atrust".into(),
            Arc::new(
                ExitAcl::deny_all()
                    .with_peers(["127.0.0.1"])
                    .unwrap()
                    .with_credential("peer", "good"),
            ),
        ));
        let mut response = [0; 2];
        let mut no_auth = mock.dial_addr(exit_addr).await.unwrap();
        no_auth.write_all(&[5, 1, 0]).await.unwrap();
        read_exact(&mut no_auth, &mut response).await.unwrap();
        assert_eq!(response, [5, 0xff]);
        assert_eq!(no_auth.read(&mut response).await.unwrap(), 0);

        for (password, status) in [(b"fail", 1), (b"good", 0)] {
            let mut client = mock.dial_addr(exit_addr).await.unwrap();
            client.write_all(&[5, 2, 0, 2]).await.unwrap();
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [5, 2]);
            let mut auth = b"\x01\x04peer\x04".to_vec();
            auth.extend_from_slice(password);
            client.write_all(&auth).await.unwrap();
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [1, status]);
            if status != 0 {
                assert_eq!(client.read(&mut response).await.unwrap(), 0);
                continue;
            }
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 135, 9])
                .await
                .unwrap();
            let mut reply_bytes = [0; 10];
            read_exact(&mut client, &mut reply_bytes).await.unwrap();
            assert_eq!(reply_bytes[1], 0);
            client.write_all(b"hello").await.unwrap();
            let mut echoed = [0; 5];
            read_exact(&mut client, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
        }
        allowed.abort();
        proxy_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks5_ipv4_and_domain_connect_echo() {
        let mock = MockTransport::new();
        let echo_addr: SocketAddr = "127.0.0.1:34567".parse().unwrap();
        let mut echo = mock.listen_addr(echo_addr).await.unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let (mut conn, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0; 128];
                    loop {
                        let n = conn.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        conn.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let local: SocketAddr = "127.0.0.1:10801".parse().unwrap();
        let listener = mock.listen_addr(local).await.unwrap();
        let transport: Arc<dyn Transport> = Arc::new(mock.clone());
        let mut router = LineRouter::new();
        router.insert(
            "direct",
            Line::Direct {
                transport,
                resolver: Some(Arc::new(znet_transport::StaticHostResolver::new([(
                    "localhost".into(),
                    Ipv4Addr::LOCALHOST.into(),
                )]))),
            },
        );
        let server = tokio::spawn(serve_routed(
            listener,
            Arc::new(router),
            "direct".into(),
            Arc::new(ExitAcl::loopback_only()),
        ));
        for domain in [false, true] {
            let mut client = mock.dial_addr(local).await.unwrap();
            client.write_all(&[5, 2, 2, 0]).await.unwrap();
            let mut response = [0; 2];
            read_exact(&mut client, &mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            let mut request = vec![5, 1, 0];
            if domain {
                request.extend_from_slice(&[3, 9]);
                request.extend_from_slice(b"localhost");
            } else {
                request.push(1);
                request.extend_from_slice(&[127, 0, 0, 1]);
            }
            request.extend_from_slice(&echo_addr.port().to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            read_exact(&mut client, &mut reply).await.unwrap();
            assert_eq!(reply[0..2], [5, 0]);
            client.write_all(b"peer-exit-echo").await.unwrap();
            let mut echoed = [0; 14];
            read_exact(&mut client, &mut echoed).await.unwrap();
            assert_eq!(&echoed, b"peer-exit-echo");
        }
        server.abort();
        echo_task.abort();
    }
}
