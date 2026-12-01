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
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, Transport};

use crate::forward::Line;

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

async fn dial(
    target: &Target,
    transport: &Arc<dyn Transport>,
    dns: &[SocketAddr],
) -> znet_core::NetResult<BoxStreamConn> {
    let line = Line::direct_with_dns_list(Arc::clone(transport), dns.to_vec());
    if !dns.is_empty() || matches!(target, Target::Ip(_)) {
        return line.connect(target).await;
    }
    // Platforms without a captured physical DNS list use their OS resolver.
    if let Target::Domain { host, port } = target {
        let addrs = tokio::net::lookup_host((host.as_str(), *port))
            .await
            .map_err(znet_core::NetError::Io)?;
        let mut last = None;
        for addr in addrs {
            match transport.dial(Endpoint::direct(addr)).await {
                Ok(conn) => return Ok(conn),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| znet_core::NetError::Dns(format!("no address for {host}"))))
    } else {
        line.connect(target).await
    }
}

pub async fn serve_connection(
    mut client: BoxStreamConn,
    transport: Arc<dyn Transport>,
    dns: Vec<SocketAddr>,
) -> io::Result<()> {
    let mut hello = [0; 2];
    read_exact(&mut client, &mut hello).await?;
    if hello[0] != 5 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut methods = vec![0; hello[1] as usize];
    read_exact(&mut client, &mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    client.write_all(&[5, 0]).await?;
    let target = target(&mut client).await?;
    let upstream = match dial(&target, &transport, &dns).await {
        Ok(conn) => conn,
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

/// Dropping or aborting this future closes the listener and aborts all active tunnels.
pub async fn serve(
    mut listener: BoxStreamAcceptor,
    transport: Arc<dyn Transport>,
    dns: Vec<SocketAddr>,
) -> io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (client, _) = listener.accept().await?;
        while let Some(result) = connections.try_join_next() {
            if let Err(err) = result {
                eprintln!("znetd: peer exit task: {err}");
            }
        }
        let transport = Arc::clone(&transport);
        let dns = dns.clone();
        connections.spawn(async move {
            if let Err(err) = serve_connection(client, transport, dns).await {
                eprintln!("znetd: peer exit connection: {err}");
            }
        });
    }
}

/// Serve one SOCKS5 connection through the selected named outbound.
pub async fn serve_routed_connection(
    mut client: BoxStreamConn,
    router: Arc<LineRouter>,
    outbound: String,
) -> io::Result<()> {
    let mut hello = [0; 2];
    read_exact(&mut client, &mut hello).await?;
    if hello[0] != 5 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut methods = vec![0; hello[1] as usize];
    read_exact(&mut client, &mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    client.write_all(&[5, 0]).await?;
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

pub async fn serve_routed(
    mut listener: BoxStreamAcceptor,
    router: Arc<LineRouter>,
    outbound: String,
    allowed_peers: Vec<IpAddr>,
) -> io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (client, peer_addr) = listener.accept().await?;
        if !allowed_peers.is_empty()
            && !matches!(peer_addr, Target::Ip(addr) if allowed_peers.contains(&addr.ip()))
        {
            continue;
        }
        while connections.try_join_next().is_some() {}
        let router = Arc::clone(&router);
        let outbound = outbound.clone();
        connections.spawn(async move {
            if let Err(err) = serve_routed_connection(client, router, outbound).await {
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

    #[tokio::test]
    async fn routed_socks5_and_peer_acl() {
        let mock = MockTransport::new();
        let echo_addr: SocketAddr = "127.0.0.1:34569".parse().unwrap();
        let proxy_addr: SocketAddr = "127.0.0.1:34568".parse().unwrap();
        let exit_addr: SocketAddr = "127.0.0.1:10802".parse().unwrap();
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
        let proxy_task = tokio::spawn(serve(proxy_listener, Arc::clone(&transport), Vec::new()));
        let mut router = LineRouter::new();
        router.insert(
            "atrust",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(proxy_addr)),
        );
        let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
        let denied = tokio::spawn(serve_routed(
            exit_listener,
            Arc::new(router.clone()),
            "atrust".into(),
            vec!["10.144.0.99".parse().unwrap()],
        ));
        let mut client = mock.dial_addr(exit_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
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
        let exit_addr: SocketAddr = "127.0.0.1:10803".parse().unwrap();
        let exit_listener = mock.listen_addr(exit_addr).await.unwrap();
        let allowed = tokio::spawn(serve_routed(
            exit_listener,
            Arc::new(router),
            "atrust".into(),
            vec!["127.0.0.1".parse().unwrap()],
        ));
        let mut client = mock.dial_addr(exit_addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        read_exact(&mut client, &mut response).await.unwrap();
        assert_eq!(response, [5, 0]);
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
        let server = tokio::spawn(serve(listener, transport, Vec::new()));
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
