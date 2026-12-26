//! WireGuard owns the public key -> exact source IP binding (AllowedIPs).
//! Linux also pins both listeners to that interface, before bind/listen.
use super::*;
use crate::config::{MobileDeviceConfig, MobileGatewayConfig};
use std::io;
use tokio::{net::UdpSocket, time::timeout};

pub struct MobileGatewayAuth<'a>(pub &'a MobileGatewayConfig);
impl MobileGatewayAuth<'_> {
    pub fn device(&self, ip: IpAddr) -> Option<&MobileDeviceConfig> {
        if !self.0.enabled || !self.0.tunnel_cidr?.contains(&ip) {
            return None;
        }
        self.0
            .devices
            .iter()
            .find(|d| d.tunnel_ip == ip && !d.revoked)
    }
    pub fn management(&self, ip: IpAddr) -> bool {
        self.device(ip).is_some_and(|d| d.allow_remote_control)
    }
}
pub struct MobilePeerForwarder<'a>(pub &'a MobileGatewayConfig);
impl MobilePeerForwarder<'_> {
    pub fn authorize_forward(
        &self,
        src_ip: IpAddr,
        target_vip: IpAddr,
        target_port: u16,
        state: &DaemonState,
    ) -> bool {
        target_port == znet_core::DEFAULT_REMOTE_CONTROL_PORT
            && MobileGatewayAuth(self.0).device(src_ip).is_some_and(|d| {
                d.allow_remote_control && d.allowed_forward_peers.contains(&target_vip)
            })
            && state.remote_peer_online(target_vip)
    }
}

pub(super) fn current(state: &DaemonState, c: &MobileGatewayConfig) -> bool {
    state
        .runtime()
        .is_some_and(|r| &r.config().daemon.mobile_gateway == c)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Forward {
    mobile_forward: SocketAddr,
}
pub(super) fn forward_target(request: &str) -> Option<SocketAddr> {
    serde_json::from_str::<Forward>(request)
        .ok()
        .map(|r| r.mobile_forward)
}

// The authenticated gateway envelope switches to one peer challenge/request/response.
// No peer token or decoded peer command crosses the gateway API.
pub(super) async fn relay(
    c: &MobileGatewayConfig,
    src: IpAddr,
    target: SocketAddr,
    state: &DaemonState,
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let allowed = || {
        current(state, c)
            && MobilePeerForwarder(c).authorize_forward(src, target.ip(), target.port(), state)
    };
    if !allowed() {
        return Ok(());
    }
    let Some(transport) = state
        .overlay_transport()
        .filter(|t| t.name() == "overlay-os")
    else {
        return Ok(());
    };
    let generation = state.overlay_generation();
    let _permit = REMOTE_COMMANDS.try_acquire().map_err(io::Error::other)?;
    let mut conn = timeout(
        Duration::from_secs(8),
        transport.dial(znet_core::Endpoint::overlay(target.ip(), target.port())),
    )
    .await?
    .map_err(io::Error::other)?;
    timeout(Duration::from_secs(180), async {
        let challenge = api::remote::frame(&mut conn, 256)
            .await
            .map_err(io::Error::other)?;
        writer.write_all(challenge.as_bytes()).await?;
        let Some(request) = timeout(
            READ_TIMEOUT,
            read_request(reader, REMOTE_REQUEST, Some(&REMOTE_TCP_BUFFER_BUDGET)),
        )
        .await??
        else {
            return Ok(());
        };
        if !allowed() || generation != state.overlay_generation() {
            return Ok(());
        }
        conn.write_all(request.as_bytes())
            .await
            .map_err(io::Error::other)?;
        let response = api::remote::frame(&mut conn, REMOTE_RESPONSE)
            .await
            .map_err(io::Error::other)?;
        if allowed() && generation == state.overlay_generation() {
            writer.write_all(response.as_bytes()).await?
        }
        Ok(())
    })
    .await?
}

#[cfg(any(test, target_os = "linux"))]
fn peers_match(c: &MobileGatewayConfig, output: &str) -> bool {
    let mut expected: std::collections::HashSet<_> = c
        .devices
        .iter()
        .filter(|d| !d.revoked)
        .map(|d| {
            format!(
                "{}\t{}/{}",
                d.public_key,
                d.tunnel_ip,
                if d.tunnel_ip.is_ipv4() { 32 } else { 128 }
            )
        })
        .collect();
    output.lines().all(|line| expected.remove(line)) && expected.is_empty()
}

#[cfg(target_os = "linux")]
async fn verify_wireguard(c: MobileGatewayConfig) -> bool {
    tokio::task::spawn_blocking(move || {
        std::process::Command::new("wg")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .args(["show", &c.interface, "allowed-ips"])
            .output()
            .is_ok_and(|o| {
                o.status.success()
                    && std::str::from_utf8(&o.stdout).is_ok_and(|s| peers_match(&c, s))
            })
    })
    .await
    .unwrap_or(false)
}

#[derive(Default)]
pub struct GatewayTasks {
    #[cfg(target_os = "linux")]
    index: Option<String>,
    config: Option<MobileGatewayConfig>,
    tasks: JoinSet<io::Result<()>>,
}
impl GatewayTasks {
    pub async fn reconcile(&mut self, state: &Arc<DaemonState>, c: &MobileGatewayConfig) {
        if !c.enabled && self.config.is_none() {
            return;
        }
        #[cfg(target_os = "linux")]
        let same_link = {
            let index =
                std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", c.interface)).ok();
            let same = index.is_some() && index == self.index;
            self.index = index;
            same
        };
        #[cfg(not(target_os = "linux"))]
        let same_link = true;
        if same_link && self.config.as_ref() == Some(c) && self.tasks.try_join_next().is_none() {
            return;
        }
        self.tasks.shutdown().await;
        self.config = None;
        if !c.enabled {
            return;
        }
        #[cfg(target_os = "linux")]
        if self.index.is_none() || !verify_wireguard(c.clone()).await {
            eprintln!("mobile gateway unavailable: verify WireGuard interface and peer AllowedIPs");
            return;
        }
        match bind(c) {
            Ok((tcp, udp, token)) => {
                self.config = Some(c.clone());
                let config = Arc::new(c.clone());
                self.tasks.spawn(serve_mobile_remote(
                    tcp,
                    state.clone(),
                    config.clone(),
                    token,
                ));
                self.tasks
                    .spawn(serve_gateway_dns(udp, state.clone(), config));
            }
            Err(e) => eprintln!("mobile gateway unavailable: {e}"),
        }
    }
}

fn bind(c: &MobileGatewayConfig) -> io::Result<(TcpListener, UdpSocket, Arc<str>)> {
    use socket2::{Domain, Socket, Type};
    c.validate().map_err(io::Error::other)?;
    let ip = c.listen_ip.ok_or(io::ErrorKind::InvalidInput)?;
    let socket = |port, kind| -> io::Result<Socket> {
        let addr = SocketAddr::new(ip, port);
        let s = Socket::new(Domain::for_address(addr), kind, None)?;
        #[cfg(target_os = "linux")]
        s.bind_device(Some(c.interface.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        if !cfg!(test) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        Ok(s)
    };
    let tcp = socket(c.control_port, Type::STREAM)?;
    tcp.listen(64)?;
    Ok((
        TcpListener::from_std(tcp.into())?,
        UdpSocket::from_std(socket(c.dns_port, Type::DGRAM)?.into())?,
        Arc::from(c.resolve_secret().map_err(io::Error::other)?.as_str()),
    ))
}

async fn serve_mobile_remote(
    listener: TcpListener,
    state: Arc<DaemonState>,
    c: Arc<MobileGatewayConfig>,
    token: Arc<str>,
) -> io::Result<()> {
    let table = Table::default();
    let mut tasks = JoinSet::new();
    loop {
        let (stream, addr) = tokio::select! {
            _=tasks.join_next(),if !tasks.is_empty()=>continue,
            result=listener.accept()=>result?,
        };
        if tasks.len() >= MAX_REMOTE_CONNECTIONS
            || !current(&state, &c)
            || !MobileGatewayAuth(&c).management(addr.ip())
        {
            continue;
        }
        if let Some(mut admission) = Admission::enter(&table, addr.ip(), Instant::now()) {
            admission.mobile = Some(c.clone());
            tasks.spawn(serve_tcp_with_options(
                stream,
                state.clone(),
                token.clone(),
                ControlScope::Remote,
                Some(admission),
            ));
        }
    }
}

// Accept a single, uncompressed IN question. Strip additional sections before
// forwarding so a second name cannot bypass the suffix policy.
fn question(q: &[u8]) -> Option<(String, usize)> {
    if q.len() < 12 || q[2] & 0xf8 != 0 || q[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        let label = q.get(pos..pos + len)?;
        if len > 63
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        pos += len;
    }
    if pos > 267 || q.get(pos + 2..pos + 4)? != [0, 1] {
        return None;
    }
    Some((labels.join(".").to_ascii_lowercase(), pos + 4))
}
fn upstreams<'a>(c: &'a MobileGatewayConfig, name: &str) -> Option<&'a [SocketAddr]> {
    let matches = |zones: &[String]| {
        zones.iter().any(|zone| {
            let zone = zone.trim_end_matches('.').to_ascii_lowercase();
            name == zone
                || name
                    .strip_suffix(&zone)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    };
    if matches(&c.dns_internal_suffixes) {
        Some(c.magic_dns_upstream.as_slice())
    } else if matches(&c.lan_dns_suffixes) {
        Some(&c.lan_dns_upstreams)
    } else {
        None
    }
}
async fn lookup(q: &[u8], addr: SocketAddr) -> io::Result<Vec<u8>> {
    let s = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    s.connect(addr).await?;
    s.send(q).await?;
    let mut answer = vec![0; 65535];
    let n = s.recv(&mut answer).await?;
    answer.truncate(n);
    if n < q.len()
        || answer[..2] != q[..2]
        || answer[2] & 0xf8 != 0x80
        || answer[4..6] != [0, 1]
        || answer[12..q.len()] != q[12..]
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(answer)
}
async fn resolve(c: &MobileGatewayConfig, name: &str, mut q: Vec<u8>) -> Vec<u8> {
    q[10..12].fill(0);
    let targets = upstreams(c, name);
    for addr in targets.unwrap_or_default() {
        if let Ok(Ok(response)) = timeout(Duration::from_secs(2), lookup(&q, *addr)).await {
            return response;
        }
    }
    q[2] = 0x80 | (q[2] & 1);
    q[3] = if targets.is_none() { 5 } else { 2 };
    q
}
async fn serve_gateway_dns(
    socket: UdpSocket,
    state: Arc<DaemonState>,
    c: Arc<MobileGatewayConfig>,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let mut buf = vec![0; 65535];
    let mut tasks = JoinSet::new();
    loop {
        let (n, src) = tokio::select! {
            _=tasks.join_next(),if !tasks.is_empty()=>continue,
            packet=socket.recv_from(&mut buf)=>packet?,
        };
        if tasks.len() >= 64
            || !current(&state, &c)
            || MobileGatewayAuth(&c).device(src.ip()).is_none()
        {
            continue;
        }
        let Some((name, end)) = question(&buf[..n]) else {
            continue;
        };
        let q = buf[..end].to_vec();
        let (socket, c, state) = (socket.clone(), c.clone(), state.clone());
        tasks.spawn(async move {
            let answer = resolve(&c, &name, q).await;
            if current(&state, &c) {
                let _ = socket.send_to(&answer, src).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DaemonConfig;
    use base64::{engine::general_purpose::STANDARD, Engine};
    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    fn state_for(c: &MobileGatewayConfig) -> Arc<DaemonState> {
        let mut config = crate::config::ZnetConfig::parse(
            r#"
[network]
network_name = "test"
instance_name = "test"
virtual_ipv4 = "10.144.0.3/24"
[[outbounds]]
name = "direct"
type = "direct"
"#,
        )
        .unwrap();
        config.daemon.mobile_gateway = c.clone();
        let runtime =
            crate::runtime::Runtime::build(config, Arc::new(znet_transport::MockTransport::new()))
                .unwrap();
        Arc::new(DaemonState::new().with_runtime(Arc::new(runtime)))
    }
    fn config() -> MobileGatewayConfig {
        MobileGatewayConfig {
            enabled: true,
            listen_ip: Some("127.0.0.2".parse().unwrap()),
            tunnel_cidr: Some("127.0.0.0/8".parse().unwrap()),
            secret: "ab".repeat(32),
            devices: vec![MobileDeviceConfig {
                id: "phone".into(),
                name: "phone".into(),
                public_key: STANDARD.encode([7; 32]),
                tunnel_ip: LOCAL,
                revoked: false,
                allow_remote_control: true,
                allowed_forward_peers: vec!["10.1.1.8".parse().unwrap()],
            }],
            ..Default::default()
        }
    }
    #[test]
    fn mobile_gateway_peer_mapping() {
        let mut c = config();
        let line = format!("{}\t127.0.0.1/32\n", c.devices[0].public_key);
        assert!(peers_match(&c, &line));
        assert!(!peers_match(&c, &line.replace("/32", "/24")));
        assert!(!peers_match(&c, &line.replace("127.0.0.1", "127.0.0.9")));
        c.devices[0].revoked = true;
        assert!(!peers_match(&c, &line));
        assert!(peers_match(&c, ""));
    }
    #[test]
    fn mobile_gateway_validation() {
        let mut daemon = DaemonConfig::default();
        assert!(!toml::to_string(&daemon).unwrap().contains("mobile_gateway"));
        daemon.mobile_gateway = config();
        daemon.validate(&[]).unwrap();
        let mut other = config().devices.remove(0);
        other.id = "other".into();
        other.public_key = STANDARD.encode([3; 32]);
        let mut duplicate = config();
        duplicate.devices.push(other);
        for bad in [
            duplicate,
            MobileGatewayConfig {
                listen_ip: Some("10.2.3.4".parse().unwrap()),
                ..config()
            },
            MobileGatewayConfig {
                control_port: 10798,
                ..config()
            },
            MobileGatewayConfig {
                dns_port: 10797,
                ..config()
            },
            MobileGatewayConfig {
                dns_port: 0,
                ..config()
            },
            MobileGatewayConfig {
                secret: "short".into(),
                ..config()
            },
        ] {
            daemon.mobile_gateway = bad;
            assert!(daemon.validate(&[]).is_err())
        }
        daemon.mobile_gateway = config();
        daemon.mobile_gateway.devices[0].public_key = STANDARD.encode([1; 31]);
        assert!(daemon.validate(&[]).is_err());
    }
    #[test]
    fn mobile_gateway_forward() {
        let state = DaemonState::new();
        let mut c = config();
        let vip = c.devices[0].allowed_forward_peers[0];
        let check = |c: &MobileGatewayConfig, ip, port| {
            MobilePeerForwarder(c).authorize_forward(LOCAL, ip, port, &state)
        };
        assert!(!check(&c, vip, 10798));
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(2, "node").with_vip(vip)],
            None,
        );
        state.set_overlay_status(true, None);
        assert!(check(&c, vip, 10798));
        assert!(!check(&c, vip, 22));
        c.devices[0].allow_remote_control = false;
        assert!(!check(&c, vip, 10798));
        c.devices[0].allow_remote_control = true;
        c.devices[0].allowed_forward_peers.clear();
        assert!(!check(&c, vip, 10798));
    }
    fn scenarios() -> Vec<MobileGatewayConfig> {
        let mut revoked = config();
        revoked.devices[0].revoked = true;
        let mut denied = config();
        denied.devices[0].allow_remote_control = false;
        vec![
            config(),
            denied,
            revoked,
            MobileGatewayConfig {
                devices: vec![],
                ..config()
            },
        ]
    }
    #[tokio::test]
    async fn mobile_gateway_end_to_end() {
        use znet_core::{Endpoint, NetResult};
        use znet_transport::{
            BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, MockTransport, Transport,
        };
        struct Overlay(MockTransport);
        impl Transport for Overlay {
            fn name(&self) -> &str {
                "overlay-os"
            }
            fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
                let Endpoint::Overlay { ip, port } = dst else {
                    panic!("direct dial")
                };
                self.0.dial_addr(SocketAddr::new(ip, port))
            }
            fn listen(&self, _: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
                unreachable!()
            }
            fn bind_udp(&self, _: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
                unreachable!()
            }
        }
        let c = config();
        let state = state_for(&c);
        let vip = c.devices[0].allowed_forward_peers[0];
        state.update_overlay(
            vec![znet_overlay::PeerInfo::new(2, "node").with_vip(vip)],
            None,
        );
        state.set_overlay_status(true, None);
        let overlay = Overlay(MockTransport::new());
        let mut peer = overlay
            .0
            .listen_addr(SocketAddr::new(vip, 10798))
            .await
            .unwrap();
        state.set_overlay_transport(Some(Arc::new(overlay)));
        let peer_token = "23".repeat(32);
        let key = peer_token.clone();
        let target = tokio::spawn(async move {
            let (mut conn, _) = peer.accept().await.unwrap();
            let nonce = "01".repeat(32);
            let hello = api::sign_control_line(&key, "challenge:", &nonce, &nonce);
            conn.write_all(hello.as_bytes()).await.unwrap();
            let request = api::remote::frame(&mut conn, 512).await.unwrap();
            assert_eq!(
                request,
                api::authenticate_control_request(&key, &nonce, r#"{"cmd":"ping"}"#)
            );
            let reply = api::sign_control_line(&key, "response:", &nonce, "opaque");
            conn.write_all(reply.as_bytes()).await.unwrap();
        });
        let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway = c.secret.clone();
        let task = tokio::spawn(serve_mobile_remote(
            listener,
            state,
            Arc::new(c),
            gateway.clone().into(),
        ));
        timeout(Duration::from_secs(4), async {
            let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
            for (key, body) in [
                (&gateway, r#"{"mobile_forward":"10.1.1.8:10798"}"#),
                (&peer_token, r#"{"cmd":"ping"}"#),
            ] {
                let hello = read_request(&mut client, 256, None).await.unwrap().unwrap();
                let nonce = api::decode_control_challenge(key, &hello).unwrap();
                client
                    .get_mut()
                    .write_all(api::authenticate_control_request(key, nonce, body).as_bytes())
                    .await
                    .unwrap();
                if key == &peer_token {
                    let response = read_request(&mut client, 256, None).await.unwrap().unwrap();
                    assert_eq!(
                        api::authenticate_control_response(key, nonce, &response).unwrap(),
                        "opaque"
                    );
                }
            }
            target.await.unwrap();
        })
        .await
        .unwrap();
        task.abort();
    }
    #[tokio::test]
    async fn mobile_gateway_control() {
        for (i, c) in scenarios().into_iter().enumerate() {
            let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let token = c.secret.clone();
            let task = tokio::spawn(serve_mobile_remote(
                listener,
                state_for(&c),
                Arc::new(c),
                token.clone().into(),
            ));
            let mut stream = BufReader::new(TcpStream::connect(addr).await.unwrap());
            let hello = timeout(Duration::from_secs(2), read_request(&mut stream, 256, None))
                .await
                .unwrap()
                .unwrap();
            if i == 0 {
                let hello = hello.unwrap();
                let nonce = api::decode_control_challenge(&token, &hello).unwrap();
                let signed = api::authenticate_control_request(&token, nonce, r#"{"cmd":"ping"}"#);
                stream.get_mut().write_all(signed.as_bytes()).await.unwrap();
                let response = read_request(&mut stream, 1024, None)
                    .await
                    .unwrap()
                    .unwrap();
                let data = api::authenticate_control_response(&token, nonce, &response).unwrap();
                assert!(api::decode_response(data).unwrap().ok)
            } else {
                assert!(hello.is_none())
            }
            task.abort();
        }
    }
    #[tokio::test]
    async fn mobile_gateway_dns() {
        let mock = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let upstream = mock.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, src) = mock.recv_from(&mut buf).await.unwrap();
                let mut a = buf[..n].to_vec();
                a[2] = 0x81;
                a[7] = 1;
                a.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 1, 8]);
                mock.send_to(&a, src).await.unwrap();
            }
        });
        for (i, mut c) in scenarios().into_iter().enumerate() {
            c.magic_dns_upstream = Some(upstream);
            let socket = UdpSocket::bind((LOCAL, 0)).await.unwrap();
            let addr = socket.local_addr().unwrap();
            let task = tokio::spawn(serve_gateway_dns(socket, state_for(&c), Arc::new(c)));
            let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
            let mut buf = [0; 512];
            for name in ["nas.et.net", "google.com", "badet.net"] {
                let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                for part in name.split('.') {
                    q.push(part.len() as u8);
                    q.extend(part.as_bytes())
                }
                q.extend([0, 0, 1, 0, 1]);
                client.send_to(&q, addr).await.unwrap();
                let result = timeout(
                    Duration::from_millis(if i < 2 { 2000 } else { 100 }),
                    client.recv(&mut buf),
                )
                .await;
                if i >= 2 {
                    assert!(result.is_err());
                    break;
                }
                let n = result.unwrap().unwrap();
                if name == "nas.et.net" {
                    assert_eq!(&buf[n - 4..n], &[10, 1, 1, 8])
                } else {
                    assert_eq!(buf[3] & 15, 5)
                }
            }
            task.abort();
        }
        server.abort();
    }
}
