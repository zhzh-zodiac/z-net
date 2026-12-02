//! Windows Wintun takeover and raw IP data plane.
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use znet_platform::windows::{
    AdapterDnsSnapshot, WindowsDnsPlan, WindowsRoutePlan, WindowsTakeoverPlan, WintunDevice,
};
use znet_platform::{CommandPair, Takeover, MAX_PACKET_LEN};
use znet_stack::build_udp;

/// Capture the values that the platform command pairs must restore.
fn adapter_snapshot(
    index: u32,
) -> Result<
    (
        Option<(Ipv4Addr, Ipv4Addr)>,
        u32,
        AdapterDnsSnapshot,
        Option<Vec<IpAddr>>,
    ),
    String,
> {
    let script = format!(
        r#"$i={index}; $a=Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; $m=Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction Stop; $d=Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction Stop; $r=Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains '.' }} | Select-Object -First 1; [pscustomobject]@{{Address=$a.IPAddress;Prefix=$a.PrefixLength;Mtu=$m.NlMtu;Dns=@($d.ServerAddresses);Nrpt=@($r.NameServers)}} | ConvertTo-Json -Compress"#
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("read Wintun settings: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "read Wintun settings: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("parse Wintun settings: {e}"))?;
    let previous = match (value["Address"].as_str(), value["Prefix"].as_u64()) {
        (Some(addr), Some(prefix)) if prefix <= 32 => {
            let address = addr
                .parse()
                .map_err(|e| format!("previous Wintun address: {e}"))?;
            let mask = Ipv4Addr::from(if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            });
            Some((address, mask))
        }
        _ => None,
    };
    let mtu = value["Mtu"].as_u64().ok_or("Wintun MTU missing")? as u32;
    let parse_ips = |field: &str| -> Result<Vec<IpAddr>, String> {
        match &value[field] {
            serde_json::Value::Array(items) => items
                .iter()
                .filter_map(|x| x.as_str())
                .map(|x| x.parse().map_err(|e| format!("{field}: {e}")))
                .collect(),
            serde_json::Value::String(s) => {
                Ok(vec![s.parse().map_err(|e| format!("{field}: {e}"))?])
            }
            _ => Ok(Vec::new()),
        }
    };
    let dns = parse_ips("Dns")?;
    let nrpt = parse_ips("Nrpt")?;
    Ok((
        previous,
        mtu,
        AdapterDnsSnapshot {
            interface_index: index,
            servers: if dns.is_empty() { None } else { Some(dns) },
        },
        if nrpt.is_empty() { None } else { Some(nrpt) },
    ))
}

/// 读取物理网卡自己的 IPv4 DNS 服务器（接管前调用）。
///
/// 公司内网域名往往只在园区/公司 DNS 上可达，公共 DNS 一律 NXDOMAIN，
/// 所以 `Line::Direct` 与 bypass DNS 都必须优先问它。回环与 fake-ip 网段
/// （198.18.0.0/15）是虚拟适配器自己的地址，必须过滤掉。
pub(super) fn physical_dns_upstreams(index: u32) -> Vec<SocketAddr> {
    let fallback = SocketAddr::from(([223, 5, 5, 5], 53));
    let script = format!(
        "$i={index}; @(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses"
    );
    let mut servers: Vec<SocketAddr> = Vec::new();
    if let Ok(output) = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Ok(ip) = line.trim().parse::<IpAddr>() else {
                    continue;
                };
                let IpAddr::V4(v4) = ip else { continue };
                if v4.is_loopback()
                    || v4.is_unspecified()
                    || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                {
                    continue;
                }
                let addr = SocketAddr::new(ip, 53);
                if !servers.contains(&addr) {
                    servers.push(addr);
                }
            }
        }
    }
    // 兜底：内网 DNS 拿不到（无 DNS 配置 / PowerShell 失败）时仍要能解析。
    if !servers.contains(&fallback) {
        servers.push(fallback);
    }
    servers
}

pub(super) async fn real_mode(
    _config: ZnetConfig,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    socket: PathBuf,
    overlay: Option<OverlaySession>,
    direct_dns: Vec<SocketAddr>,
) -> Result<(), String> {
    let dll = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("wintun.dll");
    if !dll.is_file() {
        return Err(format!(
            "wintun.dll missing beside znetd.exe: {}",
            dll.display()
        ));
    }
    // 控制面只起一次：暂停接管期间 daemon 与 UI 必须保持存活，
    // 否则用户就没有任何入口把接管恢复回来。
    let server = ControlServer::new(&socket);
    let server_state = Arc::clone(&state);
    let server_task = tokio::spawn(async move { server.serve(server_state).await });
    let mut runner = SystemRunner;
    let outcome = Ok(());
    while state.phase() != Phase::Stopping {
        if state.takeover_desired() {
            state.set_takeover_error(None);
            let current_runtime = state.runtime().unwrap_or_else(|| Arc::clone(&runtime));
            // 用当前运行期的配置驱动本轮接管：`reload` 之后 `config` 已经过期，
            // 继续用它会导致虚拟 IP / 路由 / DNS 开关全部停留启动时的取值。
            let current_config = current_runtime.config().clone();
            if let Err(err) = takeover_cycle(
                &current_config,
                Arc::clone(&transport),
                current_runtime,
                Arc::clone(&state),
                overlay.as_ref(),
                &mut runner,
                &direct_dns,
            )
            .await
            {
                eprintln!("znetd: Windows takeover failed (staying paused): {err}");
                state.set_takeover_desired(false);
                state.set_takeover_active(false);
                state.set_takeover_error(Some(err));
                state.clear_tun();
                state.set_phase(Phase::Paused);
            }
        } else {
            state.set_phase(Phase::Paused);
            tokio::select! {
                _ = shutdown_signal() => state.set_phase(Phase::Stopping),
                _ = tokio::time::sleep(Duration::from_millis(120)) => {}
            }
        }
    }
    server_task.abort();
    state.set_phase(Phase::Stopped);
    drop(overlay);
    outcome
}

/// 一轮完整接管：下发路由 / DNS -> 跑数据面 -> 还原。
///
/// 返回时系统路由与 NRPT 规则一定已被还原（`Takeover::apply` 失败时会自行回滚），
/// 调用方据此决定是继续暂停还是退出。
async fn takeover_cycle(
    config: &ZnetConfig,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    overlay: Option<&OverlaySession>,
    runner: &mut SystemRunner,
    direct_dns: &[SocketAddr],
) -> Result<(), String> {
    let tun = Arc::new(
        WintunDevice::open("znet0", "z-net", None)
            .map_err(|e| format!("open Wintun znet0 (run as administrator): {e}"))?,
    );
    let index = tun
        .interface_index()
        .ok_or("Wintun interface index unavailable")?;
    state.set_tun("znet0");
    state.set_phase(Phase::Starting);
    let (previous_address, previous_mtu, dns_snapshot, previous_nrpt) = adapter_snapshot(index)?;
    let address = match config.network.virtual_ipv4.addr() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => return Err("Windows Wintun requires a virtual IPv4 address".into()),
    };
    let mask = Ipv4Addr::from(u32::MAX << (32 - config.network.virtual_ipv4.prefix_len()));
    let mut pairs: Vec<CommandPair> = vec![
        tun.ipv4_address_pair(address, mask, previous_address)
            .map_err(|e| e.to_string())?,
        tun.mtu_pair(1500, previous_mtu)
            .map_err(|e| e.to_string())?,
    ];
    let routes = WindowsRoutePlan::build(
        index,
        [normalize_virtual_cidr(config.network.virtual_ipv4)],
        config.network.subnets.clone(),
        config.daemon.capture_internet,
    )
    .map_err(|e| format!("Windows route plan: {e}"))?;
    let dns = if config.dns.enabled {
        Some(
            WindowsDnsPlan::new(
                ".",
                vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))],
                previous_nrpt,
                dns_snapshot,
            )
            .map_err(|e| format!("Windows DNS plan: {e}"))?,
        )
    } else {
        None
    };
    pairs.extend(WindowsTakeoverPlan::new(routes, dns).pairs());
    let mut takeover =
        Takeover::apply(&pairs, runner).map_err(|err| format!("Windows takeover: {err}"))?;
    state.set_takeover_active(true);
    state.set_phase(Phase::Running);
    println!("tun          znet0 (index {index})");
    let outcome = data_loop(
        config,
        transport,
        runtime,
        Arc::clone(&state),
        &tun,
        overlay,
        direct_dns,
    )
    .await;
    // 先通知读取线程退出，趁 znet0 适配器仍在时执行路由与 NRPT 还原，
    // 最后 drop(tun) 销毁 Wintun 适配器与会话。
    tun.close();
    let restore = takeover
        .restore(runner)
        .map_err(|e| format!("Windows restore: {e}"));
    drop(tun);
    state.set_takeover_active(false);
    state.clear_tun();
    // 暂停接管时 TUN 已经不在，存量连接必须一起断掉，否则它们会一直挂在空转的 relay 上。
    state.registry().converge_all();
    if state.phase() != Phase::Stopping {
        state.set_phase(Phase::Paused);
    }
    outcome?;
    restore
}

async fn bypass_dns(
    transport: &Arc<dyn Transport>,
    packet: &znet_stack::UdpDatagram,
    upstreams: &[SocketAddr],
) -> Result<Vec<u8>, String> {
    let local = SocketAddr::from(([0, 0, 0, 0], 0));
    let mut last_error = "no DNS upstream configured".to_owned();
    // 物理网卡 DNS（公司内网）优先，公共 DNS 只做兜底。
    for upstream in upstreams {
        let mut socket = transport
            .bind_udp(Endpoint::direct(local))
            .await
            .map_err(|e| e.to_string())?;
        socket
            .send_to(&packet.payload, Endpoint::direct(*upstream))
            .await
            .map_err(|e| e.to_string())?;
        let mut answer = vec![0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut answer)).await {
            Ok(Ok((size, _))) => {
                return build_udp(packet.dst, packet.src, &answer[..size])
                    .map_err(|e| e.to_string());
            }
            Ok(Err(err)) => last_error = err.to_string(),
            Err(_) => last_error = format!("upstream DNS {upstream} timed out"),
        }
    }
    Err(last_error)
}

fn is_tcp(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&6),
        Some(6) => packet.get(6) == Some(&6),
        _ => false,
    }
}

async fn data_loop(
    _config: &ZnetConfig,
    transport: Arc<dyn Transport>,
    runtime: Arc<Runtime>,
    state: Arc<DaemonState>,
    tun: &Arc<WintunDevice>,
    _overlay: Option<&OverlaySession>,
    direct_dns: &[SocketAddr],
) -> Result<(), String> {
    let direct_dns = direct_dns.to_vec();
    let mut tcp = TcpRelay::new(Arc::clone(runtime.router()), Arc::clone(state.registry()))
        .with_scene_router(Arc::new(runtime.scene_router()));
    let mut dns = runtime.dns_interceptor();
    let mut scene = runtime.scene_router();
    let mut epoch = state.epoch();
    // `config` 是启动时的快照；热重载后必须以运行期配置为准。
    let mut dns_enabled = runtime.config().dns.enabled;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(256);
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let reader = Arc::clone(tun);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; MAX_PACKET_LEN];
        loop {
            match reader.read_packet(&mut buf) {
                Ok(size) => {
                    if tx.blocking_send(Ok(buf[..size].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(e.to_string()));
                    break;
                }
            }
        }
    });
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                state.set_phase(Phase::Stopping);
                return Ok(());
            },
            reply = reply_rx.recv() => {
                if let Some(reply) = reply { tun.write_packet(&reply).map_err(|e| e.to_string())?; }
            },
            _ = tick.tick() => {
                if state.phase() == Phase::Stopping || !state.takeover_desired() { return Ok(()); }
                if state.epoch() != epoch {
                    if let Some(current) = state.runtime() {
                        // 只换选路，不重建 relay：重建会丢掉存量会话与 smoltcp 状态。
                        tcp.update_routing(
                            Arc::clone(current.router()),
                            Arc::new(current.scene_router()),
                        );
                        dns = current.dns_interceptor();
                        scene = current.scene_router();
                        dns_enabled = current.config().dns.enabled;
                    }
                    epoch = state.epoch();
                }
                for reply in tcp.pump(znet_daemon::pipeline::now_millis()).await.map_err(|e| e.to_string())? {
                    tun.write_packet(&reply).map_err(|e| e.to_string())?;
                }
            }
            packet = rx.recv() => {
                let packet = packet.ok_or("Wintun reader stopped")??;
                let now = znet_daemon::pipeline::now_millis();
                if let DnsAction::Respond(reply) = dns.handle(&packet, now) {
                    tun.write_packet(&reply).map_err(|e| e.to_string())?;
                    continue;
                }
                if let Ok(datagram) = parse_udp(&packet) {
                    if datagram.dst.port() == 53 && dns_enabled {
                        // PassThrough on UDP:53 is a fake-ip-filter hit (or an unsupported query).
                        let transport = Arc::clone(&transport);
                        let replies = reply_tx.clone();
                        let upstreams = direct_dns.clone();
                        tokio::spawn(async move {
                            if let Ok(reply) =
                                bypass_dns(&transport, &datagram, &upstreams).await
                            {
                                let _ = replies.send(reply).await;
                            }
                        });
                        continue;
                    }
                    let route = scene.decide(
                        &znet_core::Target::Ip(datagram.dst),
                        datagram.src,
                        datagram.dst,
                        znet_platform::SocketProto::Udp,
                    );
                    let is_fake_ip = matches!(
                        datagram.dst.ip(),
                        std::net::IpAddr::V4(ip) if ip.octets()[0] == 198 && (ip.octets()[1] & 0xfe) == 18
                    );
                    let proxied_quic = datagram.dst.port() == 443
                        && route
                            .as_ref()
                            .is_some_and(|r| r.outbound != "direct");
                    if is_fake_ip || proxied_quic {
                        // Windows 数据面当前未做代理侧 UDP/QUIC 转发：对发往 fake-IP 或
                        // 命中代理线路的 UDP:443 (QUIC) 立即回 ICMP Port Unreachable，
                        // 让 Chrome/Edge 在 <1ms 内回退到 TCP/HTTP2 走代理，不再白等 30s 超时。
                        if let Some(icmp) = build_icmp_port_unreachable(&packet) {
                            let _ = tun.write_packet(&icmp);
                        }
                        continue;
                    }
                    let transport = Arc::clone(&transport);
                    let replies = reply_tx.clone();
                    tokio::spawn(async move {
                        let mut udp = UdpRelay::new(transport);
                        if udp.outbound(&datagram, now).await.is_ok() {
                            let key = znet_stack::UdpKey::new(datagram.src, datagram.dst);
                            if let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_secs(3), udp.inbound(key, now)).await {
                                let _ = replies.send(reply).await;
                            }
                        }
                    });
                } else if is_tcp(&packet) {
                    for reply in tcp.on_packet(packet, now).await.map_err(|e| e.to_string())? {
                        tun.write_packet(&reply).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
    }
}

/// 构造 IPv4 ICMP Destination Unreachable (Type 3, Code 3: Port Unreachable)。
///
/// Chrome/Edge 收到后会在 <1ms 内中止 QUIC (UDP:443) 并回退到 TCP/HTTP2。
fn build_icmp_port_unreachable(original: &[u8]) -> Option<Vec<u8>> {
    if original.len() < 20 || (original[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((original[0] & 0x0f) as usize) * 4;
    if ihl < 20 || original.len() < ihl {
        return None;
    }
    let quoted_len = original.len().min(ihl + 8);
    let icmp_len = 8 + quoted_len;
    let total_len = 20 + icmp_len;
    let mut out = vec![0u8; total_len];
    // IPv4 header: src = original dst, dst = original src, protocol = ICMP(1)
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&original[16..20]);
    out[16..20].copy_from_slice(&original[12..16]);
    let ip_cksum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    // ICMP header: Type 3 (Dest Unreachable), Code 3 (Port Unreachable)
    out[20] = 3;
    out[21] = 3;
    out[28..28 + quoted_len].copy_from_slice(&original[..quoted_len]);
    let icmp_cksum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
