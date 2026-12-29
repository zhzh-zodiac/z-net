//! 线路配置、直连解析和 TCP 协议拨号。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use znet_core::{Endpoint, NetError, NetResult, Outbound, ServerAddr, Target};
use znet_proxy::anytls::AnyTlsClient;
use znet_proxy::hysteria2::Hysteria2Client;
use znet_proxy::ss::SsClient;
use znet_proxy::trojan::TrojanClient;
use znet_proxy::vless::VlessClient;
use znet_proxy::vmess::VmessClient;
use znet_proxy::{Auth, HttpConnectClient, ProxyAuth, Socks5Client};
use znet_transport::{BoxStreamConn, HostResolver, Transport};

use crate::dns_resolver::{build_proxy_dns_upstreams, DirectDnsResolver, DEFAULT_TIMEOUT};

type DirectPath = (
    Arc<dyn Transport>,
    Option<Arc<dyn HostResolver>>,
    Option<crate::desktop_links::Path>,
);

/// 单条线路的拨号方式。
#[derive(Clone)]
pub enum Line {
    Interface {
        links: Arc<crate::desktop_links::Links>,
        id: String,
    },
    /// Direct virtual-socket connection to an overlay address.
    OverlayDirect { transport: Arc<dyn Transport> },
    /// 直连（物理网卡 / 回环）。
    Direct {
        transport: Arc<dyn Transport>,
        /// 共享物理 DNS 解析器；为空表示不支持域名拨号。
        resolver: Option<Arc<dyn HostResolver>>,
    },
    /// SOCKS5 出口（本机 `docker-atrust`、对端共享端口）。
    Socks5 {
        udp: bool,
        transport: Arc<dyn Transport>,
        proxy: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        auth: Auth,
    },
    /// HTTP CONNECT 出口（旁路由 OpenClash / mihomo）。
    Http {
        transport: Arc<dyn Transport>,
        proxy: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        auth: Option<ProxyAuth>,
        tls: bool,
    },
    /// AnyTLS 出口（TCP + UoT UDP），首期主用协议。
    AnyTls {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        sni: Option<String>,
        password: String,
        skip_cert_verify: bool,
        alpn: Vec<String>,
        udp: bool,
    },
    /// Shadowsocks AEAD 出口。
    Shadowsocks {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        cipher: String,
        password: String,
        udp: bool,
    },
    /// Trojan 出口（TLS + 可选 WebSocket）。
    Trojan {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        alpn: Vec<String>,
        ws_path: Option<String>,
        ws_host: Option<String>,
        udp: bool,
    },
    /// VMess 出口（AEAD，alterId = 0）。
    Vmess {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        uuid: String,
        security: String,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        ws_path: Option<String>,
        ws_host: Option<String>,
        udp: bool,
    },
    /// VLESS 出口（支持 TLS / WebSocket / `xtls-rprx-vision`）。
    Vless {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        uuid: String,
        flow: Option<String>,
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        alpn: Vec<String>,
        ws_path: Option<String>,
        ws_host: Option<String>,
        udp: bool,
    },
    /// Hysteria 2 出口（QUIC）。
    Hysteria2 {
        transport: Arc<dyn Transport>,
        server: ServerAddr,
        resolver: Option<Arc<dyn HostResolver>>,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        obfs: Option<String>,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
    },
}

pub(crate) type DirectFilter = fn(IpAddr) -> NetResult<()>;

/// TCP 和 UDP 共用解析与校验逻辑，拨号时直接使用已校验的地址。
pub(super) async fn resolve_direct(
    target: &Target,
    resolver: Option<&dyn HostResolver>,
    filter: Option<DirectFilter>,
) -> NetResult<SocketAddr> {
    let addresses = direct_addresses(target, resolver, filter, None).await?;
    Ok(addresses[0])
}

async fn direct_addresses(
    target: &Target,
    resolver: Option<&dyn HostResolver>,
    filter: Option<DirectFilter>,
    diagnostics: Option<(&DirectDiagnostics, &str)>,
) -> NetResult<Vec<SocketAddr>> {
    let addresses = match target {
        Target::Ip(addr) => vec![*addr],
        Target::Domain { host, port } => {
            if let (Some(check), Ok(ip)) = (filter, host.parse()) {
                check(ip)?;
            }
            let resolver = resolver.ok_or_else(|| {
                NetError::Unsupported(format!(
                    "direct line cannot dial domain {host}:{port} without resolution"
                ))
            })?;
            let started = tokio::time::Instant::now();
            let resolved = resolver.resolve_all(host).await;
            if let Some((diag, line)) = diagnostics {
                use crate::diagnostics::{DnsResult, Observation};
                let result = match &resolved {
                    Ok(ips) if !ips.is_empty() => DnsResult::Resolved,
                    Err(e) if crate::dns_resolver::is_negative(e) => DnsResult::Negative,
                    Err(e) if e.is_timeout() => DnsResult::TimedOut,
                    _ => DnsResult::OtherError,
                };
                diag.observer.record(Observation::DirectDns {
                    scope: diag.physical.clone(),
                    line: Arc::from(line),
                    result,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }
            resolved?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect()
        }
    };
    if addresses.is_empty() {
        return Err(NetError::Dns("empty DNS answer".into()));
    }
    if let Some(check) = filter {
        for addr in &addresses {
            check(addr.ip())?;
        }
    }
    Ok(addresses)
}

pub(super) struct DirectDiagnostics {
    pub(super) observer: crate::diagnostics::Observer,
    pub(super) physical: Arc<str>,
    pub(super) deadline: tokio::time::Instant,
}

async fn dial_direct(
    transport: &dyn Transport,
    addresses: Vec<SocketAddr>,
    resolver: Option<&dyn HostResolver>,
    generation: u64,
    diagnostics: Option<(&DirectDiagnostics, &str)>,
) -> NetResult<BoxStreamConn> {
    use tokio::time::{timeout_at, Instant};
    let deadline = diagnostics
        .map(|(d, _)| d.deadline)
        .unwrap_or_else(|| Instant::now() + std::time::Duration::from_secs(10));
    let mut candidates = addresses.into_iter();
    let (addr, outcome) = loop {
        let addr = candidates.next().expect("validated address set");
        if resolver.is_some_and(|r| r.generation() != generation) {
            return Err(NetError::Dns(
                "network changed before direct TCP dial".into(),
            ));
        }
        // Reserve time for every remaining candidate within the same overall
        // deadline. Do not retry the rule table or another logical line.
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let budget = if candidates.len() == 0 {
            remaining
        } else {
            (remaining / (candidates.len() as u32 + 1)).min(std::time::Duration::from_secs(2))
        };
        let dial = transport.dial(Endpoint::direct(addr));
        let result = match timeout_at(now + budget, dial).await {
            Ok(result) => result,
            Err(_) => Err(NetError::Timeout(
                "Direct TCP dial deadline exceeded".into(),
            )),
        };
        if result.is_ok() || candidates.len() == 0 || Instant::now() >= deadline {
            break (addr, result);
        }
    };
    // The interface may have been replaced while the kernel was connecting.
    // Do not publish a stream opened with a retired address set.
    if resolver.is_some_and(|r| r.generation() != generation) {
        return Err(NetError::Dns(
            "network changed during direct TCP dial".into(),
        ));
    }
    let Some((diagnostics, line)) = diagnostics else {
        return outcome;
    };
    use crate::diagnostics::{DirectResult, Observation};
    let result = match &outcome {
        Ok(_) => DirectResult::Connected,
        Err(error)
            if error.is_timeout()
                || matches!(error, NetError::Io(error) if error.kind() == io::ErrorKind::TimedOut) =>
        {
            DirectResult::TimedOut
        }
        Err(_) => DirectResult::OtherError,
    };
    diagnostics.observer.record(Observation::DirectDial {
        scope: diagnostics.physical.clone(),
        line: Arc::from(line),
        target: addr.ip(),
        result,
    });
    outcome
}

impl Line {
    pub fn overlay_direct(transport: Arc<dyn Transport>) -> Self {
        Self::OverlayDirect { transport }
    }
    /// 直连线路（不解析域名）。
    pub fn direct(transport: Arc<dyn Transport>) -> Self {
        Line::Direct {
            transport,
            resolver: None,
        }
    }

    pub fn direct_with_dns(transport: Arc<dyn Transport>, upstream: SocketAddr) -> Self {
        Self::direct_with_dns_list(transport, vec![upstream])
    }

    pub fn direct_with_dns_list(transport: Arc<dyn Transport>, upstreams: Vec<SocketAddr>) -> Self {
        let resolver = (!upstreams.is_empty()).then(|| {
            Arc::new(DirectDnsResolver::new(
                Arc::clone(&transport),
                upstreams,
                DEFAULT_TIMEOUT,
            )) as Arc<dyn HostResolver>
        });
        Line::Direct {
            transport,
            resolver,
        }
    }

    /// SOCKS5 线路。
    pub fn socks5(transport: Arc<dyn Transport>, proxy: impl Into<ServerAddr>) -> Self {
        Line::Socks5 {
            udp: true,
            transport,
            proxy: proxy.into(),
            resolver: None,
            auth: Auth::None,
        }
    }

    /// 带认证的 SOCKS5 线路。
    pub fn socks5_with_auth(
        transport: Arc<dyn Transport>,
        proxy: impl Into<ServerAddr>,
        auth: Auth,
    ) -> Self {
        Line::Socks5 {
            udp: true,
            transport,
            proxy: proxy.into(),
            resolver: None,
            auth,
        }
    }

    /// HTTP CONNECT 线路。
    pub fn http(transport: Arc<dyn Transport>, proxy: impl Into<ServerAddr>) -> Self {
        Line::Http {
            transport,
            proxy: proxy.into(),
            resolver: None,
            auth: None,
            tls: false,
        }
    }

    /// AnyTLS 线路。
    pub fn anytls(
        transport: Arc<dyn Transport>,
        server: impl Into<ServerAddr>,
        password: impl Into<String>,
    ) -> Self {
        Line::AnyTls {
            transport,
            server: server.into(),
            resolver: None,
            sni: None,
            password: password.into(),
            skip_cert_verify: false,
            alpn: Vec::new(),
            udp: true,
        }
    }

    /// 从 `znet-core` 的线路配置装配拨号方式。
    ///
    /// 覆盖网端点已经编码在 `Endpoint::Overlay` 里，具体走哪个 `Transport`
    /// 由调用方注入（`OsTransport` / `OverlayTransport`），本层不再判断。
    pub fn from_outbound(transport: Arc<dyn Transport>, outbound: &Outbound) -> NetResult<Self> {
        Self::from_outbound_with_dns(
            transport,
            outbound,
            vec![SocketAddr::from(([223, 5, 5, 5], 53))],
        )
    }

    /// 与 [`Line::from_outbound`] 相同，但直连线路使用指定的 DNS 上游列表。
    pub fn from_outbound_with_dns(
        transport: Arc<dyn Transport>,
        outbound: &Outbound,
        direct_dns: Vec<SocketAddr>,
    ) -> NetResult<Self> {
        let direct_resolver = (!direct_dns.is_empty()).then(|| {
            Arc::new(DirectDnsResolver::new(
                Arc::clone(&transport),
                direct_dns,
                DEFAULT_TIMEOUT,
            )) as Arc<dyn HostResolver>
        });
        let proxy_resolver = Arc::new(DirectDnsResolver::new(
            Arc::clone(&transport),
            build_proxy_dns_upstreams(&[], &[]),
            DEFAULT_TIMEOUT,
        ));
        Self::from_outbound_with_resolvers(transport, outbound, direct_resolver, proxy_resolver)
    }

    pub fn from_outbound_with_resolvers(
        transport: Arc<dyn Transport>,
        outbound: &Outbound,
        direct_resolver: Option<Arc<dyn HostResolver>>,
        resolver: Arc<dyn HostResolver>,
    ) -> NetResult<Self> {
        Ok(match outbound {
            Outbound::Direct(_) => Line::Direct {
                transport,
                resolver: direct_resolver,
            },
            Outbound::Socks5(o) => Line::Socks5 {
                udp: o.udp_associate,
                transport,
                proxy: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                auth: credentials(&o.username, &o.password),
            },
            Outbound::Http(o) => Line::Http {
                transport,
                proxy: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                auth: optional_auth(&o.username, &o.password),
                tls: o.tls,
            },
            Outbound::AnyTls(o) => Line::AnyTls {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                sni: o.sni.clone(),
                password: o.password.clone(),
                skip_cert_verify: o.skip_cert_verify,
                alpn: o.alpn.clone(),
                udp: o.udp,
            },
            Outbound::Shadowsocks(o) => Line::Shadowsocks {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                cipher: o.cipher.clone(),
                password: o.password.clone(),
                udp: o.udp,
            },
            Outbound::Trojan(o) => Line::Trojan {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                password: o.password.clone(),
                sni: o.sni.clone(),
                skip_cert_verify: o.skip_cert_verify,
                alpn: o.alpn.clone(),
                ws_path: o.ws_path.clone(),
                ws_host: o.ws_host.clone(),
                udp: o.udp,
            },
            Outbound::Vmess(o) => Line::Vmess {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                uuid: o.uuid.clone(),
                security: o.security.clone(),
                tls: o.tls,
                sni: o.sni.clone(),
                skip_cert_verify: o.skip_cert_verify,
                ws_path: o.ws_path.clone(),
                ws_host: o.ws_host.clone(),
                udp: o.udp,
            },
            Outbound::Vless(o) => Line::Vless {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                uuid: o.uuid.clone(),
                flow: o.flow.clone(),
                tls: o.tls,
                sni: o.sni.clone(),
                skip_cert_verify: o.skip_cert_verify,
                alpn: o.alpn.clone(),
                ws_path: o.ws_path.clone(),
                ws_host: o.ws_host.clone(),
                udp: o.udp,
            },
            Outbound::Hysteria2(o) => Line::Hysteria2 {
                transport,
                server: o.server.clone(),
                resolver: Some(Arc::clone(&resolver)),
                password: o.password.clone(),
                sni: o.sni.clone(),
                skip_cert_verify: o.skip_cert_verify,
                obfs: o.obfs.clone(),
                obfs_password: o.obfs_password.clone(),
                up_mbps: o.up_mbps,
                down_mbps: o.down_mbps,
            },
            Outbound::PeerExit(o) => Line::Socks5 {
                udp: true,
                transport,
                proxy: Endpoint::overlay(o.peer, o.port).into(),
                resolver: Some(resolver),
                auth: credentials(&o.username, &o.password),
            },
        })
    }

    /// 线路类型标签（`conns` / 日志）。
    pub fn kind(&self) -> &'static str {
        match self {
            Line::OverlayDirect { .. } => "overlay-direct",
            Line::Direct { .. } | Line::Interface { .. } => "direct",
            Line::Socks5 { .. } => "socks5",
            Line::Http { .. } => "http",
            Line::AnyTls { .. } => "anytls",
            Line::Shadowsocks { .. } => "ss",
            Line::Trojan { .. } => "trojan",
            Line::Vmess { .. } => "vmess",
            Line::Vless { .. } => "vless",
            Line::Hysteria2 { .. } => "hysteria2",
        }
    }

    /// 这条线路是否把域名透传给远端解析。
    pub fn passes_domain(&self) -> bool {
        !matches!(self, Line::Direct { .. } | Line::Interface { .. })
    }

    pub(super) fn direct_path(&self, target: &Target) -> NetResult<DirectPath> {
        match self {
            Line::Direct {
                transport,
                resolver,
            } => Ok((transport.clone(), resolver.clone(), None)),
            Line::Interface { links, id } => {
                let path = links.get(id)?;
                match target {
                    Target::Ip(addr) => path.check(addr.ip())?,
                    Target::Domain { .. } => {
                        path.dns()?;
                    }
                }
                Ok((
                    path.transport.clone(),
                    Some(path.resolver.clone()),
                    Some(path),
                ))
            }
            _ => Err(NetError::Unsupported("not a direct line".into())),
        }
    }

    /// 建立一条到 `target` 的连接。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        self.connect_observed(target, None, None).await
    }

    pub(super) async fn connect_observed(
        &self,
        target: &Target,
        diagnostics: Option<(&DirectDiagnostics, &str)>,
        filter: Option<DirectFilter>,
    ) -> NetResult<BoxStreamConn> {
        match self {
            Line::OverlayDirect { transport } => match target {
                Target::Ip(addr) => {
                    transport
                        .dial(Endpoint::overlay(addr.ip(), addr.port()))
                        .await
                }
                Target::Domain { .. } => Err(NetError::Unsupported(
                    "overlay direct requires an IP".into(),
                )),
            },
            Line::Direct { .. } | Line::Interface { .. } => {
                let (transport, resolver, path) = self.direct_path(target)?;
                let strict_diag =
                    diagnostics
                        .zip(path.as_ref())
                        .map(|((d, _), p)| DirectDiagnostics {
                            observer: d.observer.clone(),
                            physical: p.interface.label.clone().into(),
                            deadline: d.deadline,
                        });
                let diagnostics =
                    diagnostics.map(|(d, line)| (strict_diag.as_ref().unwrap_or(d), line));
                let resolver = resolver.as_deref();
                let generation = resolver.map_or(0, HostResolver::generation);
                let addresses = direct_addresses(target, resolver, filter, diagnostics).await?;
                if let Some(p) = path {
                    for addr in &addresses {
                        p.check(addr.ip())?;
                    }
                }
                dial_direct(
                    transport.as_ref(),
                    addresses,
                    resolver,
                    generation,
                    diagnostics,
                )
                .await
            }
            Line::Socks5 {
                udp: _,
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
                client.connect(target).await
            }
            Line::Http {
                transport,
                proxy,
                resolver,
                auth,
                tls,
            } => {
                let mut client =
                    HttpConnectClient::new(Arc::clone(transport), proxy.clone(), auth.clone())
                        .with_tls(*tls);
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                client.connect(target).await
            }
            Line::AnyTls {
                transport,
                server,
                resolver,
                sni,
                password,
                skip_cert_verify,
                alpn,
                udp: _,
            } => {
                let mut client =
                    AnyTlsClient::new(Arc::clone(transport), server.clone(), password.clone());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                client
                    .with_alpn(alpn.clone())
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect(target)
                    .await
            }
            Line::Shadowsocks {
                transport,
                server,
                resolver,
                cipher,
                password,
                udp: _,
            } => {
                let mut client = SsClient::new(
                    Arc::clone(transport),
                    server.clone(),
                    cipher,
                    password.clone(),
                )?;
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                client.connect(target).await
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
                udp: _,
            } => {
                let mut client =
                    TrojanClient::new(Arc::clone(transport), server.clone(), password.clone());
                if let Some(resolver) = resolver {
                    client = client.with_resolver(Arc::clone(resolver));
                }
                if let Some(sni) = sni {
                    client = client.with_sni(sni.clone());
                }
                if let (Some(path), host) = (ws_path, ws_host.clone().unwrap_or_default()) {
                    client = client.with_ws(path.clone(), host);
                }
                client
                    .with_alpn(alpn.clone())
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect(target)
                    .await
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
                udp: _,
            } => {
                let mut client =
                    VmessClient::new(Arc::clone(transport), server.clone(), uuid, security)?;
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
                client
                    .with_skip_cert_verify(*skip_cert_verify)
                    .connect(target)
                    .await
            }
            Line::Vless {
                transport,
                server,
                resolver,
                uuid,
                flow,
                tls,
                sni,
                skip_cert_verify,
                alpn,
                ws_path,
                ws_host,
                udp: _,
            } => {
                let mut client = VlessClient::new(Arc::clone(transport), server.clone(), uuid);
                client = client
                    .with_tls(*tls)
                    .with_skip_cert_verify(*skip_cert_verify)
                    .with_alpn(alpn.iter().cloned());
                if let Some(flow) = flow {
                    client = client.with_flow(flow.clone());
                }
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
                client.connect(target).await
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
                client.connect(target).await
            }
        }
    }
}

fn credentials(username: &Option<String>, password: &Option<String>) -> Auth {
    match (username, password) {
        (Some(username), Some(password)) => Auth::UsernamePassword {
            username: username.clone(),
            password: password.clone(),
        },
        _ => Auth::None,
    }
}

fn optional_auth(username: &Option<String>, password: &Option<String>) -> Option<ProxyAuth> {
    match (username, password) {
        (Some(username), Some(password)) => Some(ProxyAuth::new(username, password)),
        _ => None,
    }
}
