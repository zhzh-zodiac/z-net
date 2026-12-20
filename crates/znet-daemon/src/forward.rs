//! 数据面接线：把 Wave 1 的 `znet-stack` 与 `znet-proxy` 真正接到 daemon 上。
//!
//! Wave 1 的 daemon 只做到「读帧 -> 判定 -> 投递」的编排骨架（`dataplane`），
//! 本模块补上判定之后的两条真实数据通路：
//!
//! ```text
//! TCP: TUN 报文 -> TcpTerminator（四元组终结）-> LineRouter（线路）-> 上游 -> 回写 terminator
//! UDP: TUN 报文 -> parse_udp -> UdpNat（会话表 -> Transport）-> 回写完整 IP 包
//! ```
//!
//! 三个关键设计：
//!
//! - [`LineRouter`] 把「命名线路」翻译成真实拨号：`Direct` 走 [`Transport`]，
//!   `Socks5` / `Http` 走 `znet-proxy` 的客户端（域名目标用 `ATYP=3` / CONNECT
//!   authority 透传，由上游解析）。
//! - **每条连接双向并发**：`split_conn` 拆读 / 写两半，各自一个 task，
//!   避免一个方向的大传输把另一个方向饿死。
//! - **收敛可控**：每条连接登记到 [`ConnectionRegistry`]，拿到
//!   [`Cancellation`]；场景开关 / 切出口时 registry 取消它，转发 task 立刻退出。
//!
//! 端到端测试全部跑在 `MockTransport` 上：不依赖真实网络与 EasyTier。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use smoltcp::iface::SocketHandle;
use tokio::sync::{mpsc, Semaphore, SemaphorePermit};
use znet_core::{Endpoint, NetError, NetResult, Outbound, ServerAddr, Target};
use znet_proxy::anytls::AnyTlsClient;
use znet_proxy::hysteria2::Hysteria2Client;
use znet_proxy::ss::SsClient;
use znet_proxy::trojan::TrojanClient;
use znet_proxy::urltest::UrlTest;
use znet_proxy::vless::VlessClient;
use znet_proxy::vmess::VmessClient;
use znet_proxy::{Auth, HttpConnectClient, ProxyAuth, Socks5Client};
use znet_stack::{TcpEvent, TcpTerminator, UdpDatagram, UdpKey, UdpNat};
use znet_transport::{
    BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn, Datagram, HostResolver, StreamConn,
    Transport,
};

use crate::conns::{Cancellation, ConnectionId, ConnectionRecord, ConnectionRegistry};

use crate::dns_resolver::{build_proxy_dns_upstreams, DirectDnsResolver, DEFAULT_TIMEOUT};
#[cfg(test)]
use crate::dns_resolver::{dns_a_answer, dns_a_query};

/// 单条线路的拨号方式。
#[derive(Clone)]
pub enum Line {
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
async fn resolve_direct(
    target: &Target,
    resolver: Option<&dyn HostResolver>,
    filter: Option<DirectFilter>,
) -> NetResult<SocketAddr> {
    let addr = match target {
        Target::Ip(addr) => *addr,
        Target::Domain { host, port } => {
            if let (Some(check), Ok(ip)) = (filter, host.parse()) {
                check(ip)?;
            }
            let resolver = resolver.ok_or_else(|| {
                NetError::Unsupported(format!(
                    "direct line cannot dial domain {host}:{port} without resolution"
                ))
            })?;
            SocketAddr::new(resolver.resolve(host).await?, *port)
        }
    };
    if let Some(check) = filter {
        check(addr.ip())?;
    }
    Ok(addr)
}

struct DirectDiagnostics {
    observer: crate::diagnostics::Observer,
    physical: Arc<str>,
    deadline: tokio::time::Instant,
}

async fn dial_direct(
    transport: &dyn Transport,
    addr: SocketAddr,
    diagnostics: Option<(&DirectDiagnostics, &str)>,
) -> NetResult<BoxStreamConn> {
    let dial = transport.dial(Endpoint::direct(addr));
    let Some((diagnostics, line)) = diagnostics else {
        return dial.await;
    };
    let outcome = match tokio::time::timeout_at(diagnostics.deadline, dial).await {
        Ok(outcome) => outcome,
        Err(_) => Err(NetError::Timeout(
            "Direct TCP dial deadline exceeded".into(),
        )),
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
            Line::Direct { .. } => "direct",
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
        !matches!(self, Line::Direct { .. })
    }

    /// 建立一条到 `target` 的连接。
    pub async fn connect(&self, target: &Target) -> NetResult<BoxStreamConn> {
        self.connect_observed(target, None, None).await
    }

    async fn connect_observed(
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
            Line::Direct {
                transport,
                resolver,
            } => {
                let addr = resolve_direct(target, resolver.as_deref(), filter).await?;
                dial_direct(transport.as_ref(), addr, diagnostics).await
            }
            Line::Socks5 {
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

    /// 建立一条 UDP 出站通道（UoT / SOCKS5 UDP ASSOCIATE / 直连）。
    ///
    /// `remote` 是 NAT 会话固定下来的真实目标；HTTP CONNECT 没有 UDP 语义，
    /// 明确报 [`NetError::Unsupported`]，不静默丢弃。
    pub async fn connect_udp(&self, remote: SocketAddr) -> NetResult<BoxDatagram> {
        self.connect_udp_target(&Target::Ip(remote), remote).await
    }

    pub fn supports_udp(&self) -> bool {
        match self {
            Line::Direct { .. } | Line::OverlayDirect { .. } | Line::Socks5 { .. } => true,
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
            Line::Direct {
                transport,
                resolver,
            } => {
                let resolved = resolve_direct(target, resolver.as_deref(), filter).await?;
                let local = if resolved.is_ipv4() {
                    SocketAddr::from(([0; 4], 0))
                } else {
                    SocketAddr::from(([0; 8], 0))
                };
                let inner = transport.bind_udp(Endpoint::direct(local)).await?;
                Ok(Box::new(FixedRemoteDatagram {
                    inner,
                    remote: Endpoint::direct(resolved),
                    logical_dest,
                }))
            }
            Line::Socks5 {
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

/// 一个 `URLTest` 节点组：组名可被规则直接引用，拨号时选当前最快节点。
#[derive(Clone)]
pub struct UrlTestLine {
    /// 参与测速的线路名（与 `LineRouter::lines` 中的 key 对应）。
    pub nodes: Vec<String>,
    /// 缓存 + 探测结果；`run_once` 由 runtime 定时触发。
    pub test: Arc<UrlTest>,
}

#[derive(Clone)]
struct SelectLine {
    nodes: Vec<String>,
    selected: Arc<RwLock<String>>,
}

/// The UDP route selected for a new logical flow.
pub enum UdpDialPlan {
    Direct {
        requested_name: String,
        transport: Arc<dyn Transport>,
    },
    Routed {
        requested_name: String,
    },
}

/// 命名线路表（含 `URLTest` 节点组）。
#[derive(Default, Clone)]
pub struct LineRouter {
    lines: HashMap<String, Line>,
    urltest: HashMap<String, UrlTestLine>,
    select: HashMap<String, SelectLine>,
    default: Option<String>,
}

impl std::fmt::Debug for LineRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineRouter")
            .field("lines", &self.names())
            .field("urltest", &self.urltest.keys().collect::<Vec<_>>())
            .field("default", &self.default)
            .finish()
    }
}

impl LineRouter {
    /// 空表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条线路；同名覆盖（配置热更新语义）。
    pub fn insert(&mut self, name: impl Into<String>, line: Line) -> &mut Self {
        self.lines.insert(name.into(), line);
        self
    }

    /// 登记一个 `URLTest` 节点组。
    pub fn insert_urltest(
        &mut self,
        name: impl Into<String>,
        nodes: Vec<String>,
        test: Arc<UrlTest>,
    ) -> &mut Self {
        self.urltest
            .insert(name.into(), UrlTestLine { nodes, test });
        self
    }

    pub fn insert_select(
        &mut self,
        name: impl Into<String>,
        nodes: Vec<String>,
        selected: impl Into<String>,
    ) -> &mut Self {
        self.select.insert(
            name.into(),
            SelectLine {
                nodes,
                selected: Arc::new(RwLock::new(selected.into())),
            },
        );
        self
    }

    pub fn select_member(&self, group: &str, node: &str) -> NetResult<()> {
        let group = self
            .select
            .get(group)
            .ok_or_else(|| NetError::Config(format!("unknown select group {group:?}")))?;
        if !group.nodes.iter().any(|member| member == node) || !self.lines.contains_key(node) {
            return Err(NetError::Config(format!("unknown select member {node:?}")));
        }
        *group.selected.write().expect("select lock poisoned") = node.to_owned();
        Ok(())
    }

    /// 设置默认线路名。
    pub fn set_default(&mut self, name: impl Into<String>) {
        self.default = Some(name.into());
    }

    /// 已登记的线路名（含 `URLTest` 组，排序后便于断言与展示）。
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.lines.keys().cloned().collect();
        names.extend(self.urltest.keys().cloned());
        names.extend(self.select.keys().cloned());
        names.sort();
        names
    }

    pub fn len(&self) -> usize {
        self.lines.len() + self.urltest.len() + self.select.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.urltest.is_empty() && self.select.is_empty()
    }

    /// 线路 / 组是否存在。
    pub fn contains(&self, name: &str) -> bool {
        self.lines.contains_key(name)
            || self.urltest.contains_key(name)
            || self.select.contains_key(name)
    }

    /// 线路类型（用于把命中线路写进连接记录）。
    pub fn kind_of(&self, name: &str) -> Option<&'static str> {
        self.lines
            .get(name)
            .map(Line::kind)
            .or_else(|| self.urltest.contains_key(name).then_some("urltest"))
            .or_else(|| self.select.contains_key(name).then_some("select"))
    }

    /// `URLTest` 组快照（诊断 / 控制面）。
    pub fn urltest(&self, name: &str) -> Option<&UrlTestLine> {
        self.urltest.get(name)
    }

    /// 把名字解析成**真实可拨号的线路名**。
    ///
    /// - 普通线路：原样返回；
    /// - `URLTest` 组：取缓存里最快且仍可用的节点；全部失败时退回组内第一条
    ///   已登记线路（保证「测速全挂」不会直接断网）。
    pub fn resolve_node(&self, name: &str) -> Option<String> {
        if self.lines.contains_key(name) {
            return Some(name.to_owned());
        }
        if let Some(group) = self.select.get(name) {
            let selected = group.selected.read().expect("select lock poisoned");
            if group.nodes.contains(&selected) && self.lines.contains_key(&*selected) {
                return Some(selected.clone());
            }
            return group
                .nodes
                .iter()
                .find(|node| self.lines.contains_key(*node))
                .cloned();
        }
        let group = self.urltest.get(name)?;
        if let Some(fastest) = group.test.fastest() {
            if group.nodes.iter().any(|node| node == &fastest) && self.lines.contains_key(&fastest)
            {
                return Some(fastest);
            }
        }
        group
            .nodes
            .iter()
            .find(|node| self.lines.contains_key(*node))
            .cloned()
    }

    /// `URLTest` 组的拨号候选顺序：首选节点在前，其余成员依次跟上。
    ///
    /// 首选 = 缓存里的最快可用节点，没有测速结果时退回组内第一条。全部候选
    /// 都失败时调用方保留最后一次错误，避免「测速全挂就彻底断网」。
    fn urltest_candidates(&self, group: &UrlTestLine) -> Vec<String> {
        let mut candidates: Vec<String> = Vec::new();
        let registered = |node: &String| self.lines.contains_key(node);

        if let Some(fastest) = group.test.fastest() {
            if group.nodes.contains(&fastest) && registered(&fastest) {
                candidates.push(fastest);
            }
        }
        for node in &group.nodes {
            if !registered(node) || candidates.contains(node) {
                continue;
            }
            candidates.push(node.clone());
        }
        candidates
    }

    pub fn requested_name(&self, name: Option<&str>) -> NetResult<String> {
        match name {
            Some(name) => Ok(name.to_owned()),
            None => self
                .default
                .clone()
                .or_else(|| self.names().into_iter().next())
                .ok_or_else(|| NetError::Config("no line registered".into())),
        }
    }

    pub async fn dial_before(
        &self,
        name: Option<&str>,
        target: &Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<(String, BoxStreamConn)> {
        tokio::time::timeout_at(deadline, self.dial(name, target))
            .await?
            .map_err(io::Error::other)
    }

    /// 按名字或默认线路拨号，返回 `(逻辑线路名, 连接)`。
    ///
    /// 未知线路名直接报错：静默回落到默认出口会把「规则指向了不存在的线路」
    /// 这类配置错误藏起来。`URLTest` 组返回**组名**作为逻辑线路名，
    /// 实际节点只是本次拨号的选择，不改变规则归属。
    pub async fn dial(
        &self,
        name: Option<&str>,
        target: &Target,
    ) -> NetResult<(String, BoxStreamConn)> {
        self.dial_observed(name, target, None).await
    }

    async fn dial_observed(
        &self,
        name: Option<&str>,
        target: &Target,
        diagnostics: Option<&DirectDiagnostics>,
    ) -> NetResult<(String, BoxStreamConn)> {
        self.dial_filtered(name, target, diagnostics, None).await
    }

    pub(crate) async fn dial_shared(
        &self,
        name: &str,
        target: &Target,
        filter: DirectFilter,
    ) -> NetResult<(String, BoxStreamConn)> {
        self.dial_filtered(Some(name), target, None, Some(filter))
            .await
    }

    async fn dial_filtered(
        &self,
        name: Option<&str>,
        target: &Target,
        diagnostics: Option<&DirectDiagnostics>,
        filter: Option<DirectFilter>,
    ) -> NetResult<(String, BoxStreamConn)> {
        let requested = self.requested_name(name)?;
        if let Some(line) = self.lines.get(&requested) {
            let conn = line
                .connect_observed(
                    target,
                    diagnostics.map(|context| (context, requested.as_str())),
                    filter,
                )
                .await?;
            return Ok((requested, conn));
        }
        if let Some(group) = self.urltest.get(&requested) {
            let candidates = self.urltest_candidates(group);
            if candidates.is_empty() {
                return Err(NetError::Config(format!(
                    "urltest group {requested:?} has no registered member; available: {:?}",
                    self.names()
                )));
            }
            // 首选节点建连失败时换下一个成员，并回报测速组，避免继续把
            // 流量往已经挂掉的节点上送（最多 3 次尝试）。
            let mut last_error = None;
            for node in candidates.iter().take(3) {
                let Some(line) = self.lines.get(node) else {
                    continue;
                };
                match line
                    .connect_observed(
                        target,
                        diagnostics.map(|context| (context, node.as_str())),
                        filter,
                    )
                    .await
                {
                    Ok(conn) => return Ok((requested, conn)),
                    Err(err) => {
                        group.test.report_failure(node);
                        last_error = Some(err);
                    }
                }
            }
            return Err(last_error.unwrap_or_else(|| {
                NetError::Config(format!(
                    "urltest group {requested:?} could not dial any member"
                ))
            }));
        }
        let node = self.resolve_node(&requested).ok_or_else(|| {
            NetError::Config(format!(
                "unknown or empty urltest group {requested:?}; available: {:?}",
                self.names()
            ))
        })?;
        let line = self.lines.get(&node).ok_or_else(|| {
            NetError::Config(format!("urltest node {node:?} is not a registered line"))
        })?;
        let conn = line
            .connect_observed(
                target,
                diagnostics.map(|context| (context, node.as_str())),
                filter,
            )
            .await?;
        Ok((requested, conn))
    }

    /// UDP 版本：`URLTest` 组同样选当前最快节点，AnyTLS 走 UoT。
    pub async fn dial_udp(
        &self,
        name: Option<&str>,
        remote: SocketAddr,
    ) -> NetResult<(String, BoxDatagram)> {
        let (name, line) = self.udp_line(name)?;
        Ok((name, line.connect_udp(remote).await?))
    }

    pub fn supports_udp(&self, name: Option<&str>) -> bool {
        self.udp_line(name)
            .is_ok_and(|(_, line)| line.supports_udp())
    }

    pub fn plan_udp_dial(&self, name: Option<&str>) -> NetResult<UdpDialPlan> {
        self.plan_udp_dial_with_line(name).map(|(plan, _)| plan)
    }

    /// Also return the selected line so routed callers can dial without reselecting a group.
    pub fn plan_udp_dial_with_line(&self, name: Option<&str>) -> NetResult<(UdpDialPlan, &Line)> {
        let (requested_name, line) = self.udp_line(name)?;
        let plan = match line {
            Line::Direct { transport, .. } => UdpDialPlan::Direct {
                requested_name,
                transport: Arc::clone(transport),
            },
            _ => UdpDialPlan::Routed { requested_name },
        };
        Ok((plan, line))
    }

    pub async fn dial_udp_target(
        &self,
        name: Option<&str>,
        target: &Target,
        logical_dest: SocketAddr,
    ) -> NetResult<(String, BoxDatagram)> {
        let (name, line) = self.udp_line(name)?;
        Ok((name, line.connect_udp_target(target, logical_dest).await?))
    }

    pub(crate) fn udp_line(&self, name: Option<&str>) -> NetResult<(String, &Line)> {
        let requested = self.requested_name(name)?;
        let node = self.resolve_node(&requested).ok_or_else(|| {
            NetError::Config(format!(
                "unknown or empty urltest group {requested:?}; available: {:?}",
                self.names()
            ))
        })?;
        let line = self.lines.get(&node).ok_or_else(|| {
            NetError::Config(format!("urltest node {node:?} is not a registered line"))
        })?;
        Ok((requested, line))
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

    pub fn metric_handle(&self) -> Option<crate::metrics::MetricHandle> {
        self.registry.metric_handle(self.id)
    }

    pub fn remove(&self) {
        self.registry.remove(self.id);
    }
}

/// TCP 数据面计数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TcpRelayStats {
    /// 成功建立（经线路拨号成功）的连接数。
    pub established: u64,
    pub closed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// 拨号失败被直接断开的连接数。
    pub dial_failures: u64,
    pub dropped_syn_pending_limit: u64,
    pub dropped_syn_conn_limit: u64,
}

const TCP_QUEUE: usize = 32;
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(120);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(200);
static TCP_BYTES: Semaphore = Semaphore::const_new(64 * 1024 * 1024);

#[derive(Debug)]
struct Chunk {
    data: Vec<u8>,
    // Includes partial writes and the chunk in write_all.
    _budget: SemaphorePermit<'static>,
}

#[derive(Default)]
struct WriterState {
    done: AtomicBool,
    progress: AtomicBool,
}

struct Session {
    id: ConnectionId,
    cancellation: Arc<Cancellation>,
    /// TUN -> 上游。
    upstream_tx: Option<mpsc::Sender<Chunk>>,
    client_fin: bool,
    upstream_fin: bool,
    fin_sent: bool,
    unacked: usize,
    writer: Arc<WriterState>,
    last_activity: Instant,
    /// 上游 -> TUN。
    inbound_rx: mpsc::Receiver<Chunk>,
    /// 已经取到但还没写进 smoltcp 发送窗口的下行数据：(缓冲区, 已写入字节数)。
    ///
    /// smoltcp 的发送窗口只有 64KB，`send_to` 可能只写入一部分；剩下的部分
    /// 必须留到下一次 `drain_inbound` 继续写，否则 TLS/HTTPS 流会被截断。
    pending_inbound: Option<(Chunk, usize)>,
}

impl Session {
    fn writer_done(&self) -> bool {
        self.writer.done.load(Ordering::Acquire)
    }

    fn expired(&mut self, now: Instant) -> bool {
        if !(self.client_fin || self.upstream_fin) {
            return false;
        }
        if self.writer.progress.swap(false, Ordering::Relaxed) {
            self.last_activity = now;
        }
        now.duration_since(self.last_activity) >= HALF_CLOSE_IDLE
    }
}

/// TCP 侧数据面：`TcpTerminator` + 线路拨号 + 双向转发。
pub struct TcpRelay {
    diagnostics: Option<(crate::diagnostics::Observer, Arc<str>, bool)>,
    terminator: TcpTerminator,
    router: Arc<LineRouter>,
    registry: Arc<ConnectionRegistry>,
    scene: Option<String>,
    line: Option<String>,
    /// 可选：按「反查域名 + 目标 IP + 进程」实时选场景 / 线路。
    ///
    /// 接上它之后，每条连接独立命中场景，不再受 `with_scene` 的粗粒度设置影响。
    scene_router: Option<Arc<crate::pipeline::SceneRouter>>,
    process_lookup_timeout: Duration,
    sessions: HashMap<SocketHandle, Session>,
    // TIME-WAIT frees the handle before the last upstream write necessarily completes.
    finishing: Vec<Session>,
    scan: Vec<SocketHandle>,
    reservations: std::collections::VecDeque<SemaphorePermit<'static>>,
    stats: TcpRelayStats,
    last_syn_limit_warn: Option<(Instant, znet_stack::tcp::TerminatorStats)>,
    established: Arc<AtomicU64>,
    dial_failures: Arc<AtomicU64>,
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        for session in self.sessions.values().chain(&self.finishing) {
            session.cancellation.cancel();
            self.registry.remove(session.id);
        }
    }
}

impl TcpRelay {
    /// 构造。
    pub fn new(router: Arc<LineRouter>, registry: Arc<ConnectionRegistry>) -> Self {
        Self {
            diagnostics: None,
            terminator: TcpTerminator::new(),
            router,
            registry,
            scene: None,
            line: None,
            scene_router: None,
            process_lookup_timeout: Duration::from_secs(10),
            sessions: HashMap::new(),
            finishing: Vec::new(),
            scan: Vec::new(),
            reservations: Default::default(),
            stats: TcpRelayStats::default(),
            last_syn_limit_warn: None,
            established: Arc::new(AtomicU64::new(0)),
            dial_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 接上场景路由：新连接按反查域名 / 目标 IP / 进程实时命中规则组。
    pub fn with_scene_router(mut self, router: Arc<crate::pipeline::SceneRouter>) -> Self {
        self.scene_router = Some(router);
        self
    }

    /// 原地热更新选路：只换 router 与 scene_router。
    ///
    /// `reload` 时**不能**重建整个 `TcpRelay`——那会丢掉 `TcpTerminator` 的
    /// smoltcp 状态与所有存量会话，等于把已经建立的连接全部掐断。这里只替换
    /// 选路用的两个 `Arc`，进行中的会话继续用它们建立时的 `Line` 转发。
    pub fn update_routing(
        &mut self,
        router: Arc<LineRouter>,
        scene_router: Arc<crate::pipeline::SceneRouter>,
    ) {
        self.router = router;
        self.scene_router = Some(scene_router);
    }

    /// 指定终结器占位本机地址。
    ///
    /// 默认占位地址是 `198.18.0.1`（fake-ip 池首地址）；测试里若目标恰好是
    /// 该地址会被 smoltcp 当作本机地址，需显式换成一个普通私网地址。
    pub fn with_local(mut self, local: Ipv4Addr) -> Self {
        self.terminator = TcpTerminator::with_local(local);
        self.last_syn_limit_warn = None;
        self
    }

    /// 指定所有新连接命中的场景（由规则引擎在 Wave 2 后续接入）。
    pub fn with_scene(mut self, scene: impl Into<String>) -> Self {
        self.scene = Some(scene.into());
        self
    }

    /// 指定走哪条线路；`None` 走 router 的默认线路。
    pub fn with_line(mut self, line: impl Into<String>) -> Self {
        self.line = Some(line.into());
        self
    }

    /// 计数快照。
    pub fn stats(&self) -> TcpRelayStats {
        let drops = self.terminator.stats();
        TcpRelayStats {
            dropped_syn_pending_limit: drops.dropped_syn_pending_limit,
            dropped_syn_conn_limit: drops.dropped_syn_conn_limit,
            established: self.established.load(Ordering::Relaxed),
            dial_failures: self.dial_failures.load(Ordering::Relaxed),
            ..self.stats
        }
    }

    /// 当前活跃连接数。
    pub fn active(&self) -> usize {
        self.sessions.len() + self.finishing.len()
    }

    /// 正在握手的监听数（诊断用）。
    pub fn pending(&self) -> usize {
        self.terminator.pending_count()
    }

    /// 已建立的四元组（诊断）。
    pub fn established_tuples(&self) -> Vec<znet_stack::FourTuple> {
        self.terminator.established_tuples()
    }

    /// 一批 TUN 报文共用一次 pump。
    pub fn feed(&mut self, packet: Vec<u8>) {
        self.terminator.feed(packet);
    }

    /// 喂入一个 TUN 侧 IP 报文，返回需要写回 TUN 的报文。
    ///
    /// 一次调用内完成：喂包 -> 轮询终结器 -> 处理事件（建连 / 上行 / 关闭）
    /// -> 收下行的上游数据 -> 取出待回写报文。
    pub async fn on_packet(&mut self, packet: Vec<u8>, now_millis: i64) -> NetResult<Vec<Vec<u8>>> {
        self.terminator.feed(packet);
        self.pump(now_millis).await
    }

    /// 只推进时间（没有新报文时也需要，用来让握手 / 重传前进）。
    pub async fn pump(&mut self, now_millis: i64) -> NetResult<Vec<Vec<u8>>> {
        self.warn_syn_limits();
        let sessions = &self.sessions;
        let now = Instant::now();
        let reservations = &mut self.reservations;
        let events = self.terminator.poll_with_budget(now_millis, |handle, len| {
            if let Some(session) = sessions.get(&handle) {
                if session
                    .upstream_tx
                    .as_ref()
                    .is_none_or(|tx| tx.capacity() == 0 || tx.is_closed())
                {
                    return false;
                }
            }
            let Ok(permit) = TCP_BYTES.try_acquire_many(len as u32) else {
                return false;
            };
            reservations.push_back(permit);
            true
        });
        for event in events {
            match event {
                TcpEvent::Established { handle, tuple } => {
                    self.establish(handle, tuple);
                }
                TcpEvent::Data { handle, data } => {
                    let len = data.len();
                    let chunk = Chunk {
                        data,
                        _budget: self.reservations.pop_front().expect("reserved TCP bytes"),
                    };
                    debug_assert_eq!(chunk._budget.num_permits(), len);
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        // Only one sender and one reserved chunk per handle per poll.
                        if session
                            .upstream_tx
                            .as_ref()
                            .is_some_and(|tx| tx.try_send(chunk).is_ok())
                        {
                            self.stats.bytes_up += len as u64;
                            session.last_activity = now;
                        } else {
                            self.teardown(handle);
                        }
                    }
                }
                TcpEvent::ReadClosed { handle } => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.client_fin = true;
                        session.upstream_tx.take();
                        session.last_activity = now;
                    }
                }
                TcpEvent::Closed { handle } => {
                    if let Some(session) = self.sessions.remove(&handle) {
                        if session.client_fin && session.upstream_fin && !session.writer_done() {
                            self.finishing.push(session);
                        } else {
                            self.finish(session);
                        }
                    }
                }
            }
        }
        debug_assert!(self.reservations.is_empty());
        if self.drain_inbound(now) {
            self.terminator.poll_egress();
        }
        Ok(self.terminator.take_outgoing())
    }

    fn warn_syn_limits(&mut self) {
        let drops = self.terminator.stats();
        let previous = match self.last_syn_limit_warn {
            Some((last, _)) if last.elapsed() < Duration::from_secs(5) => return,
            Some((_, previous)) => previous,
            None => Default::default(),
        };
        let pending = drops.dropped_syn_pending_limit - previous.dropped_syn_pending_limit;
        let connections = drops.dropped_syn_conn_limit - previous.dropped_syn_conn_limit;
        if pending == 0 && connections == 0 {
            return;
        }

        crate::logging::warn(
            "tcp",
            format!("TCP SYNs dropped at capacity (pending limit +{pending}, connection limit +{connections})"),
        );
        self.last_syn_limit_warn = Some((Instant::now(), drops));
    }

    pub fn set_diagnostics(
        &mut self,
        observer: crate::diagnostics::Observer,
        physical: Arc<str>,
        fake_ip_enabled: bool,
    ) {
        self.diagnostics = Some((observer, physical, fake_ip_enabled));
    }

    /// 登记连接并异步拨号，避免阻塞 TUN 报文循环。
    fn establish(&mut self, handle: SocketHandle, tuple: znet_stack::FourTuple) {
        let (upstream_tx, upstream_rx) = mpsc::channel(TCP_QUEUE);
        let (inbound_tx, inbound_rx) = mpsc::channel(TCP_QUEUE);
        let writer = Arc::new(WriterState::default());
        let (id, cancellation) = if self.scene_router.is_some() {
            self.registry.register_pending(tuple.server.to_string())
        } else {
            let mut rec = ConnectionRecord::new(tuple.server.to_string())
                .with_protocol("tcp")
                .with_dst_ip(tuple.server.ip().to_string());
            if let Some(sc) = self.scene.clone() {
                rec = rec.with_scene(sc);
            }
            if let Some(ob) = self
                .line
                .clone()
                .or_else(|| self.router.requested_name(None).ok())
            {
                rec = rec.with_outbound(ob);
            }
            self.registry.register(rec)
        };
        self.sessions.insert(
            handle,
            Session {
                id,
                cancellation: Arc::clone(&cancellation),
                upstream_tx: Some(upstream_tx),
                client_fin: false,
                upstream_fin: false,
                fin_sent: false,
                unacked: 0,
                writer: writer.clone(),
                last_activity: Instant::now(),
                inbound_rx,
                pending_inbound: None,
            },
        );

        let router = Arc::clone(&self.router);
        let registry = Arc::clone(&self.registry);
        let scene_router = self.scene_router.clone();
        let process_lookup_timeout = self.process_lookup_timeout;
        let diagnostics = self.diagnostics.clone();
        let mut scene = self.scene.clone();
        let mut line = self.line.clone();
        let established = Arc::clone(&self.established);
        let dial_failures = Arc::clone(&self.dial_failures);
        tokio::spawn(async move {
            let remote = Target::Ip(tuple.server);
            let mut target = remote.clone();
            if let Some(scene_router) = scene_router {
                if let Some((observer, _, true)) = &diagnostics {
                    scene_router.observe_tcp_fake_ip(tuple.client, tuple.server, observer);
                }
                let route = match scene_router.decide_without_process(&remote, tuple.server) {
                    Some(route) => route,
                    None => tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return,
                        route = scene_router.decide_with_process_timeout(
                            &remote,
                            tuple.client,
                            tuple.server,
                            znet_platform::SocketProto::Tcp,
                            Some(process_lookup_timeout),
                        ) => route,
                    },
                };
                let mut resolved_domain: Option<String> = None;
                let mut resolved_process: Option<String> = None;
                let mut resolved_rule: Option<String> = None;
                if let Some(route) = route {
                    scene = route.scene.or(scene);
                    resolved_process = route.process;
                    resolved_rule = route.rule;
                    if let Some(domain) = route.domain {
                        resolved_domain = Some(domain.clone());
                        if router
                            .kind_of(&route.outbound)
                            .is_some_and(|kind| kind != "direct")
                            || matches!(tuple.server.ip(), IpAddr::V4(ip) if ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18)
                        {
                            target = Target::domain(domain, tuple.server.port()).unwrap_or(remote);
                        }
                    }
                    line = Some(route.outbound);
                }

                let mut record = ConnectionRecord::new(target.to_string())
                    .with_protocol("tcp")
                    .with_dst_ip(tuple.server.ip().to_string());
                if let Some(dom) = resolved_domain {
                    record = record.with_domain(dom);
                }
                if let Some(proc_name) = resolved_process {
                    record = record.with_process(proc_name);
                }
                if let Some(rule) = resolved_rule {
                    record = record.with_rule(rule);
                }
                if let Some(sc) = scene {
                    record = record.with_scene(sc);
                }
                if let Some(ob) = line.clone().or_else(|| router.requested_name(None).ok()) {
                    record = record.with_outbound(ob);
                }
                if !registry.finish_routing(id, record) {
                    return;
                }
            }

            let dial_started = Instant::now();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let diagnostics = diagnostics.map(|(observer, physical, _)| DirectDiagnostics {
                observer,
                physical,
                deadline,
            });
            let dial = tokio::time::timeout_at(
                deadline,
                router.dial_observed(line.as_deref(), &target, diagnostics.as_ref()),
            );
            let requested_line = line.clone();
            let target_display = target.to_string();
            let result = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return,
                result = dial => result,
            };
            match result {
                Ok(Ok((line_name, conn))) => {
                    let dial_ms = dial_started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    registry.set_dial_latency(id, dial_ms);
                    if let Some(metrics) = registry.metrics() {
                        metrics.record_dial_result(
                            &line_name,
                            true,
                            Some(dial_ms),
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    let metric_handle = registry.metric_handle(id);
                    crate::logging::debug(
                        "tcp",
                        format!("connected {target_display} via {line_name}"),
                    );
                    if let Some((read_half, write_half)) = split(conn) {
                        if cancellation.is_cancelled() {
                            return;
                        }
                        spawn_writer(
                            write_half,
                            upstream_rx,
                            writer,
                            Arc::clone(&cancellation),
                            metric_handle.clone(),
                        );
                        spawn_reader(read_half, inbound_tx, cancellation, metric_handle);
                        established.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    crate::logging::warn(
                        "tcp",
                        format!("split stream failed for {target_display} via {line_name}"),
                    );
                }
                Ok(Err(err)) => {
                    if let Some(metrics) = registry.metrics() {
                        let ob_name = requested_line
                            .as_deref()
                            .or_else(|| router.requested_name(None).ok().as_deref().map(|_| ""))
                            .unwrap_or("default");
                        let fallback = router.requested_name(None).ok();
                        let name = requested_line
                            .as_deref()
                            .or(fallback.as_deref())
                            .unwrap_or(ob_name);
                        metrics.record_dial_result(
                            name,
                            false,
                            None,
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    crate::logging::warn(
                        "tcp",
                        format!(
                            "dial {target_display} via {} failed: {err}",
                            requested_line.as_deref().unwrap_or("default")
                        ),
                    );
                }
                Err(_) => {
                    if let Some(metrics) = registry.metrics() {
                        let fallback = router.requested_name(None).ok();
                        let name = requested_line
                            .as_deref()
                            .or(fallback.as_deref())
                            .unwrap_or("default");
                        metrics.record_dial_result(
                            name,
                            false,
                            None,
                            crate::metrics::engine::now_unix_secs(),
                        );
                    }
                    crate::logging::warn(
                        "tcp",
                        format!(
                            "dial {target_display} via {} timed out (10s)",
                            requested_line.as_deref().unwrap_or("default")
                        ),
                    );
                }
            }
            // No writer was started. Publish failure before waking the pump.
            drop(upstream_rx);
            drop(inbound_tx);
            writer.done.store(true, Ordering::Release);
            dial_failures.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// 回收一条连接。
    fn teardown(&mut self, handle: SocketHandle) {
        self.terminator.abort(handle);
        self.remove_session(handle);
    }

    fn remove_session(&mut self, handle: SocketHandle) {
        if let Some(session) = self.sessions.remove(&handle) {
            self.finish(session);
        }
    }

    fn finish(&mut self, session: Session) {
        session.cancellation.cancel();
        self.registry.remove(session.id);
        self.stats.closed += 1;
    }

    /// 返回是否需要在本轮发送下行数据或 FIN。
    fn drain_inbound(&mut self, now: Instant) -> bool {
        let mut dirty = false;
        for i in (0..self.finishing.len()).rev() {
            let session = &mut self.finishing[i];
            if session.cancellation.is_cancelled() || session.writer_done() || session.expired(now)
            {
                let session = self.finishing.swap_remove(i);
                self.finish(session);
            }
        }
        self.scan.clear();
        self.scan.extend(self.sessions.keys().copied());
        while let Some(handle) = self.scan.pop() {
            let Some(session) = self.sessions.get_mut(&handle) else {
                continue;
            };
            if session.cancellation.is_cancelled() {
                self.teardown(handle);
                continue;
            }
            if session
                .upstream_tx
                .as_ref()
                .is_some_and(mpsc::Sender::is_closed)
            {
                // A failed dial never started a writer. Signal failure to the client.
                if session.inbound_rx.is_closed() {
                    self.terminator.close(handle);
                    self.terminator.poll_egress();
                }
                self.teardown(handle);
                continue;
            }
            // EOF can arrive with queued data and a zero client window. Start
            // the idle timer immediately but defer FIN until every byte is queued.
            if !session.upstream_fin && session.inbound_rx.is_closed() {
                session.upstream_fin = true;
                session.last_activity = now;
            }
            while !session.fin_sent {
                let (chunk, offset) = match session.pending_inbound.take() {
                    Some(pending) => pending,
                    None => match session.inbound_rx.try_recv() {
                        Ok(chunk) => (chunk, 0),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            session.upstream_fin = true;
                            session.fin_sent = true;
                            session.last_activity = now;
                            self.terminator.close(handle);
                            dirty = true;
                            break;
                        }
                    },
                };
                let n = self.terminator.send_to(handle, &chunk.data[offset..]);
                if n > 0 {
                    self.stats.bytes_down += n as u64;
                    session.last_activity = now;
                    dirty = true;
                }
                if offset + n < chunk.data.len() {
                    session.pending_inbound = Some((chunk, offset + n));
                    break;
                }
            }
            if session.client_fin || session.upstream_fin {
                // ACKs are progress too, especially after the last downstream write.
                let queued = self.terminator.send_queue(handle);
                if queued < session.unacked {
                    session.last_activity = now;
                }
                session.unacked = queued;
            }
            if session.expired(now) {
                self.teardown(handle);
            }
        }
        dirty
    }
}

/// 把一条连接拆成读 / 写两半。
///
/// 只接受 `split_conn`：TCP 隧道必须双向并发，`read` / `write_all` 都借
/// `&mut self`，没有拆分就无法同时流动。`split_conn` 会消耗连接，因此不能
/// 「先试一个再试另一个」；`OsTransport` / `OverlayTransport` / `MockTransport`
/// 都实现了它，缺失时按拨号失败处理并如实计数。
fn split(conn: BoxStreamConn) -> Option<(BoxStreamConn, BoxStreamConn)> {
    conn.split_conn()
}

fn spawn_writer(
    mut write_half: BoxStreamConn,
    mut rx: mpsc::Receiver<Chunk>,
    writer: Arc<WriterState>,
    cancellation: Arc<Cancellation>,
    metric_handle: Option<crate::metrics::MetricHandle>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                chunk = rx.recv() => match chunk {
                    Some(chunk) => chunk,
                    None => break,
                },
            };
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                result = tokio::time::timeout(WRITE_TIMEOUT, write_half.write_all(&chunk.data)) => {
                    if !matches!(result, Ok(Ok(()))) {
                        cancellation.cancel();
                        break;
                    }
                }
            }
            writer.progress.store(true, Ordering::Relaxed);
            if let Some(handle) = &metric_handle {
                handle.add_up(chunk.data.len() as u64);
            }
        }
        drop(rx);
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, write_half.shutdown()).await;
        writer.done.store(true, Ordering::Release);
    })
}

fn spawn_reader(
    mut read_half: BoxStreamConn,
    tx: mpsc::Sender<Chunk>,
    cancellation: Arc<Cancellation>,
    metric_handle: Option<crate::metrics::MetricHandle>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                read = read_half.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            if let Some(handle) = &metric_handle {
                handle.add_down(n as u64);
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                sent = async {
                    let permit = TCP_BYTES.acquire_many(n as u32).await.expect("static TCP budget");
                    tx.send(Chunk { data: buf[..n].to_vec(), _budget: permit }).await
                } => if sent.is_err() { break; }
            }
        }
        drop(tx);
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, read_half.shutdown()).await;
    })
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
mod tests {
    use super::*;

    use std::net::SocketAddr;
    use std::time::Duration;

    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };
    use znet_proxy::Socks5Server;
    use znet_stack::{build_udp, parse_udp};
    use znet_transport::{BoxStreamAcceptor, MockTransport, StreamAcceptor};

    use crate::conns::RecordingDnsPurge;

    const CLIENT: (u8, u8, u8, u8) = (10, 0, 0, 2);
    const SERVER: (u8, u8, u8, u8) = (1, 2, 3, 4);
    const SERVER_PORT: u16 = 443;

    struct HangingDialTransport {
        inner: MockTransport,
        slow: SocketAddr,
        entered: Arc<tokio::sync::Notify>,
    }

    impl Transport for HangingDialTransport {
        fn name(&self) -> &str {
            "hanging-dial"
        }

        fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
            Box::pin(async move {
                if dst.as_socket_addr() == Some(self.slow) {
                    self.entered.notify_one();
                    std::future::pending().await
                } else {
                    self.inner.dial(dst).await
                }
            })
        }

        fn listen(&self, local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
            self.inner.listen(local)
        }

        fn bind_udp(&self, local: Endpoint) -> BoxFuture<'_, NetResult<Box<dyn Datagram>>> {
            self.inner.bind_udp(local)
        }
    }

    #[tokio::test]
    async fn direct_dial_records_physical_exit_and_classifies_socket_timeout() {
        let registry = Arc::new(crate::diagnostics::DiagnosticsAggregator::default());
        let slow = "192.0.2.1:80".parse().unwrap();
        let transport = Arc::new(HangingDialTransport {
            inner: MockTransport::new(),
            slow,
            entered: Arc::new(tokio::sync::Notify::new()),
        });
        let mut router = LineRouter::new();
        router.insert("direct-test", Line::direct(transport));
        let diagnostics = DirectDiagnostics {
            observer: registry.observer(),
            physical: Arc::from("en8"),
            deadline: tokio::time::Instant::now() + Duration::from_millis(20),
        };
        let result = router
            .dial_observed(Some("direct-test"), &Target::Ip(slow), Some(&diagnostics))
            .await;
        assert!(matches!(result, Err(NetError::Timeout(_))));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let details = registry.details(None, None);
                if let Some(exit) = details.direct_exits.first() {
                    assert_eq!(exit.interface, "en8");
                    assert_eq!(exit.last_line, "direct-test");
                    assert_eq!(exit.last_ten_minutes.timeouts, 1);
                    assert_eq!(exit.last_ten_minutes.connected, 0);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn select_switches_and_falls_back_to_first_registered_member() {
        let transport = transport();
        let mut router = LineRouter::new();
        router.insert("a", Line::direct(transport.clone()));
        router.insert("b", Line::direct(transport));
        router.insert_select(
            "select",
            vec!["gone".into(), "a".into(), "b".into()],
            "gone",
        );
        assert_eq!(router.resolve_node("select").as_deref(), Some("a"));
        assert_eq!(router.kind_of("select"), Some("select"));
        assert!(router.contains("select"));
        assert_eq!(router.len(), 3);
        assert!(router.names().contains(&"select".to_owned()));
        let clone = router.clone();
        router.select_member("select", "b").unwrap();
        assert_eq!(clone.resolve_node("select").as_deref(), Some("b"));
        assert!(router.select_member("select", "missing").is_err());
        assert!(router.select_member("missing", "a").is_err());
        assert_eq!(router.resolve_node("select").as_deref(), Some("b"));
        router.insert_select("empty", vec![], "missing");
        assert_eq!(router.resolve_node("empty"), None);
    }

    #[tokio::test]
    async fn udp_dial_plan_resolves_direct_proxy_and_groups() {
        use znet_proxy::urltest::{Prober, UrlTestConfig};

        struct PreferProxy;
        impl Prober for PreferProxy {
            fn probe<'a>(&'a self, node: &'a str) -> BoxFuture<'a, NetResult<Duration>> {
                Box::pin(
                    async move { Ok(Duration::from_millis(if node == "proxy" { 1 } else { 2 })) },
                )
            }
        }

        let transport = transport();
        let mut router = LineRouter::new();
        router.insert("direct", Line::direct(Arc::clone(&transport)));
        router.insert(
            "proxy",
            Line::socks5(Arc::clone(&transport), Endpoint::loopback(1080)),
        );
        let nodes = vec!["direct".into(), "proxy".into()];
        let test = Arc::new(UrlTest::new(
            nodes.clone(),
            Arc::new(PreferProxy),
            UrlTestConfig::default(),
        ));
        router.insert_urltest("auto", nodes.clone(), Arc::clone(&test));
        router.insert_select("manual", nodes, "direct");
        router.set_default("auto");

        for name in ["direct", "auto", "manual"] {
            assert!(matches!(
                router.plan_udp_dial(Some(name)),
                Ok(UdpDialPlan::Direct { requested_name, transport: selected })
                    if requested_name == name && Arc::ptr_eq(&selected, &transport)
            ));
        }
        test.run_once().await;
        router.select_member("manual", "proxy").unwrap();
        for name in ["proxy", "auto", "manual"] {
            assert!(matches!(
                router.plan_udp_dial(Some(name)),
                Ok(UdpDialPlan::Routed { requested_name }) if requested_name == name
            ));
        }
        assert!(matches!(
            router.plan_udp_dial(None),
            Ok(UdpDialPlan::Routed { requested_name }) if requested_name == "auto"
        ));
        assert!(matches!(
            router.plan_udp_dial(Some("missing")),
            Err(NetError::Config(_))
        ));
    }

    /// 测速组的首选节点建连失败时，必须换下一个成员并回报失败。
    #[tokio::test]
    async fn urltest_dial_fails_over_to_the_next_member() {
        use std::time::Duration as StdDuration;
        use znet_proxy::urltest::{Prober, UrlTest, UrlTestConfig};

        struct FixedProber;
        impl Prober for FixedProber {
            fn probe<'a>(&'a self, _node: &'a str) -> BoxFuture<'a, NetResult<StdDuration>> {
                Box::pin(async { Ok(StdDuration::from_millis(10)) })
            }
        }

        let transport = transport();
        // `broken` 指向一个没有监听者的地址：拨号必然失败。
        let broken_addr: SocketAddr = "9.9.9.9:1080".parse().unwrap();
        let good_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        spawn_echo(&transport, good_addr).await;

        let mut router = LineRouter::new();
        router.insert(
            "broken",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(broken_addr)),
        );
        router.insert("good", Line::direct(Arc::clone(&transport)));

        let test = Arc::new(UrlTest::new(
            vec!["broken".into(), "good".into()],
            Arc::new(FixedProber),
            UrlTestConfig {
                interval: StdDuration::from_secs(300),
                timeout: StdDuration::from_secs(1),
                max_failures: 1,
            },
        ));
        router.insert_urltest(
            "auto",
            vec!["broken".into(), "good".into()],
            Arc::clone(&test),
        );
        router.set_default("auto");

        // 候选顺序：首选（缓存为空时是组内第一条）+ 其余成员。
        let candidates = router.urltest_candidates(router.urltest("auto").unwrap());
        assert_eq!(candidates, vec!["broken".to_string(), "good".to_string()]);

        let outcome = router
            .dial(Some("auto"), &Target::Ip("1.2.3.4:443".parse().unwrap()))
            .await;
        let (name, _conn) = outcome.expect("dial must fail over to the healthy member");
        assert_eq!(name, "auto", "the logical line stays the group name");
        assert!(
            !test.is_available("broken"),
            "the failed node must be reported to the urltest group"
        );
    }

    /// 组内全部成员失败时返回最后一次错误，而不是 panic / 静默切默认线路。
    #[tokio::test]
    async fn urltest_dial_reports_the_last_error_when_every_member_fails() {
        use std::time::Duration as StdDuration;
        use znet_proxy::urltest::{Prober, UrlTest, UrlTestConfig};

        struct FailingProber;
        impl Prober for FailingProber {
            fn probe<'a>(&'a self, _node: &'a str) -> BoxFuture<'a, NetResult<StdDuration>> {
                Box::pin(async { Err(NetError::Protocol("unreachable".into())) })
            }
        }

        let transport = transport();
        let mut router = LineRouter::new();
        for name in ["dead-a", "dead-b"] {
            router.insert(
                name,
                Line::socks5(
                    Arc::clone(&transport),
                    Endpoint::direct("9.9.9.9:1080".parse::<SocketAddr>().unwrap()),
                ),
            );
        }
        let test = Arc::new(UrlTest::new(
            vec!["dead-a".into(), "dead-b".into()],
            Arc::new(FailingProber),
            UrlTestConfig {
                interval: StdDuration::from_secs(300),
                timeout: StdDuration::from_secs(1),
                max_failures: 1,
            },
        ));
        router.insert_urltest("auto", vec!["dead-a".into(), "dead-b".into()], test);

        let result = router
            .dial(Some("auto"), &Target::Ip("1.2.3.4:443".parse().unwrap()))
            .await;
        let err = match result {
            Ok(_) => panic!("all members are unreachable, dial must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(err, NetError::Io(_) | NetError::Protocol(_)),
            "expected the underlying dial error, got {err:?}"
        );
    }

    #[test]
    fn builds_rfc1035_a_query() {
        let query = dns_a_query("www.baidu.com").unwrap();
        assert_eq!(&query[2..12], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&query[12..], b"\x03www\x05baidu\x03com\x00\x00\x01\x00\x01");
        assert!(dns_a_query("bad..name").is_err());
    }

    #[test]
    fn parses_compressed_dns_a_answer() {
        let mut response = dns_a_query("www.baidu.com").unwrap();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response.extend_from_slice(&[
            0xc0, 0x0c, // compressed answer name
            0, 1, 0, 1, // A, IN
            0, 0, 0, 30, // TTL
            0, 4, 220, 181, 38, 150,
        ]);
        assert_eq!(
            dns_a_answer(&response).unwrap().0,
            Ipv4Addr::new(220, 181, 38, 150)
        );
        assert!(dns_a_answer(&response[..response.len() - 1]).is_err());
    }

    #[test]
    fn skips_cname_before_a_answer() {
        let mut response = dns_a_query("www.baidu.com").unwrap();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 2;
        response.extend_from_slice(&[
            0xc0, 0x0c, // compressed owner name
            0, 5, 0, 1, // CNAME, IN
            0, 0, 0, 30, // TTL
            0, 2, 0xc0, 0x10, // baidu.com
            0xc0, 0x10, // compressed CNAME target
            0, 1, 0, 1, // A, IN
            0, 0, 0, 30, // TTL
            0, 4, 1, 2, 3, 4,
        ]);
        assert_eq!(
            dns_a_answer(&response).unwrap().0,
            Ipv4Addr::new(1, 2, 3, 4)
        );
    }

    fn transport() -> Arc<dyn Transport> {
        Arc::new(MockTransport::new())
    }

    fn registry() -> (Arc<ConnectionRegistry>, Arc<RecordingDnsPurge>) {
        let purge = Arc::new(RecordingDnsPurge::default());
        (
            Arc::new(ConnectionRegistry::with_purge(purge.clone())),
            purge,
        )
    }

    /// 构造完整的 IPv4 + TCP 报文（校验和交给 smoltcp）。
    #[allow(clippy::too_many_arguments)]
    fn build_tcp(
        src: (u8, u8, u8, u8),
        dst: (u8, u8, u8, u8),
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: Option<u32>,
        control: TcpControl,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|ack| TcpSeqNumber(ack as i32)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Address::new(src.0, src.1, src.2, src.3),
            dst_addr: Ipv4Address::new(dst.0, dst.1, dst.2, dst.3),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
            ip_repr.emit(&mut ip, &Default::default());
            let header_len = ip_repr.buffer_len();
            let mut tcp = TcpPacket::new_unchecked(&mut buf[header_len..]);
            tcp_repr.emit(
                &mut tcp,
                &IpAddress::Ipv4(ip_repr.src_addr),
                &IpAddress::Ipv4(ip_repr.dst_addr),
                &Default::default(),
            );
        }
        buf
    }

    fn syn_ack_of(packet: &[u8]) -> (u16, u32) {
        let ip = Ipv4Packet::new_checked(packet).expect("valid ipv4");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
        assert!(tcp.syn() && tcp.ack(), "expected SYN-ACK");
        (tcp.dst_port(), tcp.seq_number().0 as u32)
    }

    fn payloads(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        packets
            .iter()
            .filter_map(|packet| {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                if tcp.payload().is_empty() {
                    None
                } else {
                    Some(tcp.payload().to_vec())
                }
            })
            .collect()
    }

    async fn spawn_echo(transport: &Arc<dyn Transport>, addr: SocketAddr) {
        let mut acceptor = transport
            .listen(Endpoint::direct(addr))
            .await
            .expect("bind echo");
        tokio::spawn(async move {
            while let Ok((mut conn, _peer)) = acceptor.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if conn.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
    }

    async fn spawn_socks5(transport: &Arc<dyn Transport>, addr: SocketAddr) {
        let acceptor = transport
            .listen(Endpoint::direct(addr))
            .await
            .expect("bind socks5");
        let transport = Arc::clone(transport);
        tokio::spawn(async move {
            let server = Arc::new(Socks5Server::new(transport, Auth::None));
            let _ = server.serve(acceptor).await;
        });
    }

    #[tokio::test]
    async fn shutdown_closes_the_udp_stream_after_cancellation() {
        let transport = MockTransport::new();
        let addr = "192.0.2.1:8443".parse().unwrap();
        let mut listener = transport.listen_addr(addr).await.unwrap();
        let cancellation = Cancellation::new();
        let mut conn = UdpStreamConn {
            inner: transport.dial_addr(addr).await.unwrap(),
            cancellation: cancellation.clone(),
        };
        let (mut peer, _) = listener.accept().await.unwrap();

        cancellation.cancel();
        conn.shutdown().await.unwrap();
        let mut buf = [0; 1];
        tokio::select! {
            biased;
            result = peer.read(&mut buf) => assert_eq!(result.unwrap(), 0),
            _ = std::future::ready(()) => panic!("underlying stream is still open"),
        }
    }

    #[tokio::test]
    async fn cancelling_tls_udp_dials_closes_the_pending_tcp_connection() {
        use tokio::io::AsyncReadExt;

        // Measure cancellation after ClientHello independently of cold OS trust-store I/O.
        znet_proxy::tls::native_roots().await.unwrap();
        for protocol in ["anytls", "trojan", "vmess"] {
            tokio::time::timeout(Duration::from_secs(2), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let server = Endpoint::direct(listener.local_addr().unwrap());
                let outbound = match protocol {
                    "anytls" => Outbound::AnyTls(znet_core::AnyTlsOutbound::new(
                        protocol,
                        server,
                        UDP_TEST_PASSWORD,
                    )),
                    "trojan" => Outbound::Trojan(znet_core::TrojanOutbound::new(
                        protocol,
                        server,
                        UDP_TEST_PASSWORD,
                    )),
                    "vmess" => {
                        let mut vmess =
                            znet_core::VmessOutbound::new(protocol, server, UDP_TEST_UUID);
                        vmess.tls = true;
                        Outbound::Vmess(vmess)
                    }
                    _ => unreachable!(),
                };
                let line =
                    Line::from_outbound(Arc::new(znet_transport::OsTransport::new()), &outbound)
                        .unwrap();

                let dest: SocketAddr = "198.18.0.2:443".parse().unwrap();
                let target = Target::domain("udp.example.com", 443).unwrap();
                let mut dial = Box::pin(line.connect_udp_target(&target, dest));
                let mut peer = tokio::select! {
                    result = &mut dial => panic!("{protocol} handshake finished early: {:?}", result.err()),
                    peer = async {
                        let (mut peer, _) = listener.accept().await.unwrap();
                        let mut header = [0; 5];
                        peer.read_exact(&mut header).await.unwrap();
                        assert_eq!(header[0], 0x16, "expected a TLS handshake record");
                        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                        let mut handshake = vec![0; len];
                        peer.read_exact(&mut handshake).await.unwrap();
                        assert_eq!(handshake.first(), Some(&1), "expected ClientHello");
                        peer
                    } => peer,
                };
                drop(dial);
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0, "{protocol}");
            })
            .await
            .unwrap_or_else(|_| panic!("{protocol} TLS cancellation test timed out"));
        }
    }

    const UDP_TEST_PASSWORD: &str = "udp-test-password";
    const UDP_TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const UDP_TEST_ADDRESS: &[u8] = b"\x03\x0bexample.org\x00\x35";
    const UDP_TEST_PAYLOAD: &[u8] = b"udp request";
    const UDP_TEST_REPLY: &[u8] = b"udp reply";

    fn udp_test_target() -> (Target, SocketAddr) {
        (
            Target::domain("example.org", 53).unwrap(),
            "198.18.0.2:53".parse().unwrap(),
        )
    }

    #[tokio::test]
    async fn subscription_udp_capabilities_and_disabled_dials() {
        let server = Endpoint::loopback(443);
        let (target, logical_dest) = udp_test_target();

        for enabled in [true, false] {
            let mut ss =
                znet_core::ShadowsocksOutbound::new("ss", server, "aes-128-gcm", UDP_TEST_PASSWORD);
            ss.udp = enabled;
            let mut trojan = znet_core::TrojanOutbound::new("trojan", server, UDP_TEST_PASSWORD);
            trojan.udp = enabled;
            let mut vmess = znet_core::VmessOutbound::new("vmess", server, UDP_TEST_UUID);
            vmess.udp = enabled;
            let mut hy2 = znet_core::Hysteria2Outbound::new("hy2", server, UDP_TEST_PASSWORD);
            hy2.obfs = (!enabled).then(|| "salamander".into());

            let mut router = LineRouter::new();
            for (name, outbound) in [
                ("ss", Outbound::Shadowsocks(ss)),
                ("trojan", Outbound::Trojan(trojan)),
                ("vmess", Outbound::Vmess(vmess)),
                ("hy2", Outbound::Hysteria2(hy2)),
            ] {
                let line = Line::from_outbound(transport(), &outbound).unwrap();
                assert_eq!(line.supports_udp(), enabled, "{name}");
                router.insert(name, line);
                assert_eq!(router.supports_udp(Some(name)), enabled, "{name}");
                if !enabled {
                    let result = router
                        .dial_udp_target(Some(name), &target, logical_dest)
                        .await;
                    assert!(matches!(result, Err(NetError::Unsupported(_))), "{name}");
                }
            }
        }
    }

    async fn subscription_udp_round_trip(outbound: Outbound, reply: &[u8]) {
        let mut router = LineRouter::new();
        router.insert(
            "subscription",
            Line::from_outbound(Arc::new(znet_transport::OsTransport::new()), &outbound).unwrap(),
        );
        let (target, logical_dest) = udp_test_target();
        let (name, mut socket) = router
            .dial_udp_target(Some("subscription"), &target, logical_dest)
            .await
            .unwrap();
        assert_eq!(name, "subscription");
        let endpoint = Endpoint::direct(logical_dest);
        assert_eq!(
            socket.send_to(UDP_TEST_PAYLOAD, endpoint).await.unwrap(),
            UDP_TEST_PAYLOAD.len()
        );
        let mut received = [0; 128];
        assert_eq!(
            socket.recv_from(&mut received).await.unwrap(),
            (reply.len(), endpoint)
        );
        assert_eq!(&received[..reply.len()], reply);
    }

    #[tokio::test]
    async fn shadowsocks_udp_routes_domain() {
        use znet_proxy::ss::{derive_subkey, AeadContext, CipherMethod};

        tokio::time::timeout(Duration::from_secs(5), async {
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = peer.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let method = CipherMethod::from_name("aes-128-gcm").unwrap();
                let master = method.master_key(UDP_TEST_PASSWORD).unwrap();
                let mut wire = [0; 128];
                let (len, source) = peer.recv_from(&mut wire).await.unwrap();
                let (salt, ciphertext) = wire[..len].split_at(method.salt_len());
                let mut cipher =
                    AeadContext::new(method, &derive_subkey(method, &master, salt)).unwrap();
                let request = cipher.open(ciphertext).unwrap();
                assert_eq!(request, [UDP_TEST_ADDRESS, UDP_TEST_PAYLOAD].concat());

                let mut response = vec![0x42; method.salt_len()];
                let mut cipher =
                    AeadContext::new(method, &derive_subkey(method, &master, &response)).unwrap();
                response.extend(
                    cipher
                        .seal(&[UDP_TEST_ADDRESS, UDP_TEST_REPLY].concat())
                        .unwrap(),
                );
                peer.send_to(&response, source).await.unwrap();
            });
            let outbound = znet_core::ShadowsocksOutbound::new(
                "ss",
                Endpoint::direct(addr),
                "aes-128-gcm",
                UDP_TEST_PASSWORD,
            );
            subscription_udp_round_trip(Outbound::Shadowsocks(outbound), UDP_TEST_REPLY).await;
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    fn udp_tls_acceptor() -> tokio_rustls::TlsAcceptor {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    #[tokio::test]
    async fn trojan_udp_routes_domain() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = udp_tls_acceptor().accept(stream).await.unwrap();
                let hash = znet_proxy::trojan::password_hash_hex(UDP_TEST_PASSWORD);
                let frame = |payload: &[u8]| {
                    [
                        UDP_TEST_ADDRESS,
                        &(payload.len() as u16).to_be_bytes(),
                        b"\r\n",
                        payload,
                    ]
                    .concat()
                };
                let request = [
                    hash.as_bytes(),
                    b"\r\n\x03",
                    UDP_TEST_ADDRESS,
                    b"\r\n",
                    &frame(UDP_TEST_PAYLOAD),
                ]
                .concat();
                let mut received = vec![0; request.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, request);
                stream.write_all(&frame(UDP_TEST_REPLY)).await.unwrap();
            });
            let mut outbound =
                znet_core::TrojanOutbound::new("trojan", Endpoint::direct(addr), UDP_TEST_PASSWORD);
            outbound.sni = Some("localhost".into());
            outbound.skip_cert_verify = true;
            subscription_udp_round_trip(Outbound::Trojan(outbound), UDP_TEST_REPLY).await;
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vmess_udp_routes_domain() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use znet_proxy::vmess::{cmd_key, kdf, make_nonce, parse_uuid, BodyCipher, CMD_UDP};

        fn cipher(key: &[u8]) -> BodyCipher {
            BodyCipher::Aes128Gcm(key[..16].try_into().unwrap())
        }

        // AES-GCM encrypts the same bytes regardless of associated data. The mock
        // peer reads the client header using the keystream, then checks its fields.
        // The protocol crate's server fixture tests authentication of that header.
        fn decode_header(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
            let len = ciphertext.len() - 16;
            let keystream = cipher(key)
                .seal(nonce[..12].try_into().unwrap(), &vec![0; len])
                .unwrap();
            ciphertext[..len]
                .iter()
                .zip(keystream)
                .map(|(byte, mask)| byte ^ mask)
                .collect()
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut prefix = [0; 42];
                stream.read_exact(&mut prefix).await.unwrap();
                let path = [&prefix[..16], &prefix[34..]];
                let key = cmd_key(&parse_uuid(UDP_TEST_UUID).unwrap());
                let length = decode_header(
                    &kdf(&key, "VMess Header AEAD Key_Length", &path),
                    &kdf(&key, "VMess Header AEAD Nonce_Length", &path),
                    &prefix[16..34],
                );
                let mut wire =
                    vec![0; usize::from(u16::from_be_bytes(length.try_into().unwrap())) + 16];
                stream.read_exact(&mut wire).await.unwrap();
                let header = decode_header(
                    &kdf(&key, "VMess Header AEAD Key", &path),
                    &kdf(&key, "VMess Header AEAD Nonce", &path),
                    &wire,
                );
                assert_eq!(header[34], 1);
                assert_eq!(header[37], CMD_UDP);
                assert_eq!(&header[38..53], b"\x00\x35\x02\x0bexample.org");

                let request_iv = header[1..17].try_into().unwrap();
                let request_key = &header[17..33];
                let len = stream.read_u16().await.unwrap();
                let mut wire = vec![0; usize::from(len)];
                stream.read_exact(&mut wire).await.unwrap();
                let request = cipher(request_key)
                    .open(&make_nonce(&request_iv, 0), &wire)
                    .unwrap();
                assert_eq!(request, UDP_TEST_PAYLOAD);

                let hash = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
                    .tls13()
                    .unwrap()
                    .common
                    .hash_provider;
                let response_key = hash.hash(request_key);
                let response_key = &response_key.as_ref()[..16];
                let response_iv = hash.hash(&request_iv);
                let response_iv: [u8; 16] = response_iv.as_ref()[..16].try_into().unwrap();
                for (key_label, iv_label, payload) in [
                    (
                        "AEAD Resp Header Len Key",
                        "AEAD Resp Header Len IV",
                        &[0, 1][..],
                    ),
                    (
                        "AEAD Resp Header Key",
                        "AEAD Resp Header IV",
                        &header[33..34],
                    ),
                ] {
                    let key = kdf(response_key, key_label, &[]);
                    let nonce = kdf(&response_iv, iv_label, &[]);
                    let wire = cipher(&key)
                        .seal(nonce[..12].try_into().unwrap(), payload)
                        .unwrap();
                    stream.write_all(&wire).await.unwrap();
                }
                let reply = cipher(response_key)
                    .seal(&make_nonce(&response_iv, 0), UDP_TEST_REPLY)
                    .unwrap();
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(&reply).await.unwrap();
            });
            let mut outbound =
                znet_core::VmessOutbound::new("vmess", Endpoint::direct(addr), UDP_TEST_UUID);
            outbound.security = "aes-128-gcm".into();
            subscription_udp_round_trip(Outbound::Vmess(outbound), UDP_TEST_REPLY).await;
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    // Both fixture servers authenticate with UDP_TEST_PASSWORD. The UDP-enabled
    // server echoes the datagram for example.org:53; the other advertises Hysteria-UDP: false.
    #[ignore = "requires loopback fixtures at ZNET_TEST_HY2_UDP_SERVER and ZNET_TEST_HY2_TCP_ONLY_SERVER"]
    async fn hysteria2_udp_routes_domain_and_checks_server_capability() {
        let server = |var: &str| -> SocketAddr { std::env::var(var).unwrap().parse().unwrap() };
        let enabled = server("ZNET_TEST_HY2_UDP_SERVER");
        let disabled = server("ZNET_TEST_HY2_TCP_ONLY_SERVER");
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut outbound = znet_core::Hysteria2Outbound::new(
                "hy2",
                Endpoint::direct(enabled),
                UDP_TEST_PASSWORD,
            );
            outbound.sni = Some("localhost".into());
            outbound.skip_cert_verify = true;
            subscription_udp_round_trip(Outbound::Hysteria2(outbound.clone()), UDP_TEST_PAYLOAD)
                .await;

            outbound.server = Endpoint::direct(disabled).into();
            let mut router = LineRouter::new();
            router.insert(
                "hy2",
                Line::from_outbound(
                    Arc::new(znet_transport::OsTransport::new()),
                    &Outbound::Hysteria2(outbound),
                )
                .unwrap(),
            );
            let (target, logical_dest) = udp_test_target();
            let result = router
                .dial_udp_target(Some("hy2"), &target, logical_dest)
                .await;
            assert!(matches!(result, Err(NetError::Unsupported(message))
                if message == "hysteria2 server does not support UDP"));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_udp_binds_ephemeral_wildcard() {
        let line = Line::direct(transport());
        for remote in ["192.0.2.99:443", "[2001:db8::1]:443"] {
            let remote: SocketAddr = remote.parse().unwrap();
            let socket = line.connect_udp(remote).await.unwrap();
            let local = socket.local_endpoint().unwrap().as_socket_addr().unwrap();
            assert!(local.ip().is_unspecified());
            assert_eq!(local.is_ipv4(), remote.is_ipv4());
            assert_ne!(local.port(), 0);
        }
    }

    #[tokio::test]
    async fn router_dials_direct_and_socks5_lines() {
        let transport = transport();
        let echo_addr: SocketAddr = "1.1.1.1:9000".parse().unwrap();
        spawn_echo(&transport, echo_addr).await;
        let socks_addr: SocketAddr = "1.1.1.1:1080".parse().unwrap();
        spawn_socks5(&transport, socks_addr).await;

        let mut router = LineRouter::new();
        router.insert("direct", Line::direct(Arc::clone(&transport)));
        router.insert(
            "atrust",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(socks_addr)),
        );
        router.insert(
            "clash",
            Line::http(Arc::clone(&transport), Endpoint::direct(socks_addr)),
        );
        router.set_default("direct");
        assert_eq!(router.names(), vec!["atrust", "clash", "direct"]);
        assert_eq!(router.kind_of("atrust"), Some("socks5"));
        assert!(router.contains("clash"));

        let target = Target::Ip(echo_addr);
        let (name, mut conn) = router.dial(None, &target).await.unwrap();
        assert_eq!(name, "direct");
        conn.write_all(b"direct").await.unwrap();
        let mut buf = [0u8; 16];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"direct");

        let (name, mut conn) = router.dial(Some("atrust"), &target).await.unwrap();
        assert_eq!(name, "atrust");
        conn.write_all(b"via atrust").await.unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"via atrust");

        // 域名目标只能交给代理线路：直连必须显式报错而不是悄悄丢掉域名。
        let domain = Target::domain("internal.corp.example", 443).unwrap();
        let err = match router.dial(Some("direct"), &domain).await {
            Ok(_) => panic!("direct line must reject domain targets"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("cannot dial domain"));
        // 未知线路同样是可判定错误
        assert!(router.dial(Some("nope"), &target).await.is_err());
        assert!(LineRouter::new().dial(None, &target).await.is_err());
    }

    #[tokio::test]
    async fn tcp_relay_forwards_through_socks5_line_end_to_end() {
        let transport = transport();
        let echo_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        spawn_echo(&transport, echo_addr).await;
        let socks_addr: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        spawn_socks5(&transport, socks_addr).await;

        let mut router = LineRouter::new();
        router.insert(
            "atrust",
            Line::socks5(Arc::clone(&transport), Endpoint::direct(socks_addr)),
        );
        router.set_default("atrust");

        let (registry, purge) = registry();
        let mut relay =
            TcpRelay::new(Arc::new(router), Arc::clone(&registry)).with_scene("company-vpn");

        // 1) SYN -> SYN-ACK
        let client_port = 41_000u16;
        let syn = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(syn, 1).await.unwrap();
        let (_, server_seq) = syn_ack_of(&outgoing[0]);

        // 2) ACK -> 连接建立（拨号真实经过 MockTransport 上的 SOCKS5 服务端）
        let ack = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        relay.on_packet(ack, 2).await.unwrap();
        assert_eq!(relay.active(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while relay.stats().established == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("SOCKS5 dial completes");
        assert_eq!(relay.stats().established, 1);
        assert_eq!(registry.len(), 1, "连接必须登记进注册表");

        // 3) 上行数据 -> 上游 echo -> 下行数据回到 TUN
        let data = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            b"hello relay",
        );
        relay.on_packet(data, 3).await.unwrap();

        let mut received = Vec::new();
        for tick in 0..200 {
            let outgoing = relay.pump(10 + tick).await.unwrap();
            let mut got = payloads(&outgoing);
            if !got.is_empty() {
                received.append(&mut got);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(received.concat(), b"hello relay");
        assert!(relay.stats().bytes_up >= 11);
        assert!(relay.stats().bytes_down >= 11);
        assert_eq!(relay.stats().closed, 0);

        // 4) 场景开关：注册表取消句柄后连接必须收敛，并清 DNS 缓存。
        assert_eq!(registry.converge_scene("company-vpn"), 1);
        assert_eq!(purge.reasons(), vec!["scene-toggle:company-vpn".to_owned()]);
        assert!(registry.is_empty());

        for tick in 0..200 {
            relay.pump(1_000 + tick).await.unwrap();
            if relay.active() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(relay.active(), 0, "被收敛的连接必须从活跃表里消失");
        assert_eq!(relay.stats().closed, 1);
    }

    /// `update_routing` 必须原地换选路，**不能**把存量会话连带清掉。
    #[tokio::test]
    async fn update_routing_swaps_lines_without_dropping_live_sessions() {
        let transport = transport();
        let echo_addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        spawn_echo(&transport, echo_addr).await;
        // 换路之后的第二条线路：直连另一个 echo，用不同的回包区分。
        let second_echo: SocketAddr = "5.6.7.8:443".parse().unwrap();
        spawn_echo(&transport, second_echo).await;

        let mut router = LineRouter::new();
        router.insert("first", Line::direct(Arc::clone(&transport)));
        router.set_default("first");
        let (registry, _purge) = registry();
        let mut relay = TcpRelay::new(Arc::new(router), Arc::clone(&registry));

        // 建立第一条连接。
        let client_port = 42_000u16;
        let syn = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(syn, 1).await.unwrap();
        let (_, server_seq) = syn_ack_of(&outgoing[0]);
        let ack = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        relay.on_packet(ack, 2).await.unwrap();
        assert_eq!(relay.active(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while relay.stats().established == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("direct dial completes");

        // 换路：默认线路切到另一个 router。
        let mut next = LineRouter::new();
        next.insert("second", Line::direct(Arc::clone(&transport)));
        next.set_default("second");
        let scene = Arc::new(crate::pipeline::SceneRouter::new(
            Arc::new(znet_proxy::rules::RuleEngine::new(
                znet_proxy::rules::RuleTable::compile(&[], None).unwrap(),
            )),
            Arc::new(znet_platform::MockProcessResolver::new()),
            Arc::new(crate::pipeline::SharedDns::with_settings(60, 256, &[])),
        ));
        relay.update_routing(Arc::new(next), Arc::clone(&scene));

        // 存量会话仍在，且继续能收发。
        assert_eq!(
            relay.active(),
            1,
            "update_routing must not drop live sessions"
        );
        assert_eq!(registry.len(), 1, "registration must survive the hot swap");

        let data = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            b"after reload",
        );
        relay.on_packet(data, 3).await.unwrap();
        let mut received = Vec::new();
        for tick in 0..200 {
            let outgoing = relay.pump(10 + tick).await.unwrap();
            let mut got = payloads(&outgoing);
            if !got.is_empty() {
                received.append(&mut got);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            received.concat(),
            b"after reload",
            "the live session must keep forwarding after a routing swap"
        );
    }

    #[tokio::test]
    async fn tcp_relay_keeps_every_inbound_byte_across_socket_buffer_boundary() {
        let transport = transport();
        let server: SocketAddr = "1.2.3.4:443".parse().unwrap();
        // 远超 smoltcp 的 64KB 发送缓冲区：必然产生部分写入。
        let total = 160 * 1024 + 517;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let mut acceptor = transport
            .listen(Endpoint::direct(server))
            .await
            .expect("bind blaster");
        let body = payload.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _peer)) = acceptor.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    if conn.write_all(&body).await.is_err() {
                        return;
                    }
                    // 写完后继续读，保持连接敞开，让下行只受 smoltcp 窗口约束。
                    let mut sink = [0u8; 4096];
                    while let Ok(n) = conn.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let mut router = LineRouter::new();
        router.insert("direct", Line::direct(Arc::clone(&transport)));
        router.set_default("direct");
        let (registry, _purge) = registry();
        let mut relay = TcpRelay::new(Arc::new(router), registry);

        // 1) SYN / ACK 握手
        let client_port = 43_000u16;
        let syn = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(syn, 1).await.unwrap();
        let (_, server_seq) = syn_ack_of(&outgoing[0]);
        let data_seq = server_seq.wrapping_add(1);
        let ack = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            Some(data_seq),
            TcpControl::None,
            &[],
        );
        relay.on_packet(ack, 2).await.unwrap();

        // 2) 模拟 TUN 侧客户端：不断确认已收到的下行，腾出 smoltcp 发送窗口。
        let mut received = Vec::with_capacity(total);
        let mut now = 3i64;
        for _ in 0..20_000 {
            let outgoing = if received.is_empty() {
                relay.pump(now).await.unwrap()
            } else {
                let ack = build_tcp(
                    CLIENT,
                    SERVER,
                    client_port,
                    SERVER_PORT,
                    1001,
                    Some(data_seq.wrapping_add(received.len() as u32)),
                    TcpControl::None,
                    &[],
                );
                relay.on_packet(ack, now).await.unwrap()
            };
            for chunk in payloads(&outgoing) {
                received.extend_from_slice(&chunk);
            }
            if received.len() >= total {
                break;
            }
            now += 5;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        assert_eq!(
            received.len(),
            total,
            "下行必须逐字节完整送达，不允许丢弃尾部"
        );
        assert_eq!(received, payload, "下行字节顺序必须与上游一致");
    }

    fn backpressure_packet(
        seq: u32,
        ack: Option<u32>,
        control: TcpControl,
        data: &[u8],
    ) -> Vec<u8> {
        build_tcp(CLIENT, SERVER, 42_000, SERVER_PORT, seq, ack, control, data)
    }

    fn test_chunk(data: &[u8]) -> Chunk {
        Chunk {
            data: data.to_vec(),
            _budget: TCP_BYTES.try_acquire_many(data.len() as u32).unwrap(),
        }
    }

    // Complete a real TUN handshake, then control the upstream channels directly.
    fn relay_with_test_session() -> (
        TcpRelay,
        SocketHandle,
        u32,
        mpsc::Receiver<Chunk>,
        mpsc::Sender<Chunk>,
    ) {
        let mut relay = TcpRelay::new(Arc::new(LineRouter::new()), registry().0);
        relay
            .terminator
            .feed(backpressure_packet(1000, None, TcpControl::Syn, &[]));
        relay.terminator.poll(1);
        let (_, server_seq) = syn_ack_of(&relay.terminator.take_outgoing()[0]);
        let ack = server_seq.wrapping_add(1);
        relay
            .terminator
            .feed(backpressure_packet(1001, Some(ack), TcpControl::None, &[]));
        let events = relay.terminator.poll(2);
        let [TcpEvent::Established { handle, .. }] = events.as_slice() else {
            panic!("expected an established TCP connection");
        };
        let (upstream_tx, upstream_rx) = mpsc::channel(TCP_QUEUE);
        let (inbound_tx, inbound_rx) = mpsc::channel(TCP_QUEUE);
        let (id, cancellation) = relay.registry.register(ConnectionRecord::new("test"));
        relay.sessions.insert(
            *handle,
            Session {
                id,
                cancellation,
                upstream_tx: Some(upstream_tx),
                client_fin: false,
                upstream_fin: false,
                fin_sent: false,
                unacked: 0,
                writer: Arc::default(),
                last_activity: Instant::now(),
                inbound_rx,
                pending_inbound: None,
            },
        );
        (relay, *handle, ack, upstream_rx, inbound_tx)
    }

    #[tokio::test]
    async fn client_fin_drains_writer_and_still_accepts_response() {
        use tokio::io::AsyncReadExt;
        let (mut relay, handle, ack, rx, tx) = relay_with_test_session();
        let (stream, mut peer) = tokio::io::duplex(64);
        let s = &relay.sessions[&handle];
        let writer = spawn_writer(
            Box::new(znet_transport::WriteHalfConn(stream)),
            rx,
            s.writer.clone(),
            s.cancellation.clone(),
            None,
        );
        relay
            .on_packet(
                backpressure_packet(1001, Some(ack), TcpControl::Fin, b"request"),
                3,
            )
            .await
            .unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(bytes, b"request");
        assert!(relay.sessions[&handle].writer_done());
        tx.send(test_chunk(b"response")).await.unwrap();
        drop(tx);
        let packets = relay.pump(4).await.unwrap();
        assert!(packets.iter().any(|p| p.ends_with(b"response")));
        assert!(relay.sessions[&handle].upstream_fin);
    }

    #[tokio::test]
    async fn upstream_fin_keeps_writer_alive_through_time_wait() {
        use tokio::io::AsyncReadExt;
        let (mut relay, handle, ack, rx, tx) = relay_with_test_session();
        drop(tx);
        let packets = relay.pump(3).await.unwrap();
        assert!(packets.iter().any(|p| p[33] & 1 == 1));
        let s = &relay.sessions[&handle];
        assert!(s.upstream_fin && !s.cancellation.is_cancelled());
        let (stream, mut peer) = tokio::io::duplex(64);
        let writer = spawn_writer(
            Box::new(znet_transport::WriteHalfConn(stream)),
            rx,
            s.writer.clone(),
            s.cancellation.clone(),
            None,
        );
        let ack = ack.wrapping_add(1);
        relay
            .on_packet(
                backpressure_packet(1001, Some(ack), TcpControl::None, b"more"),
                4,
            )
            .await
            .unwrap();
        relay
            .on_packet(
                backpressure_packet(1005, Some(ack), TcpControl::Fin, b"tail"),
                5,
            )
            .await
            .unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(bytes, b"moretail");
        relay.pump(6).await.unwrap();
        assert_eq!(relay.active(), 0);
        assert!(relay.registry.is_empty());
    }

    #[tokio::test]
    async fn client_ack_renews_half_close_deadline() {
        let (mut relay, handle, ack, _rx, tx) = relay_with_test_session();
        tx.try_send(test_chunk(b"reply")).unwrap();
        drop(tx);
        relay.pump(3).await.unwrap();
        let session = relay.sessions.get_mut(&handle).unwrap();
        assert_eq!(session.unacked, 5);
        session.last_activity -= HALF_CLOSE_IDLE;
        let packet = backpressure_packet(1001, Some(ack.wrapping_add(5)), TcpControl::None, &[]);
        relay.on_packet(packet, 4).await.unwrap();
        assert_eq!(relay.sessions[&handle].unacked, 0);
    }

    #[tokio::test]
    async fn stalled_downlink_after_eof_is_reaped_without_sending_early_fin() {
        let (mut relay, handle, _, _rx, tx) = relay_with_test_session();
        for _ in 0..5 {
            tx.try_send(test_chunk(&[0; 16384])).unwrap();
        }
        drop(tx);
        relay.pump(3).await.unwrap();
        let session = relay.sessions.get_mut(&handle).unwrap();
        assert!(session.upstream_fin && !session.fin_sent);
        assert!(session.pending_inbound.is_some());
        session.last_activity -= HALF_CLOSE_IDLE;
        relay.pump(4).await.unwrap();
        assert_eq!(relay.active(), 0);
        assert!(relay.registry.is_empty());
    }

    #[tokio::test]
    async fn only_half_closed_idle_sessions_expire() {
        let (mut relay, handle, _ack, _rx, tx) = relay_with_test_session();
        relay.sessions.get_mut(&handle).unwrap().last_activity -= HALF_CLOSE_IDLE;
        relay.pump(3).await.unwrap();
        assert_eq!(relay.active(), 1);
        drop(tx);
        relay.pump(4).await.unwrap();
        assert_eq!(relay.active(), 1);
        relay.sessions.get_mut(&handle).unwrap().last_activity -= HALF_CLOSE_IDLE;
        relay.pump(5).await.unwrap();
        assert_eq!(relay.active(), 0);
    }

    #[tokio::test]
    async fn cancellation_interrupts_blocked_writer_and_full_downlink() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut relay, handle, _, rx, tx) = relay_with_test_session();
        let (stream, mut peer) = tokio::io::duplex(1);
        let (read, write) = tokio::io::split(stream);
        let s = &relay.sessions[&handle];
        for _ in 0..TCP_QUEUE {
            tx.try_send(test_chunk(b"x")).unwrap();
        }
        s.upstream_tx
            .as_ref()
            .unwrap()
            .try_send(test_chunk(b"blocked"))
            .unwrap();
        let writer = spawn_writer(
            Box::new(znet_transport::WriteHalfConn(write)),
            rx,
            s.writer.clone(),
            s.cancellation.clone(),
            None,
        );
        let reader = spawn_reader(
            Box::new(znet_transport::ReadHalfConn(read)),
            tx,
            s.cancellation.clone(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            peer.write_all(b"ab").await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'b');
            s.cancellation.cancel();
            // Keep the receive queue alive and full until both tasks have exited.
            reader.await.unwrap();
            writer.await.unwrap();
        })
        .await
        .unwrap();
        relay.pump(3).await.unwrap();
        assert_eq!(relay.stats().bytes_down, 0);
        assert!(relay.registry.is_empty());
    }

    #[tokio::test]
    async fn tcp_relay_applies_backpressure_until_upstream_consumes() {
        let (mut relay, handle, ack, mut upstream_rx, _inbound_tx) = relay_with_test_session();
        let mut expected = Vec::new();
        let mut seq = 1001;
        for i in 0..TCP_QUEUE as u16 {
            let data = i.to_be_bytes();
            relay
                .on_packet(
                    backpressure_packet(seq, Some(ack), TcpControl::None, &data),
                    3 + i64::from(i),
                )
                .await
                .unwrap();
            seq += data.len() as u32;
            expected.extend_from_slice(&data);
        }
        assert_eq!(upstream_rx.len(), TCP_QUEUE);

        // Buffer more than one 16 KiB read while the channel has no slots.
        let tail: Vec<u8> = (0..24 * 1024).map(|i| (i % 251) as u8).collect();
        for segment in tail.chunks(1024) {
            relay.terminator.feed(backpressure_packet(
                seq,
                Some(ack),
                TcpControl::None,
                segment,
            ));
            seq += segment.len() as u32;
        }
        relay.pump(259).await.unwrap();
        assert!(relay.sessions.contains_key(&handle));
        assert_eq!(relay.stats().bytes_up, expected.len() as u64);

        let mut received = upstream_rx.try_recv().unwrap().data;
        relay.pump(260).await.unwrap();
        assert_eq!(upstream_rx.len(), TCP_QUEUE);
        assert_eq!(relay.stats().bytes_up, (expected.len() + 16 * 1024) as u64);
        assert!(relay.sessions.contains_key(&handle));

        while let Ok(chunk) = upstream_rx.try_recv() {
            received.extend(chunk.data);
        }
        relay.pump(261).await.unwrap();
        received.extend(upstream_rx.try_recv().unwrap().data);
        assert!(upstream_rx.try_recv().is_err());
        expected.extend(tail);
        assert_eq!(received, expected);
        assert_eq!(relay.active(), 1);
    }

    #[tokio::test]
    async fn tcp_relay_reclaims_session_when_upstream_writer_exits() {
        let (mut relay, handle, _, upstream_rx, _inbound_tx) = relay_with_test_session();
        let session = &relay.sessions[&handle];
        let cancellation = Arc::clone(&session.cancellation);
        for _ in 0..TCP_QUEUE {
            session
                .upstream_tx
                .as_ref()
                .unwrap()
                .try_send(test_chunk(&[0]))
                .unwrap();
        }
        relay.pump(3).await.unwrap();
        assert_eq!(relay.active(), 1);

        drop(upstream_rx);
        relay.pump(4).await.unwrap();
        assert_eq!(relay.active(), 0);
        assert_eq!(relay.terminator.established_count(), 0);
        assert_eq!(relay.stats().closed, 1);
        assert!(relay.registry.is_empty());
        assert!(cancellation.is_cancelled());

        let syn = backpressure_packet(2000, None, TcpControl::Syn, &[]);
        assert_eq!(relay.on_packet(syn, 5).await.unwrap().len(), 1);
        assert_eq!(relay.pending(), 1);
    }

    #[tokio::test]
    async fn tcp_relay_closes_when_line_cannot_dial() {
        // 线路表为空：拨号必然失败，连接必须被正常关闭而不是挂死。
        let (registry, _purge) = registry();
        let mut relay = TcpRelay::new(Arc::new(LineRouter::new()), Arc::clone(&registry));

        let client_port = 42_000u16;
        let syn = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            5000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(syn, 1).await.unwrap();
        let (_, server_seq) = syn_ack_of(&outgoing[0]);
        let ack = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            5001,
            Some(server_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        let mut outgoing = relay.on_packet(ack, 2).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while relay.stats().dial_failures == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed dial completes");
        outgoing.extend(relay.pump(3).await.unwrap());
        assert_eq!(relay.stats().dial_failures, 1);
        assert!(registry.is_empty());
        assert_eq!(relay.active(), 0);
        // 拨号失败要产生关闭帧（FIN/RST）：再推进一次时间后必须能看到下行报文，
        // 不能静默丢包让客户端一直等。
        outgoing.extend(relay.pump(4).await.unwrap());
        assert!(!outgoing.is_empty());
    }

    #[tokio::test]
    async fn process_lookup_timeout_falls_back_and_forwards_tcp() {
        use crate::pipeline::{SceneRouter, SharedDns};
        use znet_core::SceneRuleGroup;
        use znet_platform::{PlatformError, ProcessMatch, ProcessResolver, SocketKey};
        use znet_proxy::rules::{RuleEngine, RuleTable};

        struct BlockedResolver {
            entered: Arc<tokio::sync::Notify>,
            release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }

        impl ProcessResolver for BlockedResolver {
            fn resolve(&self, _: &SocketKey) -> Result<Option<ProcessMatch>, PlatformError> {
                self.entered.notify_one();
                let _ = self.release.lock().unwrap().recv();
                Ok(Some(ProcessMatch::new(42, "Browser", "/bin/browser")))
            }
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        // Dropping the sender also releases the worker if an assertion fails.
        let (release, blocked) = std::sync::mpsc::channel();
        let groups = [
            SceneRuleGroup::enabled("browser", "Browser", "proxy")
                .with_rules(["PROCESS-NAME,Browser"]),
            SceneRuleGroup::enabled("ip", "IP fallback", "direct")
                .with_rules(["IP-CIDR,1.2.3.4/32"]),
        ];
        let scene_router = Arc::new(SceneRouter::new(
            Arc::new(RuleEngine::new(RuleTable::compile(&groups, None).unwrap())),
            Arc::new(BlockedResolver {
                entered: Arc::clone(&entered),
                release: std::sync::Mutex::new(blocked),
            }),
            Arc::new(SharedDns::with_settings(60, 128, &[])),
        ));
        let transport = transport();
        spawn_echo(&transport, "1.2.3.4:443".parse().unwrap()).await;
        let mut router = LineRouter::new();
        router.insert("direct", Line::direct(transport));
        let (registry, _) = registry();
        let mut relay = TcpRelay::new(Arc::new(router), Arc::clone(&registry))
            .with_scene_router(Arc::clone(&scene_router));
        relay.process_lookup_timeout = Duration::from_millis(100);

        let client_port = 43_002;
        let syn = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(syn, 1).await.unwrap();
        let (_, server_seq) = syn_ack_of(&outgoing[0]);
        let ack = Some(server_seq.wrapping_add(1));
        let packet = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            ack,
            TcpControl::None,
            &[],
        );
        relay.on_packet(packet, 2).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("TCP routing must attempt the process lookup");

        tokio::time::timeout(Duration::from_secs(2), async {
            while relay.stats().established == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("TCP must establish while the process resolver is still blocked");
        assert_eq!(scene_router.process_lookup_errors(), 1);
        assert_eq!(relay.stats().dial_failures, 0);
        let records = registry.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].scene.as_deref(), Some("ip"));
        assert_eq!(records[0].outbound.as_deref(), Some("direct"));

        let message = b"forwarded after process lookup timeout";
        let data = build_tcp(
            CLIENT,
            SERVER,
            client_port,
            SERVER_PORT,
            1001,
            ack,
            TcpControl::None,
            message,
        );
        relay.on_packet(data, 3).await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tick = 4;
            while received.len() < message.len() {
                received.extend(payloads(&relay.pump(tick).await.unwrap()).concat());
                tick += 1;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("fallback route must relay data in both directions");
        assert_eq!(received, message);
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn hanging_dial_does_not_block_another_tcp_connection() {
        let slow: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let fast: SocketAddr = "1.2.3.5:443".parse().unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let transport: Arc<dyn Transport> = Arc::new(HangingDialTransport {
            inner: MockTransport::new(),
            slow,
            entered: Arc::clone(&entered),
        });
        spawn_echo(&transport, fast).await;
        let mut router = LineRouter::new();
        router.insert("direct", Line::direct(transport));
        router.set_default("direct");
        let (registry, _) = registry();
        let mut relay = TcpRelay::new(Arc::new(router), registry);

        let slow_syn = build_tcp(
            CLIENT,
            SERVER,
            43_000,
            SERVER_PORT,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = relay.on_packet(slow_syn, 1).await.unwrap();
        let (_, slow_seq) = syn_ack_of(&outgoing[0]);
        let slow_ack = build_tcp(
            CLIENT,
            SERVER,
            43_000,
            SERVER_PORT,
            1001,
            Some(slow_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        tokio::time::timeout(Duration::from_secs(1), relay.on_packet(slow_ack, 2))
            .await
            .expect("slow connection must not block on_packet")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("slow dial entered");

        let fast_server = (1, 2, 3, 5);
        let fast_syn = build_tcp(
            CLIENT,
            fast_server,
            43_001,
            SERVER_PORT,
            2000,
            None,
            TcpControl::Syn,
            &[],
        );
        let outgoing = tokio::time::timeout(Duration::from_secs(1), relay.on_packet(fast_syn, 3))
            .await
            .expect("second SYN must not block")
            .unwrap();
        let (_, fast_seq) = syn_ack_of(&outgoing[0]);
        let fast_ack = build_tcp(
            CLIENT,
            fast_server,
            43_001,
            SERVER_PORT,
            2001,
            Some(fast_seq.wrapping_add(1)),
            TcpControl::None,
            &[],
        );
        tokio::time::timeout(Duration::from_secs(1), relay.on_packet(fast_ack, 4))
            .await
            .expect("second ACK must not block")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while relay.stats().established == 0 {
                relay.pump(5).await.unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fast connection establishes while slow dial hangs");
        assert_eq!(relay.active(), 2);
    }

    #[tokio::test]
    async fn udp_relay_round_trips_through_nat() {
        let transport = transport();
        let echo_addr: SocketAddr = "1.2.3.4:53".parse().unwrap();
        spawn_udp_echo(&transport, echo_addr).await;

        let mut relay = UdpRelay::new(Arc::clone(&transport));
        let client: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let datagram = parse_udp(&build_udp(client, echo_addr, b"dns query").unwrap()).unwrap();
        assert_eq!(relay.outbound(&datagram, 1).await.unwrap(), 9);
        assert_eq!(relay.sessions(), 1);

        let key = UdpKey::new(client, echo_addr);
        let packet = relay.inbound(key, 2).await.unwrap();
        let parsed = parse_udp(&packet).unwrap();
        assert_eq!(parsed.payload, b"dns query");
        assert_eq!(parsed.src, echo_addr);
        assert_eq!(parsed.dst, client);
        assert_eq!(relay.stats(), (1, 1));
        assert!(relay.local_endpoint(&key).is_some());

        // 空闲回收：超过默认 120s 的会话必须被清掉。
        assert_eq!(relay.purge_idle(200_000), 1);
        assert_eq!(relay.sessions(), 0);
        assert!(relay.inbound(key, 200_001).await.is_err());
    }

    async fn spawn_udp_echo(transport: &Arc<dyn Transport>, addr: SocketAddr) {
        let mut socket = transport
            .bind_udp(Endpoint::direct(addr))
            .await
            .expect("bind udp echo");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((0, _)) | Err(_) => return,
                    Ok((n, from)) => {
                        if socket.send_to(&buf[..n], from).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
}
