//! 出口多端口分发与准入控制。
//!
//! 场景（见 `ARCHITECTURE.md` §2.3）：一台桌面机同时共享多条本地线路时，
//! 按**每条可共享线路映射独立虚拟端口**暴露——例如
//!
//! ```text
//! vip:1080 → 默认出站（SOCKS5）
//! vip:1081 → 桥接本机 docker-atrust
//! vip:8080 → HTTP CONNECT
//! ```
//!
//! 共享出去的是公司内网入口，**不能裸奔**：每条线路都带一份 [`ExitAcl`]，
//! 在协议握手之前先按对端虚拟 IP 过滤，并可选要求 SOCKS5 用户名密码或
//! HTTP `Proxy-Authorization`。默认策略是「仅本机回环」，因此忘记配置时
//! 故障方向是「远端连不上」，而不是「公司内网被同网段任意设备借用」。

use std::net::IpAddr;
use std::sync::Arc;

use tokio::task::JoinHandle;
use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_transport::{BoxStreamAcceptor, BoxStreamConn, StreamAcceptor, Transport};

use crate::http::{HttpConnectServer, ProxyAuth};
use crate::rules::IpCidr;
use crate::socks5::{Auth, Socks5Server};

/// 出口协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitProtocol {
    /// 标准 SOCKS5（TCP CONNECT + UDP ASSOCIATE）。
    Socks5,
    /// HTTP CONNECT。
    HttpConnect,
}

/// 出口凭据（用户名 / 密码）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCredential {
    pub username: String,
    pub password: String,
}

impl ExitCredential {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// 出口准入控制。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitAcl {
    /// 允许任意对端（仅用于明确可信的私有网络）。
    allow_any: bool,
    /// 允许本机回环（默认开启，便于本机调试与既有测试）。
    allow_loopback: bool,
    /// 对端虚拟 IP 白名单（单 IP 或 CIDR）。
    peers: Vec<IpCidr>,
    credential: Option<ExitCredential>,
}

impl ExitAcl {
    /// 默认策略：只允许本机回环，必须显式放开远端。
    pub fn loopback_only() -> Self {
        Self {
            allow_any: false,
            allow_loopback: true,
            peers: Vec::new(),
            credential: None,
        }
    }

    /// 拒绝所有对端（含回环）。
    pub fn deny_all() -> Self {
        Self {
            allow_loopback: false,
            ..Self::default()
        }
    }

    /// 允许任意对端；共享到组网时必须再配凭据。
    pub fn allow_any() -> Self {
        Self {
            allow_any: true,
            ..Self::default()
        }
    }

    /// 白名单若干对端（IP 或 CIDR）。
    pub fn with_peers<I, S>(mut self, peers: I) -> NetResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for peer in peers {
            self.push_peer(peer.as_ref())?;
        }
        Ok(self)
    }

    /// 追加一条白名单（IP 或 CIDR）。
    pub fn push_peer(&mut self, peer: &str) -> NetResult<()> {
        let peer = peer.trim();
        if peer.is_empty() {
            return Err(NetError::Config("empty exit peer".into()));
        }
        let cidr = if peer.contains('/') {
            IpCidr::parse(peer)?
        } else {
            let ip: IpAddr = peer
                .parse()
                .map_err(|_| NetError::Config(format!("invalid exit peer {peer:?}")))?;
            IpCidr::parse(&match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            })?
        };
        if !self.peers.contains(&cidr) {
            self.peers.push(cidr);
        }
        Ok(())
    }

    /// 可选凭据。
    pub fn with_credential(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.credential = Some(ExitCredential::new(username, password));
        self
    }

    /// 单个 IP 是否被准入。
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allow_any
            || (self.allow_loopback && ip.is_loopback())
            || self.peers.iter().any(|cidr| cidr.contains(ip))
    }

    /// 校验对端。`Target::Domain` 没有可信 IP，直接拒绝。
    pub fn check_peer(&self, peer: &Target) -> NetResult<()> {
        let ip = match peer {
            Target::Ip(addr) => addr.ip(),
            Target::Domain { host, .. } => {
                return Err(NetError::Auth(format!(
                    "exit requires a peer IP but got domain {host:?}"
                )))
            }
        };
        if self.allows_ip(ip) {
            Ok(())
        } else {
            Err(NetError::Auth(format!(
                "peer {ip} is not allowed to use this shared exit"
            )))
        }
    }

    pub fn credential(&self) -> Option<&ExitCredential> {
        self.credential.as_ref()
    }

    pub fn peers(&self) -> &[IpCidr] {
        &self.peers
    }

    pub fn is_allow_any(&self) -> bool {
        self.allow_any
    }

    /// 转成 SOCKS5 认证配置；未配置凭据即无认证。
    pub fn socks5_auth(&self) -> Auth {
        match &self.credential {
            Some(credential) => Auth::UsernamePassword {
                username: credential.username.clone(),
                password: credential.password.clone(),
            },
            None => Auth::None,
        }
    }

    /// 转成 HTTP CONNECT 认证配置。
    pub fn http_auth(&self) -> Option<ProxyAuth> {
        self.credential
            .as_ref()
            .map(|credential| ProxyAuth::new(&credential.username, &credential.password))
    }
}

/// 一条出口线路。
#[derive(Debug, Clone)]
pub struct ExitRoute {
    /// 监听的虚拟端点（通常是 EasyTier VIP:端口）。
    pub listen: Endpoint,
    pub protocol: ExitProtocol,
    /// SOCKS5 认证方式；HTTP CONNECT 使用 `acl.http_auth()`。
    pub auth: Auth,
    /// 对端准入。
    pub acl: ExitAcl,
}

impl ExitRoute {
    pub fn socks5(listen: Endpoint) -> Self {
        Self {
            listen,
            protocol: ExitProtocol::Socks5,
            auth: Auth::None,
            acl: ExitAcl::loopback_only(),
        }
    }

    pub fn http_connect(listen: Endpoint) -> Self {
        Self {
            listen,
            protocol: ExitProtocol::HttpConnect,
            auth: Auth::None,
            acl: ExitAcl::loopback_only(),
        }
    }

    /// 覆盖 SOCKS5 认证配置（优先级高于 ACL 凭据）。
    pub fn with_auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    /// 设置准入策略。
    pub fn with_acl(mut self, acl: ExitAcl) -> Self {
        self.acl = acl;
        self
    }

    /// 共享到组网的便捷入口：白名单 + 凭据。
    pub fn shared(mut self, peers: &[&str], username: &str, password: &str) -> NetResult<Self> {
        let mut acl = ExitAcl::loopback_only();
        for peer in peers {
            acl.push_peer(peer)?;
        }
        acl = acl.with_credential(username, password);
        self.acl = acl;
        Ok(self)
    }

    fn effective_auth(&self) -> Auth {
        match self.auth {
            Auth::None => self.acl.socks5_auth(),
            _ => self.auth.clone(),
        }
    }
}

/// 在协议握手前按 ACL 过滤对端的接受器。
struct AclAcceptor {
    inner: BoxStreamAcceptor,
    acl: ExitAcl,
}

impl StreamAcceptor for AclAcceptor {
    fn accept(
        &mut self,
    ) -> znet_transport::BoxFuture<'_, std::io::Result<(BoxStreamConn, Target)>> {
        Box::pin(async move {
            loop {
                let (conn, peer) = self.inner.accept().await?;
                if self.acl.check_peer(&peer).is_ok() {
                    return Ok((conn, peer));
                }
                // 未准入：直接丢弃连接，继续接受下一条。
                drop(conn);
            }
        })
    }

    fn local_endpoint(&self) -> Option<Endpoint> {
        self.inner.local_endpoint()
    }
}

/// 出口多端口分发器。
pub struct ExitDispatcher {
    transport: Arc<dyn Transport>,
    routes: Vec<ExitRoute>,
}

impl ExitDispatcher {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            routes: Vec::new(),
        }
    }

    /// 登记一条出口线路。同一个端口只能登记一次。
    pub fn register(&mut self, route: ExitRoute) -> NetResult<()> {
        let port = route.listen.port();
        if self
            .routes
            .iter()
            .any(|existing| existing.listen.port() == port)
        {
            return Err(NetError::Config(format!(
                "exit port {port} is already registered"
            )));
        }
        self.routes.push(route);
        Ok(())
    }

    /// 已登记的线路。
    pub fn routes(&self) -> &[ExitRoute] {
        &self.routes
    }

    /// 按端口查找线路。
    pub fn route_for_port(&self, port: u16) -> Option<&ExitRoute> {
        self.routes.iter().find(|route| route.listen.port() == port)
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// 绑定所有出口端口并启动服务，返回后台任务句柄。
    ///
    /// 每条连接在交给协议实现之前先过 ACL；未准入的连接被静默丢弃。
    pub async fn spawn_all(self: &Arc<Self>) -> NetResult<Vec<JoinHandle<()>>> {
        let mut handles = Vec::with_capacity(self.routes.len());
        for route in &self.routes {
            let acceptor = self.transport.listen(route.listen).await?;
            let guarded = Box::new(AclAcceptor {
                inner: acceptor,
                acl: route.acl.clone(),
            }) as BoxStreamAcceptor;
            let transport = Arc::clone(&self.transport);
            let handle = match route.protocol {
                ExitProtocol::Socks5 => {
                    let server = Arc::new(Socks5Server::new(transport, route.effective_auth()));
                    tokio::spawn(async move {
                        let _ = server.serve(guarded).await;
                    })
                }
                ExitProtocol::HttpConnect => {
                    let server = Arc::new(
                        HttpConnectServer::new(transport).with_auth(route.acl.http_auth()),
                    );
                    tokio::spawn(async move {
                        let _ = server.serve(guarded).await;
                    })
                }
            };
            handles.push(handle);
        }
        Ok(handles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    fn peer(raw: &str) -> Target {
        Target::Ip(SocketAddr::new(ip(raw), 12345))
    }

    #[test]
    fn default_acl_allows_loopback_but_not_overlay_peers() {
        let acl = ExitAcl::loopback_only();
        assert!(acl.check_peer(&peer("127.0.0.1")).is_ok());
        assert!(acl.check_peer(&peer("::1")).is_ok());
        assert!(matches!(
            acl.check_peer(&peer("10.144.0.7")),
            Err(NetError::Auth(_))
        ));
    }

    #[test]
    fn deny_all_blocks_even_loopback() {
        let acl = ExitAcl::deny_all();
        assert!(!acl.allows_ip(Ipv4Addr::LOCALHOST.into()));
        assert!(acl.check_peer(&peer("127.0.0.1")).is_err());
    }

    #[test]
    fn allow_any_admits_arbitrary_peers() {
        let acl = ExitAcl::allow_any();
        assert!(acl.allows_ip(ip("203.0.113.9")));
        assert!(acl.is_allow_any());
    }

    #[test]
    fn whitelist_supports_single_ips_and_cidrs() {
        let acl = ExitAcl::loopback_only()
            .with_peers(["10.144.0.7", "192.168.50.0/24", "fd00::/64"])
            .unwrap();
        assert!(acl.allows_ip(ip("10.144.0.7")));
        assert!(!acl.allows_ip(ip("10.144.0.8")));
        assert!(acl.allows_ip(ip("192.168.50.23")));
        assert!(!acl.allows_ip(ip("192.168.51.23")));
        assert!(acl.allows_ip(ip("fd00::1")));
        assert!(!acl.allows_ip(ip("fd01::1")));
        assert_eq!(acl.peers().len(), 3);
    }

    #[test]
    fn duplicate_peers_are_deduplicated() {
        let acl = ExitAcl::loopback_only()
            .with_peers(["10.0.0.1", "10.0.0.1", "10.0.0.1/32"])
            .unwrap();
        assert_eq!(acl.peers().len(), 1);
    }

    #[test]
    fn invalid_peers_are_rejected() {
        let mut acl = ExitAcl::loopback_only();
        assert!(acl.push_peer("").is_err());
        assert!(acl.push_peer("not-an-ip").is_err());
        assert!(acl.push_peer("10.0.0.0/99").is_err());
    }

    #[test]
    fn domain_peers_are_rejected_as_untrusted() {
        let acl = ExitAcl::allow_any();
        let domain = Target::domain("attacker.example", 1080).unwrap();
        assert!(matches!(acl.check_peer(&domain), Err(NetError::Auth(_))));
    }

    #[test]
    fn credentials_map_to_socks5_and_http_auth() {
        let acl = ExitAcl::loopback_only().with_credential("peer", "s3cret");
        assert_eq!(
            acl.socks5_auth(),
            Auth::UsernamePassword {
                username: "peer".into(),
                password: "s3cret".into(),
            }
        );
        let http = acl.http_auth().unwrap();
        assert_eq!(http.username, "peer");
        assert_eq!(http.password, "s3cret");
        assert_eq!(acl.credential().unwrap().username, "peer");
    }

    #[test]
    fn without_credential_auth_is_none() {
        let acl = ExitAcl::loopback_only();
        assert_eq!(acl.socks5_auth(), Auth::None);
        assert!(acl.http_auth().is_none());
    }

    #[test]
    fn route_effective_auth_prefers_explicit_auth() {
        let route = ExitRoute::socks5(Endpoint::loopback(1080))
            .with_acl(ExitAcl::loopback_only().with_credential("acl-user", "acl-pass"))
            .with_auth(Auth::UsernamePassword {
                username: "explicit".into(),
                password: "pass".into(),
            });
        assert_eq!(
            route.effective_auth(),
            Auth::UsernamePassword {
                username: "explicit".into(),
                password: "pass".into(),
            }
        );

        let route = ExitRoute::socks5(Endpoint::loopback(1080))
            .with_acl(ExitAcl::loopback_only().with_credential("acl-user", "acl-pass"));
        assert_eq!(
            route.effective_auth(),
            Auth::UsernamePassword {
                username: "acl-user".into(),
                password: "acl-pass".into(),
            }
        );
    }

    #[test]
    fn shared_builder_whitelists_and_sets_credentials() {
        let route = ExitRoute::socks5(Endpoint::overlay(ip("10.144.0.1"), 1080))
            .shared(&["10.144.0.7", "10.144.0.0/24"], "peer", "pw")
            .unwrap();
        assert!(route.acl.check_peer(&peer("10.144.0.7")).is_ok());
        assert!(route.acl.check_peer(&peer("10.200.0.1")).is_err());
        assert!(matches!(
            route.effective_auth(),
            Auth::UsernamePassword { .. }
        ));
    }

    #[test]
    fn register_rejects_duplicate_ports() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut dispatcher = ExitDispatcher::new(transport);
        dispatcher
            .register(ExitRoute::socks5(Endpoint::overlay(
                "10.144.0.1".parse().unwrap(),
                1080,
            )))
            .unwrap();
        let err = dispatcher
            .register(ExitRoute::http_connect(Endpoint::overlay(
                "10.144.0.1".parse().unwrap(),
                1080,
            )))
            .unwrap_err();
        assert!(matches!(err, NetError::Config(_)));
        assert_eq!(dispatcher.len(), 1);
    }

    #[test]
    fn route_lookup_by_port() {
        let transport: Arc<dyn Transport> = Arc::new(znet_transport::MockTransport::new());
        let mut dispatcher = ExitDispatcher::new(transport);
        dispatcher
            .register(ExitRoute::socks5(Endpoint::loopback(1080)))
            .unwrap();
        dispatcher
            .register(ExitRoute::http_connect(Endpoint::loopback(8080)))
            .unwrap();
        assert_eq!(
            dispatcher.route_for_port(1080).map(|r| r.protocol),
            Some(ExitProtocol::Socks5)
        );
        assert_eq!(
            dispatcher.route_for_port(8080).map(|r| r.protocol),
            Some(ExitProtocol::HttpConnect)
        );
        assert!(dispatcher.route_for_port(9999).is_none());
        assert!(!dispatcher.is_empty());
    }

    #[test]
    fn ipv6_loopback_and_whitelist_work() {
        let acl = ExitAcl::deny_all().with_peers(["fd00::/64"]).unwrap();
        assert!(acl.allows_ip(Ipv6Addr::LOCALHOST.into()) == false);
        assert!(acl.allows_ip(ip("fd00::abcd")));
    }
}
