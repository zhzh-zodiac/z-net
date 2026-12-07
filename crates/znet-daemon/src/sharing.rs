//! 单机多端口共享编排。
//!
//! 当前 `znetd` 使用 `daemon.shared_exits` 配置出口，由 `exit_server.rs`
//! 提供监听服务，并通过 `sharing.acl` 控制访问。`SharingPlan` 仅作为库级兼容层保留。
//!
//! 一台桌面机同时共享多条本地线路时，按**每条可共享线路映射独立虚拟端口**
//! 暴露（`ARCHITECTURE.md` §2.3）：
//!
//! ```text
//! <vip>:1080 → 默认出站（本机直连 + 场景规则已在客户端做完）
//! <vip>:1081 → 桥接本机 docker-atrust（127.0.0.1:1080 SOCKS5）
//! ```
//!
//! 分流规则统一留在客户端，出口机不做二次规则分流；本模块只负责
//! 「端口 → 线路（是否经上游 SOCKS5 中转）」的编排与校验。
//!
//! ## 桥接怎么实现
//!
//! `znet-proxy` 的 `Socks5Server` 只认 [`Transport`]，因此把「上游 SOCKS5」
//! 包成一层 [`Transport`]（[`Socks5UpstreamTransport`]）：它的 `dial` 走
//! [`Socks5Client`]，其余操作显式不支持。这样桥接端口复用同一份
//! `Socks5Server`，不需要在 daemon 里重写一遍 SOCKS5 握手。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::{json, Value};
use znet_core::{Endpoint, NetError, NetResult, Target};
use znet_proxy::{Auth, ExitDispatcher, ExitProtocol, ExitRoute, Socks5Client};
use znet_transport::{BoxFuture, BoxStreamAcceptor, BoxStreamConn, Transport};

/// 默认出站的共享端口。
pub const DEFAULT_SHARE_PORT: u16 = 1080;
/// 桥接本机 `docker-atrust` 的共享端口。
pub const ATRUST_SHARE_PORT: u16 = 1081;
/// 本机 `docker-atrust` 默认 SOCKS5 监听地址。
pub const ATRUST_DEFAULT_LISTEN: &str = "127.0.0.1:1080";

/// 一条可共享线路。
#[derive(Debug, Clone)]
pub struct SharedLine {
    /// 线路名（客户端配置里引用的名字，如 `default` / `atrust`）。
    pub name: String,
    /// 出口机上监听的虚拟端点。
    pub listen: Endpoint,
    /// 对端使用的协议。
    pub protocol: ExitProtocol,
    /// 上游 SOCKS5；`Some` 表示这是一条桥接线路。
    pub upstream: Option<Endpoint>,
    /// 服务端认证方式。
    pub auth: Auth,
}

impl SharedLine {
    /// 默认出站（不经上游，直接按目标直连）。
    pub fn direct(name: impl Into<String>, listen: Endpoint) -> Self {
        Self {
            name: name.into(),
            listen,
            protocol: ExitProtocol::Socks5,
            upstream: None,
            auth: Auth::None,
        }
    }

    /// HTTP CONNECT 型共享线路。
    pub fn http_connect(name: impl Into<String>, listen: Endpoint) -> Self {
        Self {
            protocol: ExitProtocol::HttpConnect,
            ..Self::direct(name, listen)
        }
    }

    /// 桥接一条上游 SOCKS5（本机 `docker-atrust`）。
    pub fn bridge(name: impl Into<String>, listen: Endpoint, upstream: Endpoint) -> Self {
        Self {
            upstream: Some(upstream),
            ..Self::direct(name, listen)
        }
    }

    /// 带上对端认证。
    pub fn with_auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    /// 是否桥接上游。
    pub fn is_bridge(&self) -> bool {
        self.upstream.is_some()
    }

    /// 端口。
    pub fn port(&self) -> u16 {
        self.listen.port()
    }

    /// 展示用描述。
    pub fn describe(&self) -> Value {
        json!({
            "name": self.name,
            "listen": self.listen.to_string(),
            "port": self.port(),
            "protocol": match self.protocol {
                ExitProtocol::Socks5 => "socks5",
                ExitProtocol::HttpConnect => "http-connect",
            },
            "upstream": self.upstream.map(|endpoint| endpoint.to_string()),
        })
    }
}

/// 单机共享编排结果。
#[derive(Debug, Clone)]
pub struct SharingPlan {
    /// 本机（出口机）的 EasyTier VIP。
    vip: IpAddr,
    lines: Vec<SharedLine>,
    /// 对端准入（白名单 + 凭据）；默认只允许本机回环。
    acl: znet_proxy::exit::ExitAcl,
}

impl SharingPlan {
    /// 空编排：只指定 VIP，线路由配置逐条追加。
    pub fn new(vip: IpAddr) -> Self {
        Self {
            vip,
            lines: Vec::new(),
            acl: znet_proxy::exit::ExitAcl::loopback_only(),
        }
    }

    /// 默认编排：`vip:1080` 默认出站 + `vip:1081` 桥接 `127.0.0.1:1080`。
    pub fn for_host(vip: IpAddr) -> Self {
        let atrust: Endpoint = Endpoint::direct(
            ATRUST_DEFAULT_LISTEN
                .parse::<SocketAddr>()
                .expect("static atrust address is valid"),
        );
        Self {
            vip,
            lines: vec![
                SharedLine::direct("default", Endpoint::overlay(vip, DEFAULT_SHARE_PORT)),
                SharedLine::bridge("atrust", Endpoint::overlay(vip, ATRUST_SHARE_PORT), atrust),
            ],
            acl: znet_proxy::exit::ExitAcl::loopback_only(),
        }
    }

    /// 设置出口准入控制（对端白名单 / 凭据）。
    pub fn with_acl(mut self, acl: znet_proxy::exit::ExitAcl) -> Self {
        self.acl = acl;
        self
    }

    /// 当前准入控制。
    pub fn acl(&self) -> &znet_proxy::exit::ExitAcl {
        &self.acl
    }

    /// 追加一条线路；端口重复直接报错（对端无法区分两条线路）。
    pub fn with_line(mut self, line: SharedLine) -> NetResult<Self> {
        if self
            .lines
            .iter()
            .any(|existing| existing.port() == line.port())
        {
            return Err(NetError::Config(format!(
                "shared port {} is already used by line {:?}",
                line.port(),
                self.lines
                    .iter()
                    .find(|existing| existing.port() == line.port())
                    .map(|existing| existing.name.as_str())
                    .unwrap_or("?")
            )));
        }
        if line.name.trim().is_empty() {
            return Err(NetError::Config(
                "shared line name must not be empty".into(),
            ));
        }
        self.lines.push(line);
        Ok(self)
    }

    /// VIP。
    pub fn vip(&self) -> IpAddr {
        self.vip
    }

    /// 全部线路。
    pub fn lines(&self) -> &[SharedLine] {
        &self.lines
    }

    /// 桥接线路。
    pub fn bridged(&self) -> Vec<&SharedLine> {
        self.lines.iter().filter(|line| line.is_bridge()).collect()
    }

    /// 按端口查线路。
    pub fn line_for_port(&self, port: u16) -> Option<&SharedLine> {
        self.lines.iter().find(|line| line.port() == port)
    }

    /// 已占用的端口。
    pub fn ports(&self) -> Vec<u16> {
        self.lines.iter().map(SharedLine::port).collect()
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// 转成 `znet-proxy` 的出口路由（供 `ExitDispatcher::register`）。
    ///
    /// 只用于**不经上游**的线路：桥接线路必须挂在
    /// [`Socks5UpstreamTransport`] 上，由 [`SharingPlan::dispatchers`] 装配。
    pub fn exit_routes(&self) -> Vec<ExitRoute> {
        self.lines
            .iter()
            .filter(|line| !line.is_bridge())
            .map(|line| {
                let route = match line.protocol {
                    ExitProtocol::Socks5 => ExitRoute::socks5(line.listen),
                    ExitProtocol::HttpConnect => ExitRoute::http_connect(line.listen),
                };
                route
                    .with_auth(line.auth.clone())
                    .with_acl(self.acl.clone())
            })
            .collect()
    }

    /// 为每条线路各装配一个 [`ExitDispatcher`]。
    ///
    /// 每条线路单独一个 dispatcher 的原因是传输实现不同：默认出站直接用
    /// 物理 / 覆盖网传输，桥接线路必须经 [`Socks5UpstreamTransport`]。
    pub fn dispatchers(&self, os: Arc<dyn Transport>) -> Vec<SharedDispatcher> {
        self.lines
            .iter()
            .map(|line| {
                let transport: Arc<dyn Transport> = match line.upstream {
                    Some(upstream) => Arc::new(Socks5UpstreamTransport::new(
                        Arc::clone(&os),
                        upstream,
                        line.auth.clone(),
                    )),
                    None => Arc::clone(&os),
                };
                let mut dispatcher = ExitDispatcher::new(transport);
                let route = match line.protocol {
                    ExitProtocol::Socks5 => ExitRoute::socks5(line.listen),
                    ExitProtocol::HttpConnect => ExitRoute::http_connect(line.listen),
                };
                // 只有 SOCKS5 线路用得上认证；端口已校验过唯一性，这里不会失败。
                let _ = dispatcher.register(
                    route
                        .with_auth(line.auth.clone())
                        .with_acl(self.acl.clone()),
                );
                SharedDispatcher {
                    line: line.clone(),
                    dispatcher: Arc::new(dispatcher),
                }
            })
            .collect()
    }

    /// 展示信息（`status` / CLI）。
    pub fn describe(&self) -> Value {
        json!({
            "vip": self.vip.to_string(),
            "lines": self.lines.iter().map(SharedLine::describe).collect::<Vec<_>>(),
        })
    }
}

/// 一条线路与它的分发器。
#[derive(Clone)]
pub struct SharedDispatcher {
    pub line: SharedLine,
    pub dispatcher: Arc<ExitDispatcher>,
}

/// 把「上游 SOCKS5」伪装成 [`Transport`]。
///
/// `dial` 走 [`Socks5Client`]（域名目标用 `ATYP=3` 透传给上游解析），
/// `listen` / `bind_udp` 显式不支持——反向监听上游没有意义，静默失败会让
/// 配置错误推迟到运行期才暴露。
pub struct Socks5UpstreamTransport {
    inner: Arc<dyn Transport>,
    proxy: Endpoint,
    auth: Auth,
}

impl Socks5UpstreamTransport {
    /// 构造。
    pub fn new(inner: Arc<dyn Transport>, proxy: Endpoint, auth: Auth) -> Self {
        Self { inner, proxy, auth }
    }

    /// 上游端点。
    pub fn proxy(&self) -> Endpoint {
        self.proxy
    }

    /// 把 `Endpoint` 转成拨号目标（覆盖网 VIP 也按 IP 目标交给上游）。
    fn target_of(endpoint: Endpoint) -> Target {
        Target::Ip(SocketAddr::new(endpoint.ip(), endpoint.port()))
    }
}

impl Transport for Socks5UpstreamTransport {
    fn name(&self) -> &str {
        "socks5-upstream"
    }

    fn dial(&self, dst: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamConn>> {
        Box::pin(async move {
            let client = Socks5Client::new(Arc::clone(&self.inner), self.proxy, self.auth.clone());
            client.connect(&Self::target_of(dst)).await
        })
    }

    fn listen(&self, _local: Endpoint) -> BoxFuture<'_, NetResult<BoxStreamAcceptor>> {
        Box::pin(async move {
            Err(NetError::Unsupported(
                "socks5 upstream transport cannot listen".into(),
            ))
        })
    }

    fn bind_udp(
        &self,
        _local: Endpoint,
    ) -> BoxFuture<'_, NetResult<Box<dyn znet_transport::Datagram>>> {
        Box::pin(async move {
            Err(NetError::Unsupported(
                "socks5 upstream transport has no udp relay yet".into(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use znet_core::Target;
    use znet_proxy::Socks5Server;
    use znet_transport::{MockTransport, StreamAcceptor};

    fn vip() -> IpAddr {
        "10.144.0.5".parse().unwrap()
    }

    fn transport() -> Arc<dyn Transport> {
        Arc::new(MockTransport::new())
    }

    #[test]
    fn default_plan_exposes_default_and_atrust_ports() {
        let plan = SharingPlan::for_host(vip());
        assert_eq!(plan.ports(), vec![1080, 1081]);
        assert_eq!(plan.len(), 2);
        assert!(!plan.is_empty());

        let default = plan.line_for_port(1080).unwrap();
        assert_eq!(default.name, "default");
        assert!(!default.is_bridge());

        let atrust = plan.line_for_port(1081).unwrap();
        assert!(atrust.is_bridge());
        assert_eq!(
            atrust.upstream,
            Some(Endpoint::direct(
                "127.0.0.1:1080".parse::<SocketAddr>().unwrap(),
            ))
        );
        assert_eq!(plan.bridged().len(), 1);
        assert_eq!(
            plan.exit_routes().len(),
            1,
            "bridge route is not a direct exit"
        );
    }

    #[test]
    fn duplicate_ports_and_empty_names_are_rejected() {
        let plan = SharingPlan::for_host(vip());
        let err = plan
            .clone()
            .with_line(SharedLine::direct("dup", Endpoint::overlay(vip(), 1080)))
            .unwrap_err();
        assert!(err.to_string().contains("already used"));

        let err = SharingPlan::for_host(vip())
            .with_line(SharedLine::direct("  ", Endpoint::overlay(vip(), 2080)))
            .unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn plan_describes_ports_and_upstreams() {
        let plan = SharingPlan::for_host(vip());
        let described = plan.describe();
        assert_eq!(described["vip"], "10.144.0.5");
        let lines = described["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["name"], "atrust");
        assert_eq!(lines[1]["port"], 1081);
        assert_eq!(lines[1]["protocol"], "socks5");
        assert!(lines[1]["upstream"].is_string());
        assert!(lines[0]["upstream"].is_null());
    }

    #[tokio::test]
    async fn bridge_transport_relays_through_upstream_socks5() {
        let transport = transport();

        // 目标 echo 服务。
        let echo_addr: SocketAddr = "9.9.9.9:7000".parse().unwrap();
        spawn_echo(&transport, echo_addr).await;

        // 本机 docker-atrust 的 SOCKS5。
        let atrust_addr: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        spawn_socks5(&transport, atrust_addr).await;

        let bridge = Socks5UpstreamTransport::new(
            Arc::clone(&transport),
            Endpoint::direct(atrust_addr),
            Auth::None,
        );
        assert_eq!(bridge.name(), "socks5-upstream");

        // 经桥接拨号，数据必须原样往返。
        let mut conn = bridge
            .dial(Endpoint::direct(echo_addr))
            .await
            .expect("bridge dial");
        conn.write_all(b"through atrust").await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"through atrust");

        // 桥接传输不能监听 / 绑 UDP，必须显式报错而不是静默成功。
        assert!(bridge.listen(Endpoint::loopback(1081)).await.is_err());
        assert!(bridge.bind_udp(Endpoint::loopback(0)).await.is_err());
    }

    #[tokio::test]
    async fn dispatchers_are_built_per_line_with_correct_transport() {
        let transport = transport();
        let plan = SharingPlan::for_host(vip());
        let dispatchers = plan.dispatchers(Arc::clone(&transport));
        assert_eq!(dispatchers.len(), 2);
        assert_eq!(dispatchers[0].dispatcher.len(), 1);
        assert_eq!(
            dispatchers[1].dispatcher.routes()[0].listen.port(),
            ATRUST_SHARE_PORT
        );
        assert!(dispatchers[1].line.is_bridge());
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

    /// 保证 `Target::Ip` 的构造方式与客户端一致（编译期约束）。
    #[test]
    fn target_of_maps_endpoint_to_ip_target() {
        let endpoint = Endpoint::direct("1.2.3.4:80".parse::<SocketAddr>().unwrap());
        match Socks5UpstreamTransport::target_of(endpoint) {
            Target::Ip(addr) => assert_eq!(addr, "1.2.3.4:80".parse().unwrap()),
            other => panic!("unexpected target {other:?}"),
        }
        let overlay = Endpoint::overlay("10.144.0.2".parse().unwrap(), 7893);
        match Socks5UpstreamTransport::target_of(overlay) {
            Target::Ip(addr) => assert_eq!(addr, "10.144.0.2:7893".parse().unwrap()),
            other => panic!("unexpected target {other:?}"),
        }
    }
}
