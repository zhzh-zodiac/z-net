use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use znet_core::{Endpoint, NetError, NetResult, ServerAddr};

use crate::BoxFuture;

/// 代理服务端域名解析接缝；实现必须绕过 TUN 与 fake-ip。
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<IpAddr>>;

    /// Candidate addresses from the same lookup and policy. Single-address
    /// resolvers retain their previous behaviour.
    fn resolve_all<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<Vec<IpAddr>>> {
        Box::pin(async move { self.resolve(host).await.map(|ip| vec![ip]) })
    }

    fn generation(&self) -> u64 {
        0
    }
}

/// 不访问网络的固定解析表，供测试注入。
#[derive(Default)]
pub struct StaticHostResolver {
    hosts: HashMap<String, IpAddr>,
}

impl StaticHostResolver {
    pub fn new(hosts: impl IntoIterator<Item = (String, IpAddr)>) -> Self {
        Self {
            hosts: hosts
                .into_iter()
                .map(|(host, ip)| (host.trim_end_matches('.').to_ascii_lowercase(), ip))
                .collect(),
        }
    }
}

impl HostResolver for StaticHostResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<IpAddr>> {
        Box::pin(async move {
            host.parse()
                .ok()
                .or_else(|| {
                    self.hosts
                        .get(&host.trim_end_matches('.').to_ascii_lowercase())
                        .copied()
                })
                .ok_or_else(|| NetError::Dns(format!("no static address for {host}")))
        })
    }
}

/// 保留 Overlay 承载，只有直连域名需要先解析。
pub async fn resolve_server(
    server: &ServerAddr,
    resolver: Option<&dyn HostResolver>,
) -> NetResult<Endpoint> {
    if let Some(endpoint) = server.as_endpoint() {
        return Ok(endpoint);
    }
    let ServerAddr::DirectDomain { host, port } = server else {
        unreachable!()
    };
    if !ServerAddr::valid_domain(host) || *port == 0 {
        return Err(NetError::InvalidEndpoint(format!(
            "invalid server: {server}"
        )));
    }
    let resolver =
        resolver.ok_or_else(|| NetError::Dns(format!("no host resolver configured for {host}")))?;
    Ok(Endpoint::direct(SocketAddr::new(
        resolver.resolve(host).await?,
        *port,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn endpoint_resolution_preserves_transport_and_requires_dns_for_domains() {
        for endpoint in [
            Endpoint::loopback(443),
            Endpoint::overlay("10.144.0.1".parse().unwrap(), 443),
        ] {
            assert_eq!(
                resolve_server(&endpoint.into(), None).await.unwrap(),
                endpoint
            );
        }
        let server = ServerAddr::parse_direct("proxy.example:443").unwrap();
        assert!(matches!(
            resolve_server(&server, None).await,
            Err(NetError::Dns(_))
        ));
        let resolver =
            StaticHostResolver::new([("PROXY.EXAMPLE.".into(), "192.0.2.1".parse().unwrap())]);
        assert_eq!(
            resolve_server(&server, Some(&resolver)).await.unwrap(),
            Endpoint::direct("192.0.2.1:443".parse::<SocketAddr>().unwrap())
        );
    }
}
