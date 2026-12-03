//! 绑定物理传输的代理服务端 DNS，避免经 TUN 或 fake-ip 回环。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::time::Instant;
use znet_core::{Endpoint, NetError, NetResult, ServerAddr};
use znet_transport::{BoxFuture, HostResolver, Transport};

struct CachedEntry {
    ip: IpAddr,
    expires_at: Instant,
}

pub struct DirectDnsResolver {
    transport: Arc<dyn Transport>,
    direct_dns: RwLock<Vec<SocketAddr>>,
    cache: RwLock<HashMap<String, CachedEntry>>,
}

impl DirectDnsResolver {
    pub fn new(transport: Arc<dyn Transport>, direct_dns: Vec<SocketAddr>) -> Self {
        Self {
            transport,
            direct_dns: RwLock::new(direct_dns),
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> { self.direct_dns.read().unwrap().clone() }

    pub fn update_upstreams(&self, servers: Vec<SocketAddr>) {
        let mut current = self.direct_dns.write().unwrap();
        *current = servers;
        self.cache.write().unwrap().clear();
    }

    async fn query(&self, host: &str, upstream: SocketAddr) -> NetResult<(Ipv4Addr, u32)> {
        let query = dns_a_query(host)?;
        tokio::time::timeout(Duration::from_secs(3), async {
            let local = SocketAddr::new(
                if upstream.is_ipv4() {
                    "0.0.0.0".parse().unwrap()
                } else {
                    "::".parse().unwrap()
                },
                0,
            );
            let mut socket = self.transport.bind_udp(Endpoint::direct(local)).await?;
            socket.send_to(&query, Endpoint::direct(upstream)).await?;
            let mut response = [0u8; 4096];
            let (len, source) = socket.recv_from(&mut response).await?;
            if source != Endpoint::direct(upstream) {
                return Err(NetError::Dns("DNS response from unexpected server".into()));
            }
            let packet = &response[..len];
            if packet.get(4..6) != Some(&[0, 1])
                || packet.get(12..query.len()) != Some(&query[12..])
            {
                return Err(NetError::Dns("DNS response question mismatch".into()));
            }
            dns_a_answer(packet)
        })
        .await
        .map_err(|_| NetError::Timeout(format!("DNS lookup timed out for {host}")))?
    }
}

impl HostResolver for DirectDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<IpAddr>> {
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(ip);
            }
            if !ServerAddr::valid_domain(host) {
                return Err(NetError::Dns(format!("invalid DNS name: {host}")));
            }
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            {
                let cache = self.cache.read().expect("DNS cache lock poisoned");
                if let Some(entry) = cache.get(&name) {
                    if entry.expires_at > Instant::now() {
                        return Ok(entry.ip);
                    }
                }
            }
            let mut last = NetError::Dns(format!("no DNS upstream resolved {host}"));
            let upstreams = self.upstreams();
            for upstream in &upstreams {
                match self.query(&name, *upstream).await {
                    Ok((ip, ttl)) => {
                        let ip = IpAddr::V4(ip);
                        let current = self.direct_dns.read().unwrap();
                        if *current == upstreams {
                            let mut cache = self.cache.write().expect("DNS cache lock poisoned");
                            cache.retain(|_, entry| entry.expires_at > Instant::now());
                            cache.insert(
                                name,
                                CachedEntry {
                                    ip,
                                    expires_at: Instant::now()
                                        + Duration::from_secs(u64::from(ttl.clamp(30, 600))),
                                },
                            );
                        }
                        return Ok(ip);
                    }
                    Err(err) => last = err,
                }
            }
            Err(last)
        })
    }
}

const DIRECT_DNS_ID: u16 = 0x5a4e;

pub(crate) fn dns_a_query(host: &str) -> NetResult<Vec<u8>> {
    let mut query = vec![0u8; 12];
    query[..2].copy_from_slice(&DIRECT_DNS_ID.to_be_bytes());
    query[2] = 1; // RD
    query[5] = 1; // one question
    let name = host.trim_end_matches('.');
    if !ServerAddr::valid_domain(host) {
        return Err(NetError::Dns(format!("invalid DNS name: {host}")));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetError::Dns(format!("invalid DNS name: {host}")));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]); // root, A, IN
    Ok(query)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *packet.get(offset)?;
        offset += 1;
        match len & 0xc0 {
            0xc0 => {
                let next = *packet.get(offset)? as usize;
                let pointer = (((len & 0x3f) as usize) << 8) | next;
                if pointer >= packet.len() {
                    return None;
                }
                return Some(offset + 1);
            }
            0 => {
                if len == 0 {
                    return Some(offset);
                }
                offset = offset.checked_add(len as usize)?;
                if offset > packet.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

pub(crate) fn dns_a_answer(packet: &[u8]) -> NetResult<(Ipv4Addr, u32)> {
    let malformed = || NetError::Dns("malformed DNS response".into());
    if packet.len() < 12
        || u16::from_be_bytes([packet[0], packet[1]]) != DIRECT_DNS_ID
        || packet[2] & 0x80 == 0
        || packet[2] & 0x7a != 0
        || packet[3] & 0x0f != 0
    {
        return Err(malformed());
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_dns_name(packet, offset).ok_or_else(malformed)?;
        offset = offset
            .checked_add(4)
            .filter(|&n| n <= packet.len())
            .ok_or_else(malformed)?;
    }
    for _ in 0..answers {
        offset = skip_dns_name(packet, offset).ok_or_else(malformed)?;
        let header = packet.get(offset..offset + 10).ok_or_else(malformed)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        offset += 10;
        let data = packet.get(offset..offset + len).ok_or_else(malformed)?;
        if kind == 1 && class == 1 && len == 4 {
            return Ok((
                Ipv4Addr::new(data[0], data[1], data[2], data[3]),
                u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            ));
        }
        offset += len;
    }
    Err(NetError::Dns("DNS response has no IPv4 A answer".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use znet_transport::MockTransport;

    async fn upstream(transport: &Arc<dyn Transport>, addr: &str, ttl: u32) -> Arc<AtomicUsize> {
        let mut socket = transport
            .bind_udp(Endpoint::direct(addr.parse::<SocketAddr>().unwrap()))
            .await
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut response = buf[..len].to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                response[7] = 1;
                response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&[0, 4, 192, 0, 2, 5]);
                socket.send_to(&response, from).await.unwrap();
            }
        });
        calls
    }

    #[tokio::test]
    async fn cache_reuses_normalized_names_and_refreshes_expired_ttl() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let calls = upstream(&transport, "192.0.2.53:53", 42).await;
        let resolver = DirectDnsResolver::new(transport, vec!["192.0.2.53:53".parse().unwrap()]);
        let expected: IpAddr = "192.0.2.5".parse().unwrap();
        assert_eq!(resolver.resolve("Proxy.Example.").await.unwrap(), expected);
        assert_eq!(resolver.resolve("proxy.example").await.unwrap(), expected);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let mut cache = resolver.cache.write().unwrap();
            let entry = cache.get_mut("proxy.example").unwrap();
            assert!(entry.expires_at > Instant::now() + Duration::from_secs(40));
            assert!(entry.expires_at <= Instant::now() + Duration::from_secs(42));
            entry.expires_at = Instant::now() - Duration::from_secs(1);
        }
        assert_eq!(resolver.resolve("proxy.example").await.unwrap(), expected);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn falls_back_after_unreachable_upstream_and_clamps_ttl() {
        for (ttl, expected) in [(0, 30), (3600, 600)] {
            let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
            let calls = upstream(&transport, "192.0.2.53:53", ttl).await;
            let resolver = DirectDnsResolver::new(
                transport,
                vec![
                    "192.0.2.54:53".parse().unwrap(),
                    "192.0.2.53:53".parse().unwrap(),
                ],
            );
            resolver.resolve("proxy.example").await.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let cache = resolver.cache.read().unwrap();
            let expires = cache.get("proxy.example").unwrap().expires_at;
            assert!(expires > Instant::now() + Duration::from_secs(expected - 1));
            assert!(expires <= Instant::now() + Duration::from_secs(expected));
        }
    }

    #[tokio::test]
    async fn literals_bypass_network_and_invalid_names_are_rejected() {
        let resolver = DirectDnsResolver::new(Arc::new(MockTransport::new()), Vec::new());
        for ip in ["192.0.2.1", "::1"] {
            assert_eq!(
                resolver.resolve(ip).await.unwrap(),
                ip.parse::<IpAddr>().unwrap()
            );
        }
        for host in [
            "",
            "a..b",
            "-a.com",
            "a-.com",
            "a b",
            "a/b",
            "a\n",
            "中文.com",
        ] {
            assert!(
                matches!(resolver.resolve(host).await, Err(NetError::Dns(_))),
                "{host}"
            );
        }
    }

    #[test]
    fn parses_full_u32_ttl_and_rejects_bad_responses() {
        let mut response = dns_a_query("proxy.example").unwrap();
        response[2] = 0x81;
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 192, 0, 2, 1]);
        assert_eq!(dns_a_answer(&response).unwrap().1, 3600);
        response[2] |= 2; // TC: don't cache incomplete answers.
        assert!(dns_a_answer(&response).is_err());
        response[2] &= !2;
        response[0] ^= 1;
        assert!(dns_a_answer(&response).is_err());
    }
}
