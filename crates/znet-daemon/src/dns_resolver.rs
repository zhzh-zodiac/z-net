//! Physical-transport DNS for direct destinations and proxy endpoints.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use znet_core::{Endpoint, NetError, NetResult, ServerAddr};
use znet_stack::dns::filter::FakeIpFilter;
use znet_transport::{BoxFuture, HostResolver, Transport};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
const CACHE_CAPACITY: usize = 4096;
const MAX_LOOKUPS: usize = 64;
// Bound distinct names before spawning, and sockets separately because of hedging.
static DNS_LOOKUPS: Semaphore = Semaphore::const_new(MAX_LOOKUPS);
static DNS_SOCKETS: Semaphore = Semaphore::const_new(MAX_LOOKUPS);
const HEDGE_DELAY: Duration = Duration::from_millis(250);
const DEFAULT_UPSTREAM: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53);
static NEXT_TXID: AtomicU16 = AtomicU16::new(0);

pub fn build_direct_dns_upstreams(
    physical: &[SocketAddr],
    configured: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for &server in physical.iter().chain(configured) {
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.is_empty() {
        servers.push(DEFAULT_UPSTREAM);
    }
    servers
}

pub fn build_proxy_dns_upstreams(
    configured: &[SocketAddr],
    physical: &[SocketAddr],
) -> Vec<SocketAddr> {
    build_direct_dns_upstreams(configured, physical)
}

pub(crate) fn build_proxy_dns_tiers(
    configured: &[SocketAddr],
    physical: &[SocketAddr],
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    build_proxy_dns_upstreams(configured, physical)
        .into_iter()
        .partition(|server| configured.contains(server))
}

pub struct SplitDnsResolver {
    direct_resolver: Arc<DirectDnsResolver>,
    proxy_resolver: Arc<DirectDnsResolver>,
    filter: RwLock<FakeIpFilter>,
}

impl SplitDnsResolver {
    pub fn new(
        direct_resolver: Arc<DirectDnsResolver>,
        proxy_resolver: Arc<DirectDnsResolver>,
        patterns: &[String],
    ) -> Self {
        let resolver = Self {
            direct_resolver,
            proxy_resolver,
            filter: RwLock::new(FakeIpFilter::empty()),
        };
        resolver.update_filter(patterns);
        resolver
    }

    pub fn update_filter(&self, patterns: &[String]) {
        let mut filter = FakeIpFilter::empty();
        filter.extend(patterns.iter().map(String::as_str));
        *self.filter.write().unwrap() = filter;
    }
}

impl HostResolver for SplitDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<IpAddr>> {
        if self.filter.read().unwrap().matches(host) {
            self.direct_resolver.resolve(host)
        } else {
            self.proxy_resolver.resolve(host)
        }
    }
}

struct CachedEntry {
    ip: IpAddr,
    expires_at: Instant,
}

type QueryResult = Result<IpAddr, Arc<NetError>>;
type PendingQuery = watch::Receiver<Option<QueryResult>>;

#[derive(Default)]
struct ResolverState {
    upstreams: Vec<SocketAddr>,
    fallback_upstreams: Vec<SocketAddr>,
    cache: HashMap<String, CachedEntry>,
    pending: HashMap<String, PendingQuery>,
}

impl ResolverState {
    fn cache_answer(&mut self, name: String, ip: Ipv4Addr, ttl: u32) {
        let now = Instant::now();
        if self.cache.len() >= CACHE_CAPACITY && !self.cache.contains_key(&name) {
            self.cache.retain(|_, entry| entry.expires_at > now);
            if self.cache.len() >= CACHE_CAPACITY {
                if let Some(oldest) = self
                    .cache
                    .iter()
                    .min_by_key(|(_, e)| e.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    self.cache.remove(&oldest);
                }
            }
        }
        self.cache.insert(
            name,
            CachedEntry {
                ip: IpAddr::V4(ip),
                expires_at: now + Duration::from_secs(u64::from(ttl.clamp(30, 600))),
            },
        );
    }
}

pub struct DirectDnsResolver {
    transport: Arc<dyn Transport>,
    timeout: Duration,
    state: Arc<Mutex<ResolverState>>,
    generation: Arc<AtomicU64>,
}

impl DirectDnsResolver {
    pub fn new(
        transport: Arc<dyn Transport>,
        upstreams: Vec<SocketAddr>,
        timeout: Duration,
    ) -> Self {
        Self {
            transport,
            timeout,
            state: Arc::new(Mutex::new(ResolverState {
                upstreams,
                ..ResolverState::default()
            })),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.state.lock().unwrap().upstreams.clone()
    }

    pub fn with_fallback_upstreams(self, fallback: Vec<SocketAddr>) -> Self {
        {
            let mut state = self.state.lock().unwrap();
            state.fallback_upstreams = fallback;
            self.invalidate(&mut state);
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn fallback_upstreams(&self) -> Vec<SocketAddr> {
        self.state.lock().unwrap().fallback_upstreams.clone()
    }

    pub fn update_upstreams(&self, servers: Vec<SocketAddr>) {
        self.update_tiered_upstreams(servers, Vec::new());
    }

    pub fn update_tiered_upstreams(&self, primary: Vec<SocketAddr>, fallback: Vec<SocketAddr>) {
        let mut state = self.state.lock().unwrap();
        state.upstreams = primary;
        state.fallback_upstreams = fallback;
        self.invalidate(&mut state);
    }

    pub fn invalidate_all(&self) {
        self.invalidate(&mut self.state.lock().unwrap());
    }

    fn invalidate(&self, state: &mut ResolverState) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        state.cache.clear();
        state.pending.clear();
    }

    fn start_query(&self, name: String, state: &mut ResolverState) -> NetResult<PendingQuery> {
        let permit = DNS_LOOKUPS
            .try_acquire()
            .map_err(|_| NetError::Dns("too many pending DNS lookups".into()))?;
        let primary = state.upstreams.clone();
        let fallback = state.fallback_upstreams.clone();
        let transport = Arc::clone(&self.transport);
        let resolver_state = Arc::clone(&self.state);
        let generation = Arc::clone(&self.generation);
        let started_in = generation.load(Ordering::Relaxed);
        let deadline = Instant::now() + self.timeout;
        // Reserve the final third of the total budget for fallback.
        let primary_deadline = deadline - self.timeout / 3;
        let (tx, rx) = watch::channel(None);
        state.pending.insert(name.clone(), rx.clone());
        // The lookup lives through individual callers cancelling their waits.
        tokio::spawn(async move {
            let _permit = permit;
            let query = async {
                if fallback.is_empty() {
                    return hedged_query(transport, &name, primary).await;
                }
                if !primary.is_empty() {
                    let primary_query = hedged_query(Arc::clone(&transport), &name, primary);
                    if let Ok(Ok(answer)) =
                        tokio::time::timeout_at(primary_deadline, primary_query).await
                    {
                        return Ok(answer);
                    }
                }
                hedged_query(transport, &name, fallback).await
            };
            let answer = tokio::time::timeout_at(deadline, query)
                .await
                .unwrap_or_else(|_| {
                    Err(NetError::Timeout(format!(
                        "DNS lookup timed out for {name}"
                    )))
                });
            let mut state = resolver_state.lock().unwrap();
            if generation.load(Ordering::Relaxed) == started_in {
                if let Ok((ip, ttl)) = &answer {
                    state.cache_answer(name.clone(), *ip, *ttl);
                }
                state.pending.remove(&name);
            }
            tx.send_replace(Some(answer.map(|(ip, _)| IpAddr::V4(ip)).map_err(Arc::new)));
        });
        Ok(rx)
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
            let mut pending = {
                let mut state = self.state.lock().unwrap();
                if let Some(entry) = state.cache.get(&name) {
                    if entry.expires_at > Instant::now() {
                        return Ok(entry.ip);
                    }
                }
                match state.pending.get(&name) {
                    Some(pending) => pending.clone(),
                    None => self.start_query(name, &mut state)?,
                }
            };
            let result = pending
                .wait_for(Option::is_some)
                .await
                .map_err(|_| NetError::Dns(format!("DNS lookup ended for {host}")))?;
            match result.as_ref().unwrap() {
                Ok(ip) => Ok(*ip),
                Err(err) => Err(match err.as_ref() {
                    NetError::Timeout(message) => NetError::Timeout(message.clone()),
                    NetError::Dns(message) => NetError::Dns(message.clone()),
                    other => NetError::Dns(other.to_string()),
                }),
            }
        })
    }
}

async fn hedged_query(
    transport: Arc<dyn Transport>,
    host: &str,
    upstreams: Vec<SocketAddr>,
) -> NetResult<(Ipv4Addr, u32)> {
    let mut last_error = NetError::Dns(format!("no DNS upstream resolved {host}"));
    let mut upstreams = upstreams.into_iter().peekable();
    let mut queries = JoinSet::new();
    while let Some(upstream) = upstreams.next() {
        let query = dns_a_query(host)?;
        queries.spawn(query_upstream(Arc::clone(&transport), upstream, query));
        if upstreams.peek().is_none() {
            break;
        }
        if let Ok(Some(result)) = tokio::time::timeout(HEDGE_DELAY, queries.join_next()).await {
            match result {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(err)) => last_error = err,
                Err(err) => last_error = NetError::Dns(err.to_string()),
            }
        }
    }
    while let Some(result) = queries.join_next().await {
        match result {
            Ok(Ok(answer)) => return Ok(answer),
            Ok(Err(err)) => last_error = err,
            Err(err) => last_error = NetError::Dns(err.to_string()),
        }
    }
    Err(last_error)
}

async fn query_upstream(
    transport: Arc<dyn Transport>,
    upstream: SocketAddr,
    query: Vec<u8>,
) -> NetResult<(Ipv4Addr, u32)> {
    let _socket = DNS_SOCKETS.acquire().await.map_err(|_| NetError::Closed)?;
    let local = SocketAddr::new(
        if upstream.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        },
        0,
    );
    let server = Endpoint::direct(upstream);
    let mut socket = transport.bind_udp(Endpoint::direct(local)).await?;
    socket.send_to(&query, server).await?;
    let mut response = [0u8; 4096];
    loop {
        let (len, source) = socket.recv_from(&mut response).await?;
        let packet = &response[..len];
        if source != server
            || packet.get(..2) != Some(&query[..2])
            || packet.get(4..6) != Some(&[0, 1])
            || !packet
                .get(12..query.len())
                .is_some_and(|question| question.eq_ignore_ascii_case(&query[12..]))
        {
            continue;
        }
        return dns_a_answer(packet);
    }
}

pub(crate) fn dns_a_query(host: &str) -> NetResult<Vec<u8>> {
    let mut query = vec![0u8; 12];
    query[..2].copy_from_slice(&NEXT_TXID.fetch_add(1, Ordering::Relaxed).to_be_bytes());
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
    if packet.len() < 12 || packet[2] & 0x80 == 0 || packet[2] & 0x7a != 0 || packet[3] & 0x0f != 0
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

    fn answer(query: &[u8], ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&[0, 4]);
        response.extend_from_slice(&ip);
        response
    }

    async fn receive(socket: &mut znet_transport::BoxDatagram) -> (Vec<u8>, Endpoint) {
        let mut buf = [0; 512];
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .expect("expected a DNS query")
            .unwrap();
        (buf[..len].to_vec(), from)
    }

    #[test]
    fn cache_evicts_earliest_expiry_at_capacity() {
        let mut state = ResolverState::default();
        state.cache_answer("first".into(), Ipv4Addr::LOCALHOST, 30);
        for i in 0..CACHE_CAPACITY {
            state.cache_answer(format!("{i}.test"), Ipv4Addr::LOCALHOST, 600);
        }
        assert_eq!(state.cache.len(), CACHE_CAPACITY);
        assert!(!state.cache.contains_key("first"));
    }

    #[test]
    fn upstream_policies_preserve_priority_and_deduplicate() {
        let dhcp = "192.168.0.1:53".parse().unwrap();
        let first = "1.1.1.1:53".parse().unwrap();
        let second = "8.8.8.8:53".parse().unwrap();
        let configured = [first, second, first];
        let physical = [dhcp, first, dhcp];
        assert_eq!(
            build_direct_dns_upstreams(&physical, &configured),
            [dhcp, first, second]
        );
        assert_eq!(
            build_proxy_dns_tiers(&configured, &physical),
            (vec![first, second], vec![dhcp])
        );
        assert_eq!(build_direct_dns_upstreams(&[dhcp], &[]), [dhcp]);
        assert_eq!(build_direct_dns_upstreams(&[], &[]), [DEFAULT_UPSTREAM]);
        assert_eq!(
            build_proxy_dns_tiers(&[], &physical),
            (vec![], vec![dhcp, first])
        );
        assert_eq!(
            build_proxy_dns_tiers(&[], &[]),
            (vec![], vec![DEFAULT_UPSTREAM])
        );
    }

    #[tokio::test]
    async fn split_routes_filter_matches_to_physical_dns_and_replaces_filter() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let physical = "192.168.0.1:53";
        let configured = "192.0.2.53:53";
        let physical_calls = upstream(&transport, physical, 60).await;
        let proxy_calls = upstream(&transport, configured, 60).await;
        let direct = Arc::new(DirectDnsResolver::new(
            Arc::clone(&transport),
            vec![physical.parse().unwrap()],
            DEFAULT_TIMEOUT,
        ));
        let proxy = Arc::new(DirectDnsResolver::new(
            transport,
            vec![configured.parse().unwrap()],
            DEFAULT_TIMEOUT,
        ));
        let resolver =
            SplitDnsResolver::new(direct, proxy, &["*.local".into(), "+.corp.test".into()]);

        for host in ["printer.LOCAL.", "vpn.corp.test", "public.example"] {
            resolver.resolve(host).await.unwrap();
        }
        assert_eq!(physical_calls.load(Ordering::SeqCst), 2);
        assert_eq!(proxy_calls.load(Ordering::SeqCst), 1);

        resolver.update_filter(&["*.lan".into()]);
        resolver.resolve("vpn.corp.test").await.unwrap();
        resolver.resolve("nas.lan").await.unwrap();
        assert_eq!(physical_calls.load(Ordering::SeqCst), 3);
        assert_eq!(proxy_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn slow_primary_success_never_queries_fallback() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let primary: SocketAddr = "192.0.2.54:53".parse().unwrap();
        let fallback: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let mut primary_socket = transport.bind_udp(Endpoint::direct(primary)).await.unwrap();
        let mut fallback_socket = transport
            .bind_udp(Endpoint::direct(fallback))
            .await
            .unwrap();
        let responder = tokio::spawn(async move {
            let (query, client) = receive(&mut primary_socket).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            primary_socket
                .send_to(&answer(&query, 60, [192, 0, 2, 42]), client)
                .await
                .unwrap();
        });
        let resolver = DirectDnsResolver::new(transport, vec![primary], Duration::from_secs(2))
            .with_fallback_upstreams(vec![fallback]);
        assert_eq!(
            resolver.resolve("public.example").await.unwrap(),
            IpAddr::from([192, 0, 2, 42])
        );
        responder.await.unwrap();
        let mut buf = [0; 512];
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            fallback_socket.recv_from(&mut buf)
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn fallback_succeeds_after_primary_failure_or_budget_expiry() {
        for fails in [true, false] {
            let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
            let primary: SocketAddr = "192.0.2.54:53".parse().unwrap();
            let fallback: SocketAddr = "192.0.2.53:53".parse().unwrap();
            let mut primary_socket = transport.bind_udp(Endpoint::direct(primary)).await.unwrap();
            let fallback_calls = upstream(&transport, "192.0.2.53:53", 60).await;
            let timeout = Duration::from_millis(900);
            let resolver = DirectDnsResolver::new(transport, vec![primary], timeout)
                .with_fallback_upstreams(vec![fallback]);
            let handle_primary = async {
                let (query, client) = receive(&mut primary_socket).await;
                assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
                if fails {
                    let mut response = answer(&query, 60, [192, 0, 2, 42]);
                    response[3] |= 3; // NXDOMAIN
                    primary_socket.send_to(&response, client).await.unwrap();
                }
            };
            let started = Instant::now();
            let (result, ()) = tokio::join!(resolver.resolve("public.example"), handle_primary);
            let elapsed = started.elapsed();
            assert!(result.is_ok(), "{result:?}");
            assert!(elapsed < timeout);
            if !fails {
                assert!(elapsed >= timeout - timeout / 3);
            }
            assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn hedges_blackhole_after_delay_and_respects_total_budget() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let first = "192.0.2.54:53".parse::<SocketAddr>().unwrap();
        let second = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let mut blackhole = transport.bind_udp(Endpoint::direct(first)).await.unwrap();
        let calls = upstream(&transport, "192.0.2.53:53", 60).await;
        let resolver =
            DirectDnsResolver::new(transport, vec![first, second], Duration::from_secs(1));
        let started = Instant::now();
        let (result, _) = tokio::join!(resolver.resolve("public.example"), receive(&mut blackhole));
        assert!(result.is_ok());
        assert!(started.elapsed() >= HEDGE_DELAY);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let budget = Duration::from_millis(50);
        let resolver =
            DirectDnsResolver::new(Arc::clone(&resolver.transport), vec![first, second], budget);
        assert!(matches!(
            resolver.resolve("public.example").await,
            Err(NetError::Timeout(_))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nxdomain_immediately_advances_to_next_upstream() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let first = "192.0.2.54:53".parse::<SocketAddr>().unwrap();
        let second = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let mut negative = transport.bind_udp(Endpoint::direct(first)).await.unwrap();
        let calls = upstream(&transport, "192.0.2.53:53", 60).await;
        let resolver = DirectDnsResolver::new(transport, vec![first, second], HEDGE_DELAY);
        let (result, ()) = tokio::join!(resolver.resolve("public.example"), async {
            let (mut query, from) = receive(&mut negative).await;
            query[2] = 0x81;
            query[3] = 0x83;
            negative.send_to(&query, from).await.unwrap();
        });
        assert!(result.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn coalesces_concurrent_queries_and_ignores_mismatched_datagrams() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let addr = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let mut server = transport.bind_udp(Endpoint::direct(addr)).await.unwrap();
        let mut unexpected_source = transport
            .bind_udp(Endpoint::direct(
                "192.0.2.54:53".parse::<SocketAddr>().unwrap(),
            ))
            .await
            .unwrap();
        let resolver = DirectDnsResolver::new(transport, vec![addr], DEFAULT_TIMEOUT);
        let mut requests: Vec<_> = (0..103)
            .map(|n| {
                resolver.resolve(if n % 2 == 0 {
                    "Proxy.Example."
                } else {
                    "proxy.example"
                })
            })
            .collect();
        std::future::poll_fn(|cx| {
            for request in &mut requests {
                assert!(request.as_mut().poll(cx).is_pending());
            }
            std::task::Poll::Ready(())
        })
        .await;

        let (query, from) = receive(&mut server).await;
        let mut wrong_id = answer(&query, 60, [192, 0, 2, 99]);
        wrong_id[0] ^= 1;
        server.send_to(&wrong_id, from).await.unwrap();
        let mut wrong_name = answer(&query, 60, [192, 0, 2, 99]);
        wrong_name[13] ^= 1;
        server.send_to(&wrong_name, from).await.unwrap();
        unexpected_source
            .send_to(&answer(&query, 60, [192, 0, 2, 99]), from)
            .await
            .unwrap();
        server
            .send_to(&answer(&query, 60, [192, 0, 2, 5]), from)
            .await
            .unwrap();

        for request in requests {
            assert_eq!(request.await.unwrap(), IpAddr::from([192, 0, 2, 5]));
        }
        let mut buf = [0; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(30), server.recv_from(&mut buf))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn network_generation_separates_in_flight_queries_with_identical_upstreams() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let addr = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let mut server = transport.bind_udp(Endpoint::direct(addr)).await.unwrap();
        let resolver = Arc::new(DirectDnsResolver::new(
            transport,
            vec![addr],
            DEFAULT_TIMEOUT,
        ));
        for replace_upstreams in [true, false] {
            let host = if replace_upstreams {
                "update.example"
            } else {
                "invalidate.example"
            };
            let old = Arc::clone(&resolver);
            let old = tokio::spawn(async move { old.resolve(host).await.unwrap() });
            let (old_query, old_from) = receive(&mut server).await;

            if replace_upstreams {
                resolver.update_upstreams(vec![addr]);
            } else {
                resolver.invalidate_all();
            }

            let new = Arc::clone(&resolver);
            let new = tokio::spawn(async move { new.resolve(host).await.unwrap() });
            let (new_query, new_from) = receive(&mut server).await;
            assert_ne!(old_query[..2], new_query[..2]);
            server
                .send_to(&answer(&new_query, 60, [192, 0, 2, 6]), new_from)
                .await
                .unwrap();
            assert_eq!(new.await.unwrap(), IpAddr::from([192, 0, 2, 6]));
            server
                .send_to(&answer(&old_query, 60, [192, 0, 2, 5]), old_from)
                .await
                .unwrap();
            assert_eq!(old.await.unwrap(), IpAddr::from([192, 0, 2, 5]));
            assert_eq!(
                resolver.resolve(host).await.unwrap(),
                IpAddr::from([192, 0, 2, 6])
            );
        }
    }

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
                let response = answer(&buf[..len], ttl, [192, 0, 2, 5]);
                socket.send_to(&response, from).await.unwrap();
            }
        });
        calls
    }

    #[tokio::test]
    async fn cache_reuses_normalized_names_and_refreshes_expired_ttl() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let calls = upstream(&transport, "192.0.2.53:53", 42).await;
        let resolver = DirectDnsResolver::new(
            transport,
            vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()],
            DEFAULT_TIMEOUT,
        );
        let expected: IpAddr = "192.0.2.5".parse().unwrap();
        assert_eq!(resolver.resolve("Proxy.Example.").await.unwrap(), expected);
        assert_eq!(resolver.resolve("proxy.example").await.unwrap(), expected);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let mut state = resolver.state.lock().unwrap();
            let entry = state.cache.get_mut("proxy.example").unwrap();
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
                    "192.0.2.54:53".parse::<SocketAddr>().unwrap(),
                    "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                ],
                DEFAULT_TIMEOUT,
            );
            resolver.resolve("proxy.example").await.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let state = resolver.state.lock().unwrap();
            let expires = state.cache.get("proxy.example").unwrap().expires_at;
            assert!(expires > Instant::now() + Duration::from_secs(expected - 1));
            assert!(expires <= Instant::now() + Duration::from_secs(expected));
        }
    }

    #[tokio::test]
    async fn literals_bypass_network_and_invalid_names_are_rejected() {
        let resolver =
            DirectDnsResolver::new(Arc::new(MockTransport::new()), Vec::new(), DEFAULT_TIMEOUT);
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
    }
}
