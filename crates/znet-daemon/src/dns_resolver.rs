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
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

type QueryResult = Result<Vec<IpAddr>, Arc<NetError>>;
type PendingQuery = watch::Receiver<Option<QueryResult>>;

#[derive(Default)]
struct ResolverState {
    upstreams: Vec<SocketAddr>,
    fallback_upstreams: Vec<SocketAddr>,
    cache: HashMap<String, CachedEntry>,
    pending: HashMap<String, PendingQuery>,
    cancellation: Option<watch::Sender<()>>,
}

impl ResolverState {
    fn cache_answer(&mut self, name: String, ips: Vec<IpAddr>, ttl: u32) {
        if ttl == 0 {
            self.cache.remove(&name);
            return;
        }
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
                ips,
                expires_at: now + Duration::from_secs(u64::from(ttl.min(600))),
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
        self.generation.fetch_add(1, Ordering::AcqRel);
        state.cancellation.take();
        state.cache.clear();
        state.pending.clear();
    }

    fn start_query(&self, name: String, state: &mut ResolverState) -> NetResult<PendingQuery> {
        let mut cancellation = state
            .cancellation
            .get_or_insert_with(|| watch::channel(()).0)
            .subscribe();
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
                    return hedged_query(transport, &name, primary, deadline, None).await;
                }
                let negative = if primary.is_empty() {
                    None
                } else {
                    match hedged_query(
                        Arc::clone(&transport),
                        &name,
                        primary,
                        primary_deadline,
                        None,
                    )
                    .await
                    {
                        Ok(answer) => return Ok(answer),
                        Err(e) if is_negative(&e) => Some(e),
                        Err(_) => None,
                    }
                };
                hedged_query(transport, &name, fallback, deadline, negative).await
            };
            let stale = || NetError::Dns("DNS network changed during lookup".into());
            let answer = tokio::select! {
                biased;
                _ = cancellation.changed() => Err(stale()),
                result = query => result,
            };
            let mut state = resolver_state.lock().unwrap();
            if generation.load(Ordering::Acquire) != started_in {
                tx.send_replace(Some(Err(Arc::new(stale()))));
                return;
            }
            state.pending.remove(&name);
            if let Ok((ips, ttl)) = &answer {
                state.cache_answer(name, ips.clone(), *ttl);
            }
            tx.send_replace(Some(answer.map(|(ips, _)| ips).map_err(Arc::new)));
        });
        Ok(rx)
    }
}

impl HostResolver for DirectDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<IpAddr>> {
        Box::pin(async move {
            self.resolve_all(host)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| NetError::Dns(NO_A.into()))
        })
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn resolve_all<'a>(&'a self, host: &'a str) -> BoxFuture<'a, NetResult<Vec<IpAddr>>> {
        let generation = self.generation();
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            if !ServerAddr::valid_domain(host) {
                return Err(NetError::Dns(format!("invalid DNS name: {host}")));
            }
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            let mut pending = {
                let mut state = self.state.lock().unwrap();
                if let Some(entry) = state.cache.get(&name) {
                    if entry.expires_at > Instant::now() {
                        return Ok(entry.ips.clone());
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
                Ok(_) if self.generation() != generation => {
                    Err(NetError::Dns("stale DNS response".into()))
                }
                Ok(ips) => Ok(ips.clone()),
                Err(err) => Err(match err.as_ref() {
                    NetError::Timeout(message) => NetError::Timeout(message.clone()),
                    NetError::Dns(message) => NetError::Dns(message.clone()),
                    other => NetError::Dns(other.to_string()),
                }),
            }
        })
    }
}

const NXDOMAIN: &str = "DNS NXDOMAIN";
const NO_A: &str = "DNS response has no IPv4 A answer";
pub(crate) fn is_negative(error: &NetError) -> bool {
    matches!(error, NetError::Dns(reason) if reason == NXDOMAIN || reason == NO_A)
}

type AddressSet = (Vec<IpAddr>, u32);

async fn hedged_query(
    transport: Arc<dyn Transport>,
    host: &str,
    upstreams: Vec<SocketAddr>,
    deadline: Instant,
    prior_negative: Option<NetError>,
) -> NetResult<AddressSet> {
    let mut last_error = NetError::Dns(format!("no DNS upstream resolved {host}"));
    let mut upstreams = upstreams.into_iter();
    let mut queries = JoinSet::new();
    // Keep a valid answer when the per-tier or total deadline arrives. An
    // outer timeout would discard it while waiting for a silent sibling.
    let mut negative = prior_negative.map(|e| (Instant::now() + HEDGE_DELAY, e));
    loop {
        if Instant::now() >= deadline {
            last_error = NetError::Timeout(format!("DNS lookup timed out for {host}"));
            break;
        }
        // First valid negative answer starts a single short grace period.
        // Give remaining servers in this policy a chance to return an A record.
        if let Some(upstream) = upstreams.next() {
            queries.spawn(query_upstream(
                Arc::clone(&transport),
                upstream,
                dns_a_query(host)?,
            ));
            if negative.is_some() {
                continue;
            }
        }
        if queries.is_empty() {
            break;
        }
        let until = match &negative {
            Some((grace, _)) => deadline.min(*grace),
            None if upstreams.len() != 0 => deadline.min(Instant::now() + HEDGE_DELAY),
            None => deadline,
        };
        let result = match tokio::time::timeout_at(until, queries.join_next()).await {
            Ok(value) => value,
            Err(_) if negative.is_some() => break,
            Err(_) => continue,
        };
        match result {
            Some(Ok(Ok(answer))) => return Ok(answer),
            Some(Ok(Err(e))) if is_negative(&e) => {
                negative.get_or_insert((Instant::now() + HEDGE_DELAY, e));
            }
            Some(Ok(Err(e))) => last_error = e,
            Some(Err(e)) => last_error = NetError::Dns(e.to_string()),
            None => break,
        }
    }
    Err(negative.map_or(last_error, |(_, error)| error))
}

async fn query_upstream(
    transport: Arc<dyn Transport>,
    upstream: SocketAddr,
    query: Vec<u8>,
) -> NetResult<AddressSet> {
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
        return dns_addresses(packet);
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

// Compare label sequences, not textual suffixes. Bound both pointer traversal
// and expanded name length. Only follow references into earlier packet data.
fn dns_name(packet: &[u8], cursor: &mut usize) -> Option<Vec<u8>> {
    let mut offset = *cursor;
    let mut jumped = false;
    let mut name = Vec::new();
    for _ in 0..128 {
        let len = *packet.get(offset)?;
        if len & 0xc0 == 0xc0 {
            let target = (((len & 0x3f) as usize) << 8) | *packet.get(offset + 1)? as usize;
            if target >= offset || target < 12 {
                return None;
            }
            if !jumped {
                *cursor = offset + 2;
            }
            jumped = true;
            offset = target;
            continue;
        }
        if len > 63 || name.len() + usize::from(len) + 1 > 255 {
            return None;
        }
        offset += 1;
        if len == 0 {
            if !jumped {
                *cursor = offset;
            }
            return Some(name);
        }
        name.push(len);
        name.extend(
            packet
                .get(offset..offset + len as usize)?
                .iter()
                .map(u8::to_ascii_lowercase),
        );
        offset += len as usize;
    }
    None
}

#[cfg(test)]
pub(crate) fn dns_a_answer(packet: &[u8]) -> NetResult<(Ipv4Addr, u32)> {
    let (ips, ttl) = dns_addresses(packet)?;
    match ips.first() {
        Some(IpAddr::V4(ip)) => Ok((*ip, ttl)),
        _ => Err(NetError::Dns(NO_A.into())),
    }
}

fn dns_addresses(packet: &[u8]) -> NetResult<AddressSet> {
    let malformed = || NetError::Dns("malformed DNS response".into());
    if packet.len() < 12 || packet[2] & 0xfa != 0x80 || packet[4..6] != [0, 1] {
        return Err(malformed());
    }
    let mut cursor = 12;
    let mut owner = dns_name(packet, &mut cursor).ok_or_else(malformed)?;
    if packet.get(cursor..cursor + 4) != Some(&[0, 1, 0, 1]) {
        return Err(malformed());
    }
    cursor += 4;
    match packet[3] & 0xf {
        0 => {}
        3 => return Err(NetError::Dns(NXDOMAIN.into())),
        code => return Err(NetError::Dns(format!("DNS error RCODE {code}"))),
    }
    let mut aliases = HashMap::new();
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([packet[6], packet[7]]) {
        let name = dns_name(packet, &mut cursor).ok_or_else(malformed)?;
        let header = packet.get(cursor..cursor + 10).ok_or_else(malformed)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        cursor += 10;
        let end = cursor + len;
        let data = packet.get(cursor..end).ok_or_else(malformed)?;
        if kind == 1 && class == 1 {
            let octets: [u8; 4] = data.try_into().map_err(|_| malformed())?;
            addresses.push((name, IpAddr::from(octets), ttl));
        } else if kind == 5 && class == 1 {
            let alias = dns_name(packet, &mut cursor).ok_or_else(malformed)?;
            if cursor != end || aliases.insert(name, (alias, ttl)).is_some() {
                return Err(malformed());
            }
        }
        cursor = end;
    }
    let mut min_ttl = u32::MAX;
    let mut ips = Vec::new();
    for _ in 0..=aliases.len() {
        if let Some((next, ttl)) = aliases.get(&owner) {
            owner = next.clone();
            min_ttl = min_ttl.min(*ttl);
        } else {
            for (name, ip, ttl) in addresses {
                if name == owner {
                    min_ttl = min_ttl.min(ttl);
                    if !ips.contains(&ip) && ips.len() < 8 {
                        ips.push(ip);
                    }
                }
            }
            return if ips.is_empty() {
                Err(NetError::Dns(NO_A.into()))
            } else {
                Ok((ips, min_ttl))
            };
        }
    }
    Err(malformed())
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
        state.cache_answer("first".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], 30);
        for i in 0..CACHE_CAPACITY {
            state.cache_answer(
                format!("{i}.test"),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                600,
            );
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
            let old = tokio::spawn(async move { old.resolve(host).await });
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
            // The resolver can already have closed the old socket. Either way
            // the old caller must fail and cannot publish a stale answer.
            let _ = server
                .send_to(&answer(&old_query, 60, [192, 0, 2, 5]), old_from)
                .await;
            assert!(matches!(old.await.unwrap(), Err(NetError::Dns(_))));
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
        for (ttl, expected) in [(0, 0), (6, 6), (3600, 600)] {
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
            if ttl == 0 {
                assert!(state.cache.is_empty());
                continue;
            }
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

    #[tokio::test(start_paused = true)]
    async fn negative_answers_do_not_wait_for_a_silent_server() {
        for code in [0, 3] {
            let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
            let servers: Vec<SocketAddr> = vec![
                "192.0.2.55:53".parse().unwrap(),
                "192.0.2.56:53".parse().unwrap(),
            ];
            let mut negative = transport
                .bind_udp(Endpoint::direct(servers[0]))
                .await
                .unwrap();
            let _silent = transport
                .bind_udp(Endpoint::direct(servers[1]))
                .await
                .unwrap();
            let resolver = DirectDnsResolver::new(transport, servers, DEFAULT_TIMEOUT);
            let start = Instant::now();
            let (result, ()) = tokio::join!(resolver.resolve("gone.example"), async {
                let (mut query, from) = receive(&mut negative).await;
                query[2] = 0x81;
                query[3] = 0x80 | code;
                if code == 0 {
                    query[7] = 1;
                    // CNAME to example, no A
                    query.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xc0, 17]);
                }
                negative.send_to(&query, from).await.unwrap();
            });
            let Err(NetError::Dns(reason)) = result else {
                panic!("expected negative answer")
            };
            assert_eq!(reason, if code == 3 { NXDOMAIN } else { NO_A });
            assert!(start.elapsed() <= Duration::from_millis(260));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_valid_negative_survives_short_or_expiring_dns_budgets() {
        for (total, delay, fallback) in [(100, 10, false), (3000, 2900, false), (3000, 1950, true)]
        {
            let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
            let servers: Vec<SocketAddr> = ["192.0.2.55:53", "192.0.2.56:53", "192.0.2.57:53"]
                .into_iter()
                .map(|s| s.parse().unwrap())
                .collect();
            let mut first = transport
                .bind_udp(Endpoint::direct(servers[0]))
                .await
                .unwrap();
            let _silent = transport
                .bind_udp(Endpoint::direct(servers[1]))
                .await
                .unwrap();
            let _silent_fallback = transport
                .bind_udp(Endpoint::direct(servers[2]))
                .await
                .unwrap();
            let budget = Duration::from_millis(total);
            let mut resolver = DirectDnsResolver::new(transport, servers[..2].to_vec(), budget);
            if fallback {
                resolver = resolver.with_fallback_upstreams(vec![servers[2]]);
            }
            let start = Instant::now();
            let (result, ()) = tokio::join!(resolver.resolve("absent.example"), async {
                let (mut query, from) = receive(&mut first).await;
                tokio::time::sleep(Duration::from_millis(delay)).await;
                query[2] = 0x81;
                query[3] = 0x83;
                first.send_to(&query, from).await.unwrap();
            });
            assert!(
                matches!(&result,Err(e) if is_negative(e)),
                "{total}/{delay}: {result:?}"
            );
            assert!(start.elapsed() <= budget + Duration::from_millis(1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn multiple_answers_share_shortest_ttl_and_expire() {
        let transport: Arc<dyn Transport> = Arc::new(MockTransport::new());
        let server: SocketAddr = "192.0.2.55:53".parse().unwrap();
        let mut socket = transport.bind_udp(Endpoint::direct(server)).await.unwrap();
        let resolver = DirectDnsResolver::new(transport, vec![server], DEFAULT_TIMEOUT);
        for x in [1, 10] {
            let (result, ()) = tokio::join!(resolver.resolve_all("cdn.example"), async {
                let (q, from) = receive(&mut socket).await;
                let mut response = answer(&q, 45, [192, 0, 2, x]);
                response[7] = 2;
                response.extend_from_slice(&[
                    0xc0,
                    12,
                    0,
                    1,
                    0,
                    1,
                    0,
                    0,
                    0,
                    6,
                    0,
                    4,
                    192,
                    0,
                    2,
                    x + 1,
                ]);
                socket.send_to(&response, from).await.unwrap();
            });
            assert_eq!(
                result.unwrap(),
                [
                    IpAddr::from([192, 0, 2, x]),
                    IpAddr::from([192, 0, 2, x + 1])
                ]
            );
            assert_eq!(
                resolver.resolve("cdn.example").await.unwrap(),
                IpAddr::from([192, 0, 2, x])
            );
            tokio::time::advance(Duration::from_secs(6)).await;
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
