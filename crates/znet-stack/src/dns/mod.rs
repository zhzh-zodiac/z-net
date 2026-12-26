//! 客户端内置 fake-ip DNS 与 `fake-ip-filter` 白名单（Wave 2 / 任务 W2-A1）。
//!
//! 解决的是「公司内网域名在公网 DNS 返回 `NXDOMAIN`」这一硬约束
//! （见 `ARCHITECTURE.md` §2.3）：
//!
//! ```text
//! 应用查询内网域名
//!   → znet-stack 内置 DNS 返回 198.18.0.0/15 内的假 IP（TTL 1~5s）
//!   → 包进 TUN，用假 IP 反查回域名
//!   → 命中「公司内网」场景，经 SOCKS5 ATYP=3 把域名透传给出口
//!   → 由 docker-atrust / 对端出口完成真实解析
//! ```
//!
//! 三个组成部分：
//!
//! - [`pool`]：假 IP 分配 / 反查 / LRU / TTL；
//! - [`filter`]：`fake-ip-filter` 白名单，命中即 [`DnsDecision::Bypass`]；
//! - [`message`]：标准 DNS 报文的 A / AAAA 编解码。
//!
//! 本模块不做任何 I/O：调用方把 TUN 侧收到的 UDP 载荷交给 [`FakeIpDns::handle_query`]，
//! 拿到 [`DnsDecision`] 后自行决定写回 TUN 还是放行给真实上游。

pub mod filter;
pub mod message;
pub mod pool;

use std::net::{IpAddr, Ipv4Addr};

use crate::error::StackError;

pub use filter::{FakeIpFilter, FilterPattern, DEFAULT_PATTERNS};
pub use message::{
    encode_a_response, encode_aaaa_response, encode_empty_response, parse_query, DnsQuery,
    CLASS_IN, DNS_HEADER_LEN, RCODE_FORMAT_ERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA,
};
pub use pool::{
    is_allocatable_fake_ip, normalize_domain, FakeIpPool, DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECS,
    FAKE_IP_ADDRESS_COUNT, FAKE_IP_BASE, FAKE_IP_PREFIX_LEN, MAX_TTL_SECS, MIN_TTL_SECS,
};

/// 判定 IP 是否位于内置 DNS 分配的 Fake-IP 网段（`198.18.0.0/15`）。
pub fn is_fake_ip(ip: IpAddr) -> bool {
    let shift = 32 - FAKE_IP_PREFIX_LEN;
    matches!(ip, IpAddr::V4(v4) if u32::from(v4) >> shift == u32::from(FAKE_IP_BASE) >> shift)
}

/// 一条查询的处理结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsDecision {
    /// 分配/复用了假 IP，`response` 是可直接写回客户端的完整 DNS 响应。
    FakeIp { ip: Ipv4Addr, response: Vec<u8> },
    /// 无答案响应（包括地址耗尽时的 SERVFAIL）。
    EmptyAnswer { response: Vec<u8> },
    /// 命中白名单或非 A/AAAA 查询：不接管，交给真实 DNS 解析。
    Bypass,
}

impl DnsDecision {
    /// 需要写回客户端的响应字节；`Bypass` 返回 `None`。
    pub fn response(&self) -> Option<&[u8]> {
        match self {
            DnsDecision::FakeIp { response, .. } | DnsDecision::EmptyAnswer { response } => {
                Some(response)
            }
            DnsDecision::Bypass => None,
        }
    }

    /// 命中的假 IP。
    pub fn fake_ip(&self) -> Option<Ipv4Addr> {
        match self {
            DnsDecision::FakeIp { ip, .. } => Some(*ip),
            _ => None,
        }
    }
}

/// fake-ip DNS 处理器。
#[derive(Debug)]
pub struct FakeIpDns {
    pool: FakeIpPool,
    filter: FakeIpFilter,
    ttl_secs: u8,
}

impl FakeIpDns {
    /// 默认配置：LRU 8192、默认白名单、TTL 3 秒。
    pub fn new() -> Self {
        Self::with_filter(FakeIpFilter::defaults(), DEFAULT_MAX_ENTRIES)
    }

    pub fn with_limits(limits: crate::StackLimits) -> Self {
        Self::with_filter(FakeIpFilter::defaults(), limits.dns_max_entries)
    }

    /// 指定白名单与 LRU 上限。
    pub fn with_filter(filter: FakeIpFilter, capacity: usize) -> Self {
        let mut pool = FakeIpPool::with_capacity(capacity);
        pool.set_ttl_secs(DEFAULT_TTL_SECS);
        Self {
            pool,
            filter,
            ttl_secs: DEFAULT_TTL_SECS,
        }
    }

    /// 池（诊断 / 测试）。
    pub fn pool(&self) -> &FakeIpPool {
        &self.pool
    }

    /// 白名单。
    pub fn filter(&self) -> &FakeIpFilter {
        &self.filter
    }

    /// 可追加运行时白名单（例如 `SceneRuleGroup.fake_ip_filter`）。
    pub fn filter_mut(&mut self) -> &mut FakeIpFilter {
        &mut self.filter
    }

    /// 当前 TTL（秒）。
    pub fn ttl_secs(&self) -> u8 {
        self.ttl_secs
    }

    /// 设置 TTL，自动收敛到 1~5 秒并同步到地址池。
    pub fn set_ttl_secs(&mut self, secs: u8) {
        self.ttl_secs = secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        self.pool.set_ttl_secs(self.ttl_secs);
    }

    /// 处理一条 DNS 查询报文。
    ///
    /// - 白名单命中 / 非 IN 类 / 非 A、AAAA → [`DnsDecision::Bypass`]；
    /// - A 查询 → 分配假 IP 并返回 A 响应；
    /// - AAAA 查询 → 返回空的 `NOERROR` 响应。
    ///
    /// `now_millis` 由调用方注入，便于测试时间相关行为（TTL / LRU）。
    pub fn handle_query(
        &mut self,
        packet: &[u8],
        now_millis: i64,
    ) -> Result<DnsDecision, StackError> {
        let query = parse_query(packet)?;
        if query.qclass != CLASS_IN {
            return Ok(DnsDecision::Bypass);
        }
        if self.filter.matches(&query.name) {
            return Ok(DnsDecision::Bypass);
        }

        match query.qtype {
            TYPE_A => {
                let ip = match self.pool.allocate(&query.name, now_millis) {
                    Ok(ip) => ip,
                    Err(StackError::FakeIpExhausted) => {
                        return Ok(DnsDecision::EmptyAnswer {
                            response: encode_empty_response(&query, message::RCODE_SERVFAIL),
                        })
                    }
                    Err(err) => return Err(err),
                };
                let response = encode_a_response(&query, ip, self.ttl_secs);
                Ok(DnsDecision::FakeIp { ip, response })
            }
            // AAAA(28) / SVCB(64) / HTTPS(65)：返回空 NOERROR 让浏览器立刻走 IPv4 A 假 IP，
            // 避免 Chrome 的 HTTPS/SVCB 查询穿透到国内物理 DNS 导致境外域名超时。
            TYPE_AAAA | 64 | 65 => Ok(DnsDecision::EmptyAnswer {
                response: encode_empty_response(&query, message::RCODE_NOERROR),
            }),
            _ => Ok(DnsDecision::Bypass),
        }
    }

    /// 假 IP → 域名反查；`Ipv6` 或不在池内返回 `None`。
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<&str> {
        match ip {
            IpAddr::V4(v4) => self.pool.lookup_domain(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// 数据面反查并刷新 LRU，保持 DNS 租约到期时间不变。
    pub fn lookup_domain_touch(&mut self, ip: IpAddr) -> Option<&str> {
        match ip {
            IpAddr::V4(v4) => self.pool.lookup_domain_touch(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// 域名 → 假 IP（不存在或已过期返回 `None`）。
    pub fn lookup_ip(&self, domain: &str, now_millis: i64) -> Option<Ipv4Addr> {
        self.pool.lookup_ip(domain, now_millis)
    }

    /// 主动清空缓存（切换线路 / 规则组开关时调用，避免旧假 IP 残留）。
    ///
    /// 返回被清理的条目数。
    pub fn clear_cache(&mut self) -> usize {
        self.pool.clear()
    }

    pub fn clear_cache_at(&mut self, now_millis: i64) -> usize {
        self.pool.clear_at(now_millis)
    }

    /// 回收过期条目。
    pub fn purge_expired(&mut self, now_millis: i64) -> usize {
        self.pool.purge_expired(now_millis)
    }
}

impl Default for FakeIpDns {
    fn default() -> Self {
        Self::new()
    }
}

/// 构造一条 A 查询报文（测试与内置诊断用）。
pub fn build_a_query(id: u16, name: &str) -> Vec<u8> {
    build_query(id, name, TYPE_A)
}

/// 构造一条指定类型的 DNS 查询报文。
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in normalize_domain(name).split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn dns() -> FakeIpDns {
        FakeIpDns::new()
    }

    #[test]
    fn a_query_allocates_a_fake_ip_and_responds() {
        let mut dns = dns();
        let packet = build_a_query(7, "intranet.corp.example");
        let decision = dns.handle_query(&packet, 0).unwrap();

        let DnsDecision::FakeIp { ip, response } = decision else {
            panic!("A 查询必须返回假 IP，实际 {decision:?}");
        };
        assert_eq!(ip.octets()[0..2], [198, 18]);
        assert_eq!(
            dns.lookup_domain(IpAddr::V4(ip)),
            Some("intranet.corp.example")
        );

        let parsed = parse_query(&response[..]).err();
        // 响应不是查询，parse_query 必然报错；直接从字节验证答案。
        assert!(parsed.is_some());
        let question_len = response.len() - 16;
        assert!(question_len > DNS_HEADER_LEN);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(&response[response.len() - 4..], &ip.octets());
    }

    #[test]
    fn repeated_a_query_reuses_the_ip() {
        let mut dns = dns();
        let packet = build_a_query(1, "same.example");
        let first = dns.handle_query(&packet, 0).unwrap().fake_ip().unwrap();
        let second = dns.handle_query(&packet, 500).unwrap().fake_ip().unwrap();
        assert_eq!(first, second);
        assert_eq!(dns.pool().len(), 1);
    }

    #[test]
    fn filtered_domains_bypass_fake_ip() {
        let mut dns = dns();
        for name in [
            "printer.local",
            "time.apple.com",
            "stun.example.com",
            "public.easytier.cn",
            "login.sangfor.com",
        ] {
            let decision = dns.handle_query(&build_a_query(1, name), 0).unwrap();
            assert_eq!(decision, DnsDecision::Bypass, "{name} 应 Bypass");
            assert!(dns.pool().is_empty(), "{name} 不应占用假 IP");
        }
    }

    #[test]
    fn aaaa_query_returns_empty_answer() {
        let mut dns = dns();
        let packet = build_query(2, "v6.example", TYPE_AAAA);
        let decision = dns.handle_query(&packet, 0).unwrap();
        let DnsDecision::EmptyAnswer { response } = decision else {
            panic!("AAAA 查询应返回空答案，实际 {decision:?}");
        };
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert!(dns.pool().is_empty());
    }

    #[test]
    fn non_a_queries_bypass() {
        let mut dns = dns();
        let packet = build_query(3, "mail.example", 15); // MX
        assert_eq!(dns.handle_query(&packet, 0).unwrap(), DnsDecision::Bypass);
    }

    #[test]
    fn custom_filter_supports_scene_group_whitelist() {
        let mut filter = FakeIpFilter::defaults();
        filter.extend(["+corp.internal", "*.sso.corp"]);
        let mut dns = FakeIpDns::with_filter(filter, 16);

        assert_eq!(
            dns.handle_query(&build_a_query(1, "vpn.corp.internal"), 0)
                .unwrap(),
            DnsDecision::Bypass
        );
        assert_eq!(
            dns.handle_query(&build_a_query(1, "login.sso.corp"), 0)
                .unwrap(),
            DnsDecision::Bypass
        );
        assert!(dns
            .handle_query(&build_a_query(1, "public.example"), 0)
            .unwrap()
            .fake_ip()
            .is_some());
    }

    #[test]
    fn clear_cache_keeps_outstanding_reverse_leases() {
        let mut dns = dns();
        let ip = dns
            .handle_query(&build_a_query(1, "flush.example"), 0)
            .unwrap()
            .fake_ip()
            .unwrap();
        assert_eq!(dns.clear_cache(), 1);
        assert_eq!(dns.lookup_domain(IpAddr::V4(ip)), Some("flush.example"));
        assert!(dns.lookup_ip("flush.example", 0).is_none());
    }

    #[test]
    fn ttl_is_bounded_and_reflected_in_expiry() {
        let mut dns = dns();
        dns.set_ttl_secs(42);
        assert_eq!(dns.ttl_secs(), MAX_TTL_SECS);
        let ip = dns
            .handle_query(&build_a_query(1, "ttl.example"), 0)
            .unwrap()
            .fake_ip()
            .unwrap();
        assert!(dns.lookup_ip("ttl.example", 4_999).is_some());
        assert!(dns.lookup_ip("ttl.example", 5_000).is_none());
        assert_eq!(dns.lookup_domain(IpAddr::V4(ip)), Some("ttl.example"));
    }

    #[test]
    fn lru_capacity_is_enforced_through_the_public_api() {
        let mut dns = FakeIpDns::with_filter(FakeIpFilter::defaults(), 2);
        let a = dns
            .handle_query(&build_a_query(1, "a.example"), 0)
            .unwrap()
            .fake_ip()
            .unwrap();
        let b = dns
            .handle_query(&build_a_query(2, "b.example"), 0)
            .unwrap()
            .fake_ip()
            .unwrap();
        // 触碰 a 后再插入 c，b 应被淘汰。
        assert_eq!(
            dns.handle_query(&build_a_query(3, "a.example"), 1)
                .unwrap()
                .fake_ip()
                .unwrap(),
            a
        );
        let c = dns
            .handle_query(&build_a_query(4, "c.example"), 2)
            .unwrap()
            .fake_ip()
            .unwrap();

        assert_eq!(dns.pool().len(), 2);
        assert_eq!(dns.lookup_domain(IpAddr::V4(a)), Some("a.example"));
        assert!(dns.lookup_ip("b.example", 2).is_none(), "b 应为 LRU 被淘汰");
        assert_eq!(dns.lookup_domain(IpAddr::V4(c)), Some("c.example"));
        let _ = b;
    }

    #[test]
    fn malformed_packets_are_reported_not_panicked() {
        let mut dns = dns();
        assert!(dns.handle_query(&[], 0).is_err());
        assert!(dns.handle_query(&[0u8; 11], 0).is_err());
    }

    #[test]
    fn decision_helpers_are_stable() {
        let mut dns = dns();
        let decision = dns.handle_query(&build_a_query(1, "x.example"), 0).unwrap();
        assert!(decision.response().is_some());
        assert!(decision.fake_ip().is_some());

        let bypass = dns.handle_query(&build_a_query(1, "a.local"), 0).unwrap();
        assert!(bypass.response().is_none());
        assert!(bypass.fake_ip().is_none());
    }

    #[test]
    fn ipv6_reverse_lookup_is_none() {
        let dns = dns();
        assert!(dns.lookup_domain(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_none());
    }
}
