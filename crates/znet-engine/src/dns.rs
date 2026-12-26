use znet_stack::{
    dns::{normalize_domain, parse_query, DnsDecision as Answer, FakeIpDns},
    StackError, StackLimits,
};

#[derive(Debug, PartialEq, Eq)]
pub enum DnsDecision {
    ForwardGatewayDns,
    BootstrapDirect,
    DirectUpstream,
    FakeIp,
}

pub struct DnsDispatcher {
    pub internal_suffixes: Vec<String>,
    pub bootstrap_hosts: Vec<String>,
    pub direct_hosts: Vec<String>,
    fake: FakeIpDns,
}

impl DnsDispatcher {
    pub fn new(limits: StackLimits) -> Self {
        Self {
            internal_suffixes: vec!["et.net".into()],
            bootstrap_hosts: vec![],
            direct_hosts: vec![],
            fake: FakeIpDns::with_limits(limits),
        }
    }
    pub fn add_filter(&mut self, pattern: &str) -> bool {
        self.fake.filter_mut().push(pattern)
    }
    pub fn flush(&mut self, now: i64) {
        self.fake.clear_cache_at(now);
    }
    pub fn cache(&self) -> &FakeIpDns {
        &self.fake
    }
    pub fn decide(&self, name: &str) -> DnsDecision {
        let name = normalize_domain(name);
        let exact = |host: &String| normalize_domain(host) == name;
        if self.internal_suffixes.iter().any(|s| {
            let suffix = normalize_domain(s.trim_start_matches('.'));
            name.strip_suffix(&suffix)
                .is_some_and(|p| p.is_empty() || p.ends_with('.'))
        }) {
            DnsDecision::ForwardGatewayDns
        } else if self.bootstrap_hosts.iter().any(exact) {
            DnsDecision::BootstrapDirect
        } else if self.direct_hosts.iter().any(exact) || self.fake.filter().matches(&name) {
            DnsDecision::DirectUpstream
        } else {
            DnsDecision::FakeIp
        }
    }

    /// Only the FakeIp branch can allocate a mapping. Unavailable gateway DNS
    /// must fail locally, never retry against the public upstream.
    pub fn dispatch(
        &mut self,
        query: &[u8],
        now_ms: i64,
    ) -> Result<(DnsDecision, Option<Answer>), StackError> {
        let decision = self.decide(&parse_query(query)?.name);
        let answer = if decision == DnsDecision::FakeIp {
            Some(self.fake.handle_query(query, now_ms)?)
        } else {
            None
        };
        Ok((decision, answer))
    }
}
