//! fake-ip 地址池。
//!
//! 地址空间固定为 `198.18.0.0/15`（RFC 2544 基准测试网段，公网不可路由，
//! 见 `ARCHITECTURE.md` §2.3）。客户端把域名映射成该网段内的假 IP 写入 TUN，
//! 数据面再按假 IP 反查回域名，经 SOCKS5 `ATYP=3` 把域名透传给真实出口。
//!
//! 三条硬约束：
//!
//! 1. **TTL 只有 1~5 秒**：DNS 负缓存与长 TTL 会让切线路后短时不可用，
//!    因此池内条目按毫秒计时，`now_millis` 由调用方注入（便于测试）。
//! 2. **LRU 上限 8192**：域名规模必须封顶，否则长期运行会吃光内存。
//! 3. **假 IP → 域名必须可反查**：反查表与正向表同生共死，条目被淘汰时一起删。

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use crate::error::StackError;

/// fake-ip 网段基址。
pub const FAKE_IP_BASE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);

/// fake-ip 网段前缀长度。
pub const FAKE_IP_PREFIX_LEN: u8 = 15;

/// `198.18.0.0/15` 的地址总数（131072）。
pub const FAKE_IP_ADDRESS_COUNT: u32 = 1 << (32 - FAKE_IP_PREFIX_LEN as u32);

/// 默认 LRU 上限。
pub const DEFAULT_MAX_ENTRIES: usize = 8192;

/// TTL 下界（秒）。
pub const MIN_TTL_SECS: u8 = 1;
/// TTL 上界（秒）。
pub const MAX_TTL_SECS: u8 = 5;
/// 默认 TTL（秒）。
pub const DEFAULT_TTL_SECS: u8 = 3;

/// 域名规范化：去空白、去尾点、转小写。
///
/// DNS 域名大小写不敏感，若这里不统一，`Example.COM.` 与 `example.com`
/// 会各占一个假 IP，反查也会分裂。
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 条目索引 → 假 IP。索引从 2 开始，跳过网段地址和虚拟 DNS。
fn ip_for_index(index: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(FAKE_IP_BASE) + index)
}

#[derive(Debug, Clone)]
struct Entry {
    domain: String,
    ip: Ipv4Addr,
    expires_at_millis: i64,
    /// LRU 序号；`order` 里同一域名可能有多条记录，只认序号最新的那条。
    tick: u64,
}

/// fake-ip 地址池。
#[derive(Debug)]
pub struct FakeIpPool {
    capacity: usize,
    ttl_millis: i64,
    by_domain: HashMap<String, Entry>,
    by_ip: HashMap<Ipv4Addr, String>,
    order: VecDeque<(String, u64)>,
    free: Vec<Ipv4Addr>,
    recently_removed: VecDeque<(Ipv4Addr, i64)>,
    next_index: u32,
    tick: u64,
}

impl FakeIpPool {
    /// 默认容量与默认 TTL。
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_ENTRIES)
    }

    /// 指定 LRU 上限；超出网段容量时自动收敛到可用上限。
    pub fn with_capacity(capacity: usize) -> Self {
        let max_usable = (FAKE_IP_ADDRESS_COUNT - 2) as usize;
        Self {
            capacity: capacity.clamp(1, max_usable),
            ttl_millis: DEFAULT_TTL_SECS as i64 * 1000,
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
            order: VecDeque::new(),
            free: Vec::new(),
            recently_removed: VecDeque::new(),
            next_index: 1,
            tick: 0,
        }
    }

    /// 调整 TTL，入参自动收敛到 1~5 秒。
    pub fn set_ttl_secs(&mut self, secs: u8) {
        self.ttl_millis = secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS) as i64 * 1000;
    }

    /// 当前 TTL（秒）。
    pub fn ttl_secs(&self) -> u8 {
        (self.ttl_millis / 1000) as u8
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.by_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }

    /// 为域名分配假 IP（已存在且未过期则复用）。
    ///
    /// 过期条目会先被回收；容量满时按 LRU 淘汰最久未使用的域名。
    pub fn allocate(&mut self, domain: &str, now_millis: i64) -> Result<Ipv4Addr, StackError> {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return Err(StackError::Malformed(
                "cannot allocate a fake ip for an empty domain".into(),
            ));
        }

        self.tick += 1;
        let tick = self.tick;

        if let Some(entry) = self.by_domain.get_mut(&domain) {
            if entry.expires_at_millis > now_millis {
                let ip = entry.ip;
                entry.tick = tick;
                self.order.push_back((domain, tick));
                self.compact_order();
                return Ok(ip);
            }
        }

        // 过期或从未分配：先清掉旧映射，再用同一域名重建。
        self.remove_domain(&domain, now_millis);

        while self.by_domain.len() >= self.capacity {
            if !self.evict_lru(now_millis) {
                break;
            }
        }

        let ip = match self.free.pop() {
            Some(ip) => ip,
            None => {
                let mut allocated = None;
                for _ in 0..(FAKE_IP_ADDRESS_COUNT - 2) {
                    if self.next_index + 1 >= FAKE_IP_ADDRESS_COUNT {
                        self.next_index = 1;
                    }
                    self.next_index += 1;
                    let candidate = ip_for_index(self.next_index);
                    if !self.by_ip.contains_key(&candidate) {
                        allocated = Some(candidate);
                        break;
                    }
                }
                allocated.ok_or_else(|| {
                    StackError::Malformed("fake ip pool exhausted the 198.18.0.0/15 range".into())
                })?
            }
        };

        self.by_domain.insert(
            domain.clone(),
            Entry {
                ip,
                domain: domain.clone(),
                expires_at_millis: now_millis + self.ttl_millis,
                tick,
            },
        );
        self.by_ip.insert(ip, domain.clone());
        self.order.push_back((domain, tick));
        self.compact_order();
        Ok(ip)
    }

    /// 域名 → 假 IP；条目不存在或已过期返回 `None`。
    pub fn lookup_ip(&self, domain: &str, now_millis: i64) -> Option<Ipv4Addr> {
        let domain = normalize_domain(domain);
        self.by_domain
            .get(&domain)
            .filter(|entry| entry.expires_at_millis > now_millis)
            .map(|entry| entry.ip)
    }

    /// 假 IP → 域名（反查）；不在池内返回 `None`。
    ///
    /// 反查**不看 TTL**：包已经发出来了，即使条目刚过期也要能还原域名，
    /// 否则这最后一个包会命中错误的线路。
    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    /// 主动清空缓存，返回被清理的条目数。
    pub fn clear(&mut self) -> usize {
        let removed = self.by_domain.len();
        self.recently_removed.clear();
        self.by_domain.clear();
        self.by_ip.clear();
        self.order.clear();
        self.free.clear();
        removed
    }

    /// Keep a bounded sample of old mappings for diagnostics when flushing the pool.
    pub fn clear_at(&mut self, now_millis: i64) -> usize {
        let mut removed = std::mem::take(&mut self.recently_removed);
        for ip in self.by_ip.keys().take(256) {
            if removed.len() == 256 {
                removed.pop_front();
            }
            removed.push_back((*ip, now_millis));
        }
        let count = self.clear();
        self.recently_removed = removed;
        count
    }

    /// 回收所有过期条目，返回数量。
    pub fn purge_expired(&mut self, now_millis: i64) -> usize {
        let expired: Vec<String> = self
            .by_domain
            .iter()
            .filter(|(_, entry)| entry.expires_at_millis <= now_millis)
            .map(|(domain, _)| domain.clone())
            .collect();
        let count = expired.len();
        for domain in expired {
            self.remove_domain(&domain, now_millis);
        }
        count
    }

    /// 当前所有映射（诊断 / 测试用）：`(域名, 假 IP, 过期时间)`。
    pub fn entries(&self) -> Vec<(String, Ipv4Addr, i64)> {
        self.by_domain
            .values()
            .map(|entry| (entry.domain.clone(), entry.ip, entry.expires_at_millis))
            .collect()
    }

    pub fn recently_removed(&self, ip: Ipv4Addr, now_millis: i64) -> bool {
        self.recently_removed.iter().rev().any(|(removed, at)| {
            *removed == ip && (0..=120_000).contains(&now_millis.saturating_sub(*at))
        })
    }

    fn remove_domain(&mut self, domain: &str, now_millis: i64) {
        if let Some(entry) = self.by_domain.remove(domain) {
            self.by_ip.remove(&entry.ip);
            self.free.push(entry.ip);
            if self.recently_removed.len() == 256 {
                self.recently_removed.pop_front();
            }
            self.recently_removed.push_back((entry.ip, now_millis));
        }
    }

    /// 淘汰最久未使用的一条；`order` 中过期的历史记录会被跳过。
    fn evict_lru(&mut self, now_millis: i64) -> bool {
        while let Some((domain, tick)) = self.order.pop_front() {
            let is_current = self
                .by_domain
                .get(&domain)
                .map(|entry| entry.tick == tick)
                .unwrap_or(false);
            if is_current {
                self.remove_domain(&domain, now_millis);
                return true;
            }
        }
        false
    }

    /// `order` 只是 LRU 辅助队列，保留上限即可，避免只为排序而无限增长。
    fn compact_order(&mut self) {
        let limit = self.capacity.saturating_mul(4).max(64);
        while self.order.len() > limit {
            self.order.pop_front();
        }
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_expired_and_flushed_mappings_for_a_bounded_period() {
        let mut pool = FakeIpPool::with_capacity(2);
        let expired = pool.allocate("old.example", 100).unwrap();
        pool.purge_expired(10_000);
        assert!(pool.recently_removed(expired, 10_001));
        assert!(!pool.recently_removed(expired, 130_001));
        let flushed = pool.allocate("flush.example", 11_000).unwrap();
        pool.clear_at(12_000);
        assert!(pool.lookup_domain(flushed).is_none());
        assert!(pool.recently_removed(flushed, 12_001));
    }

    #[test]
    fn first_allocation_is_inside_the_fake_range() {
        let mut pool = FakeIpPool::new();
        let ip = pool.allocate("example.com", 0).unwrap();
        assert_eq!(ip.octets()[0..2], [198, 18]);
        assert_eq!(ip, ip_for_index(2));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn same_domain_reuses_the_same_ip() {
        let mut pool = FakeIpPool::new();
        let a = pool.allocate("example.com", 0).unwrap();
        let b = pool.allocate("example.com", 1_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn domain_normalization_merges_case_and_trailing_dot() {
        let mut pool = FakeIpPool::new();
        let a = pool.allocate("Example.COM.", 0).unwrap();
        let b = pool.allocate("example.com", 0).unwrap();
        assert_eq!(a, b);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn reverse_lookup_returns_the_original_domain() {
        let mut pool = FakeIpPool::new();
        let ip = pool.allocate("intranet.corp.example", 0).unwrap();
        assert_eq!(pool.lookup_domain(ip), Some("intranet.corp.example"));
        assert_eq!(pool.lookup_domain(Ipv4Addr::new(198, 18, 1, 255)), None);
    }

    #[test]
    fn entries_expire_after_the_configured_ttl() {
        let mut pool = FakeIpPool::new();
        pool.set_ttl_secs(2);
        let ip = pool.allocate("short.example", 0).unwrap();
        assert_eq!(pool.lookup_ip("short.example", 1_999), Some(ip));
        assert_eq!(pool.lookup_ip("short.example", 2_000), None);
        // 反查在过期后仍然可用（最后一个包要能还原域名）。
        assert_eq!(pool.lookup_domain(ip), Some("short.example"));
    }

    #[test]
    fn expired_entry_is_reallocated_on_next_query() {
        let mut pool = FakeIpPool::new();
        pool.set_ttl_secs(1);
        let first = pool.allocate("rotate.example", 0).unwrap();
        let second = pool.allocate("rotate.example", 5_000).unwrap();
        // 过期条目释放的地址会被立即回收复用；关键是映射与过期时间被刷新。
        assert_eq!(pool.lookup_domain(second), Some("rotate.example"));
        assert_eq!(pool.lookup_ip("rotate.example", 5_000), Some(second));
        assert_eq!(pool.lookup_ip("rotate.example", 6_000), None);
        assert_eq!(pool.len(), 1);
        let _ = first;
    }

    #[test]
    fn ttl_is_clamped_to_one_through_five_seconds() {
        let mut pool = FakeIpPool::new();
        pool.set_ttl_secs(0);
        assert_eq!(pool.ttl_secs(), MIN_TTL_SECS);
        pool.set_ttl_secs(60);
        assert_eq!(pool.ttl_secs(), MAX_TTL_SECS);
    }

    #[test]
    fn capacity_is_bounded_by_lru_eviction() {
        let mut pool = FakeIpPool::with_capacity(2);
        let a = pool.allocate("a.example", 0).unwrap();
        let b = pool.allocate("b.example", 0).unwrap();
        // 触碰 a，使其成为最近使用。
        assert_eq!(pool.allocate("a.example", 1).unwrap(), a);
        let c = pool.allocate("c.example", 2).unwrap();

        assert_eq!(pool.len(), 2);
        assert_eq!(pool.lookup_domain(a), Some("a.example"));
        assert!(
            pool.lookup_ip("b.example", 2).is_none(),
            "b 应为 LRU 被淘汰"
        );
        assert_eq!(pool.lookup_domain(c), Some("c.example"));
        let _ = b;
    }

    #[test]
    fn evicted_ips_are_recycled() {
        let mut pool = FakeIpPool::with_capacity(1);
        let first = pool.allocate("one.example", 0).unwrap();
        let second = pool.allocate("two.example", 0).unwrap();
        assert_eq!(first, second, "容量 1 时应复用刚释放的地址");
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn clear_empties_both_directions_and_returns_count() {
        let mut pool = FakeIpPool::new();
        let ip = pool.allocate("one.example", 0).unwrap();
        pool.allocate("two.example", 0).unwrap();
        assert_eq!(pool.clear(), 2);
        assert!(pool.is_empty());
        assert_eq!(pool.lookup_domain(ip), None);
        assert_eq!(pool.allocate("three.example", 0).unwrap(), ip_for_index(4));
        pool.clear();
        pool.next_index = FAKE_IP_ADDRESS_COUNT - 1;
        assert_eq!(pool.allocate("wrap.example", 0).unwrap(), ip_for_index(2));
        // Wrap around again while 198.18.0.2 is still active: must skip it.
        pool.next_index = FAKE_IP_ADDRESS_COUNT - 1;
        assert_eq!(pool.allocate("wrap2.example", 0).unwrap(), ip_for_index(3));
        assert_eq!(pool.lookup_domain(ip_for_index(2)), Some("wrap.example"));
    }

    #[test]
    fn purge_expired_only_removes_old_entries() {
        let mut pool = FakeIpPool::new();
        pool.set_ttl_secs(1);
        pool.allocate("old.example", 0).unwrap();
        pool.allocate("new.example", 2_000).unwrap();
        assert_eq!(pool.purge_expired(2_500), 1);
        assert!(pool.lookup_ip("new.example", 2_500).is_some());
        assert!(pool.lookup_ip("old.example", 2_500).is_none());
    }

    #[test]
    fn empty_domain_is_rejected() {
        let mut pool = FakeIpPool::new();
        assert!(pool.allocate("   ", 0).is_err());
    }

    #[test]
    fn allocations_stay_unique_up_to_capacity() {
        let mut pool = FakeIpPool::with_capacity(64);
        let mut seen = std::collections::HashSet::new();
        for i in 0..64 {
            let domain = format!("host{i}.example");
            let ip = pool.allocate(&domain, 0).unwrap();
            assert!(seen.insert(ip), "假 IP 重复分配: {ip}");
        }
        assert_eq!(pool.len(), 64);
    }
}
