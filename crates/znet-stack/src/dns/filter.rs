//! `fake-ip-filter` 白名单。
//!
//! 命中白名单的域名**不分配假 IP**，返回 [`crate::dns::DnsDecision::Bypass`]，
//! 交给真实 DNS 解析。原因见 `ARCHITECTURE.md` §2.3：假 IP 会把这些流量
//! 骗进 TUN，而它们要么必须走真实地址（NTP / STUN / 局域网），要么必须
//! 由系统解析（EasyTier 中继 / 发现、aTrust 认证），一旦误伤就是「能上网但
//! 组网登录不上」这类最难查的故障。
//!
//! 支持三种写法：
//!
//! - `*.example.com`：glob，`*` 可跨 `.`；
//! - `+example.com` / `.example.com` / `example.com.`：后缀（含自身与子域）；
//! - `pool.ntp.org`：精确匹配。

use super::pool::normalize_domain;

/// 默认白名单：直接返回真实 IP 的域名。
///
/// 覆盖局域网、基础网络服务及依赖真实 DNS 的常用应用。
/// 海外 AI 等代理目标仍使用 Fake-IP，以便代理收到原始域名。
pub const DEFAULT_PATTERNS: &[&str] = &[
    // 局域网 mDNS / LLMNR / 家庭网关
    "*.local",
    "*.lan",
    "*.localdomain",
    "*.home.arpa",
    "*.invalid",
    "*.test",
    // NTP：假 IP 会让时间同步把包送进代理
    "*.ntp.org",
    "pool.ntp.org",
    "time.*",
    "ntp.*",
    "*.time.apple.com",
    // STUN：NAT 类型探测必须直达（覆盖 stun.xxx、stun1~stun99.xxx 及 *.stun.xxx）
    "stun.*",
    "stun?.*",
    "stun??.*",
    "*.stun.*",
    // EasyTier 中继 / 发现 / MagicDNS
    "*.easytier.cn",
    "*.easytier.top",
    "easytier.*",
    "*.et.net",
    // aTrust 登录 / 认证
    "*.sangfor.com",
    "*.sangfor.com.cn",
    "*.atrust.com",
    "atrust.*",
    // 微信 / 企业微信 / QQ 及其图片和头像服务
    "+weixin.qq.com",
    "+weixinbridge.com",
    "+wechat.com",
    "+wx.qq.com",
    "+qpic.cn",
    "+qlogo.cn",
    // 国内即时通信与协作
    "+dingtalk.com",
    "+feishu.cn",
    "+larkoffice.com",
    // 系统联网探测、强制门户检测和 Apple 推送
    "+push.apple.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    // 支付与认证
    "+alipay.com",
    "+tenpay.com",
];

/// 单条白名单规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterPattern {
    /// 精确匹配。
    Exact(String),
    /// 后缀匹配：`host == suffix` 或以 `.suffix` 结尾。
    Suffix(String),
    /// glob 匹配，`*` 匹配任意长度（可跨点），`?` 匹配单个字符。
    Glob(String),
}

impl FilterPattern {
    /// 解析一条规则；空串或非法输入返回 `None`。
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let lowered = raw.to_ascii_lowercase();

        if let Some(rest) = lowered.strip_prefix('+') {
            return bare_suffix(rest);
        }
        if let Some(rest) = lowered.strip_prefix('.') {
            return bare_suffix(rest);
        }
        if let Some(rest) = lowered.strip_suffix('.') {
            return bare_suffix(rest);
        }
        if lowered.contains('*') || lowered.contains('?') {
            return Some(FilterPattern::Glob(lowered));
        }
        Some(FilterPattern::Exact(lowered))
    }

    /// 域名是否命中该规则。
    pub fn matches(&self, host: &str) -> bool {
        self.matches_normalized(&normalize_domain(host))
    }

    fn matches_normalized(&self, host: &str) -> bool {
        match self {
            FilterPattern::Exact(pattern) => host == pattern,
            FilterPattern::Suffix(suffix) => {
                host == suffix
                    || host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            FilterPattern::Glob(pattern) => glob_match(pattern.as_bytes(), host.as_bytes()),
        }
    }
}

fn bare_suffix(raw: &str) -> Option<FilterPattern> {
    let raw = raw.trim().trim_matches('.');
    if raw.is_empty() {
        None
    } else {
        Some(FilterPattern::Suffix(raw.to_ascii_lowercase()))
    }
}

/// 轻量 glob：`*` 任意长度、`?` 单字符，其余按字面比较。
///
/// 只用经典双指针回溯，避免为一条白名单引入正则依赖。
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    // Preserve '?' semantics on UTF-8 hostnames without allocating a char vector.
    let next = |mut i: usize| {
        i += 1;
        while i < text.len() && text[i] & 0xc0 == 0x80 {
            i += 1;
        }
        i
    };
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);

    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'?' {
            p += 1;
            t = next(t);
        } else if p < pattern.len() && pattern[p] == text[t] && pattern[p] != b'*' {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            resume = t;
            p += 1;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            resume = next(resume);
            t = resume;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// `fake-ip-filter` 白名单。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FakeIpFilter {
    patterns: Vec<FilterPattern>,
}

impl FakeIpFilter {
    /// 空白名单（所有域名都分配假 IP）。
    pub fn empty() -> Self {
        Self {
            patterns: Vec::new(),
        }
    }

    /// 内置默认白名单。
    pub fn defaults() -> Self {
        Self {
            patterns: DEFAULT_PATTERNS
                .iter()
                .filter_map(|pattern| FilterPattern::parse(pattern))
                .collect(),
        }
    }

    /// 追加一条规则，返回是否解析成功。
    pub fn push(&mut self, raw: &str) -> bool {
        match FilterPattern::parse(raw) {
            Some(pattern) => {
                self.patterns.push(pattern);
                true
            }
            None => false,
        }
    }

    /// 批量追加，忽略非法项。
    pub fn extend<'a, I: IntoIterator<Item = &'a str>>(&mut self, raw: I) -> usize {
        let mut added = 0;
        for item in raw {
            if self.push(item) {
                added += 1;
            }
        }
        added
    }

    /// 域名是否应跳过假 IP（`Bypass`）。
    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_domain(host);
        self.patterns
            .iter()
            .any(|pattern| pattern.matches_normalized(&host))
    }

    pub fn patterns(&self) -> &[FilterPattern] {
        &self.patterns
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bypass_local_and_lan_names() {
        let filter = FakeIpFilter::defaults();
        assert!(filter.matches("printer.local"));
        assert!(filter.matches("nas.lan"));
        assert!(!filter.matches("example.com"));
    }

    #[test]
    fn defaults_bypass_ntp_stun_easytier_and_atrust() {
        let filter = FakeIpFilter::defaults();
        // NTP
        assert!(filter.matches("time.apple.com"));
        assert!(filter.matches("pool.ntp.org"));
        // STUN
        assert!(filter.matches("stun.l.google.com"));
        assert!(filter.matches("stun1.l.google.com"));
        assert!(filter.matches("stun4.l.google.com"));
        assert!(filter.matches("stun12.example.com"));
        assert!(filter.matches("global.stun.twilio.com"));
        assert!(!filter.matches("stunning.example.com"));
        // EasyTier 中继 / 发现
        assert!(filter.matches("public.easytier.cn"));
        assert!(filter.matches("easytier.top"));
        // aTrust 认证
        assert!(filter.matches("login.sangfor.com"));
        assert!(filter.matches("atrust.company.com"));
    }

    #[test]
    fn defaults_bypass_common_app_and_connectivity_domains() {
        let filter = FakeIpFilter::defaults();
        for host in [
            "wechat.com",
            "alipay.com",
            "tenpay.com",
            "weixin.qq.com",
            "dingtalk.com",
            "feishu.cn",
            "nested.login.weixin.qq.com",
            "nested.auth.alipay.com",
            "login.weixin.qq.com",
            "work.weixin.qq.com",
            "res.weixinbridge.com",
            "web.wechat.com",
            "wx2.wx.qq.com",
            "mmbiz.qpic.cn",
            "thirdwx.qlogo.cn",
            "login.dingtalk.com",
            "open.feishu.cn",
            "login.larkoffice.com",
            "courier.push.apple.com",
            "captive.apple.com",
            "connectivitycheck.gstatic.com",
            "www.msftconnecttest.com",
            "www.msftncsi.com",
            "auth.alipay.com",
            "pay.tenpay.com",
        ] {
            assert!(filter.matches(host), "{host}");
        }
    }

    #[test]
    fn defaults_require_domain_boundaries_and_exact_connectivity_probes() {
        let filter = FakeIpFilter::defaults();
        for host in [
            "evilwechat.com",
            "notalipay.com",
            "wechat.com.example.org",
            "foo.captive.apple.com",
            "foo.connectivitycheck.gstatic.com",
            "foo.www.msftconnecttest.com",
            "foo.www.msftncsi.com",
        ] {
            assert!(!filter.matches(host), "{host}");
        }
    }

    #[test]
    fn defaults_keep_overseas_ai_and_proxy_domains_on_fake_ip() {
        let filter = FakeIpFilter::defaults();
        for host in [
            "daily-cloudcode-pa.googleapis.com",
            "chatgpt.com",
            "api.openai.com",
            "api.anthropic.com",
            "claude.ai",
            "www.google.com",
            "api.github.com",
        ] {
            assert!(!filter.matches(host), "{host}");
        }
    }

    #[test]
    fn suffix_forms_match_self_and_subdomains_only() {
        for raw in ["+corp.example", ".corp.example", "corp.example."] {
            let pattern = FilterPattern::parse(raw).expect(raw);
            assert!(pattern.matches("corp.example"), "{raw}");
            assert!(pattern.matches("vpn.corp.example"), "{raw}");
            assert!(!pattern.matches("evilcorp.example"), "{raw}");
            assert!(!pattern.matches("corp.example.evil"), "{raw}");
        }
    }

    #[test]
    fn glob_star_crosses_dots_and_question_matches_one_char() {
        let pattern = FilterPattern::parse("*.example.com").unwrap();
        assert!(pattern.matches("a.b.example.com"));
        assert!(!pattern.matches("example.com"));

        let pattern = FilterPattern::parse("node-?.example").unwrap();
        assert!(pattern.matches("node-1.example"));
        assert!(pattern.matches("node-甲.example"));
        assert!(!pattern.matches("node-12.example"));
    }

    #[test]
    fn exact_rule_does_not_match_subdomains() {
        let pattern = FilterPattern::parse("pool.ntp.org").unwrap();
        assert!(pattern.matches("POOL.NTP.ORG."));
        assert!(!pattern.matches("a.pool.ntp.org"));
    }

    #[test]
    fn matching_is_case_insensitive() {
        let filter = FakeIpFilter::defaults();
        assert!(filter.matches("Printer.LOCAL"));
    }

    #[test]
    fn custom_patterns_can_be_added_and_invalid_ones_rejected() {
        let mut filter = FakeIpFilter::empty();
        assert!(filter.push("+internal.example"));
        assert!(filter.push("*.sso.example"));
        assert!(!filter.push("   "));
        assert_eq!(filter.len(), 2);
        assert!(filter.matches("a.internal.example"));
        assert!(filter.matches("login.sso.example"));
        assert!(!filter.matches("example.com"));
    }

    #[test]
    fn extend_returns_number_of_accepted_patterns() {
        let mut filter = FakeIpFilter::empty();
        assert_eq!(filter.extend(["*.a", "", "+b", ".c"]), 3);
        assert!(!filter.is_empty());
        assert_eq!(filter.len(), 3);
    }

    #[test]
    fn empty_filter_never_matches() {
        let filter = FakeIpFilter::empty();
        assert!(!filter.matches("anything.example"));
        assert!(filter.is_empty());
    }
}
