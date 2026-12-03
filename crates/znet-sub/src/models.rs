use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::Write, path::Path};
use znet_core::{NetError, NetResult, Outbound};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FetchPolicy {
    #[default]
    Auto,
    Direct,
    Proxy(String),
}
impl Serialize for FetchPolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&match self {
            Self::Auto => "auto".into(),
            Self::Direct => "direct".into(),
            Self::Proxy(name) => format!("proxy:{name}"),
        })
    }
}
impl<'de> Deserialize<'de> for FetchPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.as_str() {
            "auto" => Ok(Self::Auto),
            "direct" => Ok(Self::Direct),
            _ => s
                .strip_prefix("proxy:")
                .filter(|n| !n.is_empty())
                .map(|n| Self::Proxy(n.into()))
                .ok_or_else(|| serde::de::Error::custom("expected auto, direct or proxy:<name>")),
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelectMode {
    #[default]
    AutoUrltest,
    ManualSelect,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub import_rules: bool,
    pub user_agent: String,
    pub update_interval_secs: u64,
    pub fetch_policy: FetchPolicy,
    pub include_regex: String,
    pub exclude_regex: String,
    pub select_mode: SelectMode,
    pub selected_node: Option<String>,
    pub region_groups: bool,
    pub region_selections: HashMap<String, String>,
}
impl Default for SubscriptionConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            import_rules: true,
            user_agent: "clash-verge/v2.0".into(),
            update_interval_secs: 86400,
            fetch_policy: FetchPolicy::Auto,
            include_regex: String::new(),
            exclude_regex: "剩余|到期|官网|套餐|重置|过期|流量|续费".into(),
            select_mode: SelectMode::AutoUrltest,
            selected_node: None,
            region_groups: true,
            region_selections: HashMap::new(),
        }
    }
}
impl SubscriptionConfig {
    pub fn validate(&self) -> NetResult<()> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(NetError::Config(
                "subscription id must contain only letters, digits, - or _".into(),
            ));
        }
        for pattern in [&self.include_regex, &self.exclude_regex] {
            regex::Regex::new(pattern)
                .map_err(|e| NetError::Config(format!("invalid subscription regex: {e}")))?;
        }
        if self.user_agent.contains(['\r', '\n']) {
            return Err(NetError::Config("invalid User-Agent".into()));
        }
        if !self.url.is_empty() {
            let u = url::Url::parse(&self.url)
                .map_err(|_| NetError::Config("invalid subscription URL".into()))?;
            if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
                return Err(NetError::Config("subscription URL must be HTTP(S)".into()));
            }
        }
        if self
            .region_selections
            .keys()
            .any(|c| !REGIONS.iter().any(|(code, _)| code == c))
        {
            return Err(NetError::Config("unknown subscription region".into()));
        }
        Ok(())
    }
}
pub const REGIONS: &[(&str, &str)] = &[
    ("hk", "香港"),
    ("sg", "新加坡"),
    ("tw", "台湾"),
    ("jp", "日本"),
    ("us", "美国"),
    ("kr", "韩国"),
    ("uk", "英国"),
    ("eu", "欧洲"),
    ("other", "其他"),
];
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<i64>,
}
impl SubscriptionUserInfo {
    pub fn parse(header: &str) -> Self {
        let mut info = Self::default();
        for part in header.split(';') {
            if let Some((key, value)) = part.trim().split_once('=') {
                let v = value.trim();
                match key.trim().to_ascii_lowercase().as_str() {
                    "upload" => info.upload = v.parse().ok(),
                    "download" => info.download = v.parse().ok(),
                    "total" => info.total = v.parse().ok(),
                    "expire" => info.expire = v.parse().ok(),
                    _ => {}
                }
            }
        }
        info
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNode {
    pub raw_name: String,
    pub outbound_name: String,
    pub region_code: String,
    pub region_label: String,
    pub outbound: Outbound,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedNode {
    pub name: String,
    pub protocol: String,
    pub reason: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionSummary {
    pub code: String,
    pub label: String,
    pub group_name: String,
    pub nodes: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParsedSubscriptionRules {
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    pub rejected_count: usize,
    pub skipped_count: usize,
    pub skipped_samples: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionCache {
    pub id: String,
    pub fetched_at_millis: i64,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u64>,
    pub nodes: Vec<ParsedNode>,
    pub skipped: Vec<SkippedNode>,
    pub regions: Vec<RegionSummary>,
    #[serde(default)]
    pub rules: ParsedSubscriptionRules,
}
impl SubscriptionCache {
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> NetResult<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let bytes = serde_json::to_vec(self).map_err(|e| NetError::Config(e.to_string()))?;
        for nonce in 0..100 {
            let temp = parent.join(format!(
                ".sub-{}-{}-{nonce}.tmp",
                self.id,
                std::process::id()
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = match opts.open(&temp) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            };
            let result = (|| -> std::io::Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&temp, path)?;
                if let Ok(d) = std::fs::File::open(parent) {
                    let _ = d.sync_all();
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = std::fs::remove_file(&temp);
            }
            return result.map_err(Into::into);
        }
        Err(NetError::Config(
            "cannot allocate subscription cache temporary file".into(),
        ))
    }
    pub fn load(path: impl AsRef<Path>) -> NetResult<Self> {
        serde_json::from_reader(std::fs::File::open(path)?)
            .map_err(|e| NetError::Config(format!("invalid subscription cache: {e}")))
    }
}
/// Subscription paths and query values are bearer credentials; expose only a route hint.
pub fn redact_url(raw: &str) -> String {
    let Ok(u) = url::Url::parse(raw) else {
        return "***".into();
    };
    let Some(host) = u.host_str() else {
        return "***".into();
    };
    let authority = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.into(),
    };
    let segments: Vec<_> = u
        .path_segments()
        .map(|s| s.filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let hint = segments
        .first()
        .filter(|s| matches!(**s, "ssr" | "sub" | "subscribe" | "subscription" | "api"))
        .map(|s| format!("/{s}"))
        .unwrap_or_default();
    format!("{}://{authority}{hint}/***", u.scheme())
}
