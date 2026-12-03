use serde::{Deserialize, Serialize};

/// 场景规则组。
///
/// 一组规则（如「公司内网」「AI 专线」「常规出海」）共用一个目标 Outbound 和一个
/// `enabled` 开关位。UI 点开关时**只热更新内存规则表**，不重启 TUN、不断开 EasyTier；
/// 受影响的存量长连接（HTTP/2、WebSocket、QUIC）由 `znet-daemon` 主动收敛
/// （见 `ARCHITECTURE.md` §2.3）。
///
/// Wave 0 只锁定字段形状；具体规则语法（域名 / IP / 进程 / `fake-ip-filter`）
/// 由 `znet-proxy` 在 Wave 2 扩展，因此这里用不透明字符串保存。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneRuleGroup {
    /// 稳定标识（配置与 UI 引用用，如 `company-vpn`）。
    pub id: String,
    /// 展示名（如「公司内网」）。
    pub name: String,
    /// 一键开关位：`false` 时本组规则整体不参与匹配。
    #[serde(default)]
    pub enabled: bool,
    /// 命中时使用的 Outbound 名称，必须存在于线路表。
    pub outbound: String,
    /// 规则表达式列表，按顺序匹配，先命中先用。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// 该组专属的 `fake-ip-filter` 附加白名单（域名后缀 / 关键字）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fake_ip_filter: Vec<String>,
}

impl SceneRuleGroup {
    /// 构造一个**默认关闭**的规则组。
    ///
    /// 默认关闭是刻意的：新增场景不应因为配置落盘就被动接管流量。
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        outbound: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            enabled: false,
            outbound: outbound.into(),
            rules: Vec::new(),
            fake_ip_filter: Vec::new(),
        }
    }

    /// 构造一个已启用的规则组（配置里显式 `enabled: true` 时使用）。
    pub fn enabled(
        id: impl Into<String>,
        name: impl Into<String>,
        outbound: impl Into<String>,
    ) -> Self {
        Self {
            enabled: true,
            ..Self::new(id, name, outbound)
        }
    }

    pub fn with_rules<I, S>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rules = rules.into_iter().map(Into::into).collect();
        self
    }

    /// 本组当前是否生效。
    pub fn is_active(&self) -> bool {
        self.enabled
    }

    /// 热开关：返回是否发生了状态变化。
    ///
    /// 上层据此决定是否需要收敛存量连接 / 刷 DNS 缓存。
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        let changed = self.enabled != enabled;
        self.enabled = enabled;
        changed
    }

    /// 翻转开关，返回需要收敛影响的连接时的布尔变化标记。
    pub fn toggle(&mut self) -> bool {
        self.set_enabled(!self.enabled)
    }

    /// 生效时返回应使用的 Outbound 名称，关闭时返回 `None`。
    ///
    /// 把「关掉」与「没有匹配」区分开：关闭表示**跳过本组**继续匹配后续规则，
    /// 而不是回落到默认出口。
    pub fn select_outbound(&self) -> Option<&str> {
        if self.enabled {
            Some(self.outbound.as_str())
        } else {
            None
        }
    }
}

/// Ownership of a scene group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SceneGroupSource {
    #[default]
    Manual,
    Subscription { subscription_id: String },
}

/// A single switch for an ordered set of scenes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub source: SceneGroupSource,
    #[serde(default)]
    pub scenes: Vec<SceneRuleGroup>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_rule_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl SceneGroup {
    pub fn is_subscription(&self) -> bool {
        self.subscription_id().is_some()
    }

    pub fn subscription_id(&self) -> Option<&str> {
        match &self.source {
            SceneGroupSource::Manual => None,
            SceneGroupSource::Subscription { subscription_id } => Some(subscription_id),
        }
    }

    pub fn effective_scenes(&self) -> impl Iterator<Item = &SceneRuleGroup> {
        self.scenes.iter().filter(|scene| self.enabled && scene.enabled)
    }
}
