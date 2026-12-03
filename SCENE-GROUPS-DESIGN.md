# 订阅规则托管与场景组（SceneGroup）开发设计

> 状态：设计定稿（待实施）
> 适用仓库：`z-net`（`znet-core` / `znet-sub` / `znet-proxy` / `znet-daemon` / `znet-cli` / `apps/flutter`）

---

## 1. 背景与目标

### 1.1 问题背景
1. **全局海外出口导致国内服务异常**：当前 `z-net` 仅解析订阅中的 `proxies:` 节点，忽略了订阅附带的 `rules:`。用户将默认出口设为订阅（如 `sub:efan`）并开启单 TUN 接管后，所有公网流量（含 WorkBuddy `www.workbuddy.cn`、自定义模型接口 `taotoken.net`、企业微信等国内服务）均被强制路由至海外节点，容易触发国内 WAF/风控或 TLS 握手断连。
2. **多订阅管理困难**：若将每个订阅的 `DIRECT` 与 `PROXY` 规则拆成平铺的独立场景，多订阅下主控台磁贴会迅速膨胀，且切换/刷新/删除订阅时容易漏关或残留孤儿场景。
3. **旁路网段实现缺陷（顺带修复）**：在 `macos_mode.rs` / `dispatch.rs` 中，命中 `bypass`（如 `192.168.0.0/16`、`172.16.0.0/12`）仅跳过了 `Overlay`，仍会进入 `Egress::Stack -> TcpRelay`，在未命中 `direct` 场景时会错误回落到默认代理出口。

### 1.2 核心设计目标
1. **引入「场景组（`SceneGroup`）」两层模型**：将「1 个订阅 = 1 个托管场景组」作为核心抽象，组内按优先级包含多个子场景（如「直连规则」「代理规则」）。
2. **订阅场景组互斥**：同一时刻最多只启用 1 个订阅来源的场景组，切换订阅规则一次点击完成，避免多机场规则重叠冲突。
3. **兜底策略明确**：默认出口推荐 `direct`，配合启用的订阅场景组实现「国内与未命中流量默认直连、海外规则走订阅、订阅内直连例外优先直连」，无需引入 GeoIP 数据库即可解决国内服务绕行问题。
4. **修复 `bypass` 强制直连**：确保 `bypass` 网段在数据面强制走 `direct`，绝不落入代理出口。
5. **完全向后兼容**：现有顶层 `[[scenes]]`（如「公司内网」「家庭网段」）与旧版 `znet.toml` / 订阅缓存文件无需手动迁移即可平滑升级。

---

## 2. 总体架构与流量匹配优先级

### 2.1 流量决策顺序（不可颠倒）

```text
TUN 入站流量
  │
  ├─ 1. 覆盖网目标（虚拟 IP / 对端子网）──────────────► Egress::Overlay
  │
  ├─ 2. Bypass 旁路网段（RFC1918 / 回环 / 自定义旁路）──► 强制 direct（不进入规则引擎）
  │
  ├─ 3. 用户自定义场景（顶层 [[scenes]] & Manual 场景组）─► 按配置顺序 first-match
  │
  ├─ 4. 已启用的订阅场景组（最多 1 个，互斥）
  │      ├─ 子场景 1: direct（订阅内 DIRECT 例外，优先）──► direct
  │      └─ 子场景 2: proxy （订阅内代理规则）───────────► sub:<id>
  │
  └─ 5. 默认出口（daemon.default_exit，推荐 direct）────► default_exit
```

### 2.2 设计约束
- **用户规则永远优先于订阅规则**：确保「公司内网 → `atrust`」「家庭网段 → `direct`」等精准规则不会被订阅里的泛规则覆盖。
- **订阅场景组之间互斥**：开启任意一个 `source = Subscription` 的场景组时，自动关闭其他所有 `source = Subscription` 的场景组；`Manual` 场景组与顶层 `[[scenes]]` 不受互斥约束。
- **编译期扁平展开**：`znet-proxy::rules::RuleEngine` 保持现有纯内存匹配接口不变；`Runtime` 构建 `RuleTable` 时将有效场景按上述顺序扁平展开，零额外匹配层开销。

---

## 3. 数据模型与配置设计

### 3.1 `znet-core/src/scene.rs`：新增 `SceneGroup`

在保留现有 `SceneRuleGroup` 不变的基础上，新增 `SceneGroupSource` 与 `SceneGroup`：

```rust
/// 场景组来源。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SceneGroupSource {
    /// 用户手动创建的场景组。
    #[default]
    Manual,
    /// 由订阅自动托管生成的场景组（订阅刷新时同步更新，删除订阅时级联清理）。
    Subscription {
        subscription_id: String,
    },
}

/// 场景组：把一组语义相关的子场景聚合为单一总开关。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneGroup {
    /// 稳定标识（订阅托管组固定为 `sub:<subscription_id>`）。
    pub id: String,
    /// 展示名（如「饿饭分流规则」）。
    pub name: String,
    /// 组级总开关；为 `false` 时组内所有子场景均不参与匹配。
    #[serde(default)]
    pub enabled: bool,
    /// 来源标记。
    #[serde(default)]
    pub source: SceneGroupSource,
    /// 组内有序子场景列表（按顺序匹配）。
    #[serde(default)]
    pub scenes: Vec<SceneRuleGroup>,
    /// 最近一次同步时跳过的规则数量（仅展示/诊断用，可选）。
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_rule_count: usize,
}
```

辅助方法：
- `SceneGroup::is_subscription(&self) -> bool`
- `SceneGroup::subscription_id(&self) -> Option<&str>`
- `SceneGroup::effective_scenes(&self) -> impl Iterator<Item = &SceneRuleGroup>`：当 `self.enabled` 为 `true` 时，返回组内 `enabled == true` 的子场景。

> 在 `znet-core/src/lib.rs` 中导出 `SceneGroup` 和 `SceneGroupSource`。

---

### 3.2 `znet-sub`：解析 Clash YAML 中的 `rules:`

#### 3.2.1 `znet-sub/src/models.rs`
1. `SubscriptionConfig` 新增字段（均带 `#[serde(default)]`，兼容老配置）：
   ```rust
   /// 是否自动解析订阅附带的 rules 并同步为订阅场景组（默认 true）。
   #[serde(default = "default_true")]
   pub import_rules: bool,
   ```
2. 新增规则解析结果结构：
   ```rust
   #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
   pub struct ParsedSubscriptionRules {
       /// 指向 DIRECT 的规则（已去除策略列，格式 `TYPE,VALUE[,no-resolve]`）。
       #[serde(default)]
       pub direct: Vec<String>,
       /// 指向代理组/节点的规则（已去除策略列）。
       #[serde(default)]
       pub proxy: Vec<String>,
       /// 指向 REJECT 的规则数量（当前 z-net 暂无 reject 线路，仅统计）。
       #[serde(default)]
       pub rejected_count: usize,
       /// 不支持类型或格式非法被跳过的规则摘要（最多保留前 50 条样例，避免缓存膨胀）。
       #[serde(default)]
       pub skipped_count: usize,
       #[serde(default)]
       pub skipped_samples: Vec<String>,
   }
   ```
3. `SubscriptionCache` 新增字段（带 `#[serde(default)]` 兼容已有本地缓存 JSON）：
   ```rust
   #[serde(default)]
   pub rules: ParsedSubscriptionRules,
   ```

#### 3.2.2 `znet-sub/src/parser.rs` 规则解析规范
当订阅内容为 Clash YAML（含 `proxies:` 且存在 `root["rules"]` 序列）时，逐条解析 `rules`：

1. **预处理**：
   - 去除首尾空白；空行跳过。
   - **剥离行尾注释**：对规则字符串按 `#` 截断（例如 `DOMAIN-SUFFIX,safebrowsing.apple.com,DIRECT # 注释...` → `DOMAIN-SUFFIX,safebrowsing.apple.com,DIRECT`）。
2. **拆列**：按 `,` 拆分并 `trim()`：
   - 常见 3 列：`TYPE, VALUE, POLICY`
   - 常见 4 列：`TYPE, VALUE, POLICY, OPTION`（如 `IP-CIDR,1.2.3.4/24,DIRECT,no-resolve`）
   - 2 列（如 `MATCH,节点选择`）：直接计入 `skipped_count`（`MATCH` 语义由 z-net 的 `default_exit` 承担）。
3. **规则类型过滤**（与 `znet-proxy::rules::RuleKind` 严格对齐）：
   - 支持：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`PROCESS-NAME`、`PROCESS-PATH-REGEX`（不区分大小写，统一转为大写）。
   - 对 `IP-CIDR` / `IP-CIDR6` 校验 CIDR 合法性，非法则跳过并计入 `skipped_count`（防止单条脏规则导致整表编译失败）。
   - 不支持（如 `GEOIP`、`DST-PORT`、`RULE-SET`、`MATCH`、`SRC-IP-CIDR`）：不报错，计入 `skipped_count`（前 50 条记录到 `skipped_samples`）。
4. **策略归类（`POLICY` 列）**：
   - `DIRECT`（不区分大小写）→ 归入 `rules.direct`
   - `REJECT` / `REJECT-DROP`（不区分大小写）→ 计入 `rules.rejected_count`（暂不入规则表）
   - 其余非空策略名（如 `节点选择`、`PROXY`、`国外流量` 等）→ 归入 `rules.proxy`
5. **输出格式重组**：
   - 去掉策略列，重组为 z-net 规则语法：
     - 有 `no-resolve` 选项且为 IP 规则：`{TYPE},{VALUE},no-resolve`
     - 其他：`{TYPE},{VALUE}`
   - 对 `direct` 和 `proxy` 各自保序去重。
6. **上限保护**：
   - 设 `MAX_RULES_PER_SUBSCRIPTION: usize = 50_000`，超出部分截断并计入 `skipped_count`，避免异常大订阅拖垮内存或启动耗时。
7. **非 Clash YAML 订阅（如纯 Base64 URI 列表）**：
   - `cache.rules` 保持空默认结构，不生成或清空托管规则。

---

### 3.3 `znet-daemon/src/config.rs` 与 `snapshot.rs`

#### 3.3.1 `ZnetConfig`
新增顶层字段：
```rust
#[serde(default)]
pub scene_groups: Vec<SceneGroup>,
```

#### 3.3.2 `ZnetConfig::validate()` 新增校验
1. `scene_groups` 内 `group.id` 不可为空且全局唯一。
2. 每个 `group` 内子场景 `scene.id` 不可为空且组内唯一。
3. 每个子场景的 `outbound` 必须在有效出口集合内（含 `outbounds`、`urltest`、订阅派生出口）。
4. 每个子场景的每条规则可被 `znet_proxy::rules` 解析（避免非法规则落盘）。
5. **订阅组互斥校验**：`scene_groups` 中 `source.is_subscription() && enabled` 的组数量 **不能超过 1**（若手工改 TOML 出现多个启用，校验返回清晰错误，或在 `load` 时自动规范化——推荐 `validate()` 严格报错，控制面 API 保证自动互斥）。

#### 3.3.3 `ConfigSnapshot`（`znet-daemon/src/snapshot.rs`）
- `ConfigSnapshot` 可选新增：
  ```rust
  #[serde(default)]
  pub scene_groups: Vec<SceneGroup>,
  ```
- **导出规则**：过滤掉 `SceneGroupSource::Subscription`（因为订阅 URL/凭证本身不包含在便携快照中），仅导出 `Manual` 场景组且其子场景 `outbound` 在导出列表中。
- **导入规则**：合并/替换 `Manual` 场景组，不触碰本机已有的订阅托管场景组。

---

## 4. 订阅托管场景组生命周期与互斥机制

### 4.1 托管场景组生成规则
对每个订阅 `sub`（当 `sub.enabled && sub.import_rules` 且缓存中有规则时），同步生成一个托管场景组：

- `group.id`: `format!("sub:{}", sub.id)`
- `group.name`: 若 `sub.name` 非空则为 `format!("{} 分流规则", sub.name)`，否则 `format!("{} 分流规则", sub.id)`
- `group.source`: `SceneGroupSource::Subscription { subscription_id: sub.id.clone() }`
- `group.enabled`:
  - **首次生成**：默认 `false`（遵循 `SceneRuleGroup` 不被动接管流量的原则；UI 可在导入后引导用户一键启用，并顺便提示将默认出口设为 `direct`）。
  - **后续刷新**：**严格保留**用户当前的 `group.enabled` 状态。
- `group.scenes`（固定顺序）：
  1. 若 `!cache.rules.direct.is_empty()`：
     - `id: "direct"`，`name: "直连规则"`，`outbound: "direct"`
     - `enabled`: 首次生成为 `true`（组启用时即生效）；刷新时保留用户上次对该子场景的 `enabled` 设置
     - `rules`: `cache.rules.direct`
  2. 若 `!cache.rules.proxy.is_empty()`：
     - `id: "proxy"`，`name: "代理规则"`，`outbound: format!("sub:{}", sub.id)`
     - `enabled`: 首次生成为 `true`；刷新时保留用户上次对该子场景的 `enabled` 设置
     - `rules`: `cache.rules.proxy`
- `group.skipped_rule_count`: `cache.rules.skipped_count + cache.rules.rejected_count`

### 4.2 生命周期联动点（`znet-daemon/src/subscriptions.rs` & `state.rs`）

| 触发事件 | 对托管场景组的行为 |
| :--- | :--- |
| **订阅刷新 / 文本导入** (`SubscriptionRefresh` / `SubscriptionImportText` / `SubscriptionUpsert { refresh: true }`) | 解析最新 `cache.rules` → upsert 托管组 `sub:<id>`，更新子场景规则列表，**保留**组及子场景的 `enabled` 位；若新订阅不含任何规则，则移除旧托管组。 |
| **关闭 `import_rules`** (`SubscriptionUpsert` 将 `import_rules` 改为 `false`) | 移除该订阅对应的托管场景组 `sub:<id>`。 |
| **停用订阅** (`enabled: false`) | 将托管场景组 `sub:<id>` 置为 `enabled = false`（并移除其代理子场景或暂停组校验，避免 `outbound = sub:<id>` 失效报错；推荐停用订阅时同步移除托管组，重新启用并刷新时再重建）。 |
| **删除订阅** (`SubscriptionDelete`) | **先自动删除** `source == Subscription { subscription_id: id }` 的托管场景组，再执行「检查是否有用户自定义场景仍引用该订阅」的防护校验。 |
| **开启某个订阅场景组** (`SceneGroupToggle { enabled: true }`) | 若目标组是 `Subscription` 来源，**原子关闭**所有其他 `Subscription` 来源的场景组，然后开启目标组，热更新 `RuleEngine`、递增 `epoch` 并调用 `registry.converge_all()`。 |

---

## 5. 路由引擎编译与 `bypass` 强制直连修复

### 5.1 `Runtime` 编译 `RuleEngine`（`znet-daemon/src/runtime.rs`）
构造供 `RuleTable::compile` 使用的扁平 `Vec<SceneRuleGroup>`：
1. 先按顺序放入 `config.scenes`（用户顶层自定义场景，保持原 ID 与名称）。
2. 再遍历 `config.scene_groups` 中 `source == Manual && enabled` 的组，展开其 `enabled == true` 的子场景。
3. 最后遍历 `config.scene_groups` 中 `source == Subscription && enabled` 的组（互斥保证了最多 1 个），展开其 `enabled == true` 的子场景。
4. 展开后的子场景 ID 建议编码为 `format!("{}/{}", group.id, scene.id)`，展示名编码为 `format!("{} · {}", group.name, scene.name)`，这样在 `znet-cli conns` 和 Flutter「连接」页里可直接看出命中的是哪个订阅组的哪条子场景。

> **性能说明**：5000 条规则的匹配仅在**新建 TCP/UDP 连接**时触发一次（不逐包匹配）。实测 `RuleEngine` 线性扫描约 3000 条后缀规则耗时在百微秒级，可满足日常使用；后续若多组规则超过万级，可在 `znet-proxy::rules` 内部将 `DOMAIN` / `DOMAIN-SUFFIX` 升级为 HashMap / 反转 Trie，对上层完全透明。

### 5.2 修复 `bypass` 网段走默认代理的 Bug（必做）

**当前问题**：
- [macos_mode.rs](file:///Users/zhzh/workspace/rea_repo/z-net/crates/znet-daemon/src/macos_mode.rs#L776-L833) 中，`Dispatcher::decide(dst)` 对 `bypass`（如 `192.168.0.0/16`、`172.16.0.0/12`、`10.0.0.0/8`）返回 `Egress::Stack`，随后交给 `TcpRelay::on_packet`。
- `TcpRelay`（[forward.rs](file:///Users/zhzh/workspace/rea_repo/z-net/crates/znet-daemon/src/forward.rs#L1125-L1157)）查 `scene_router`，若未命中任何 `direct` 场景，会回落到 `default_exit`（如 `sub:efan`），导致内网连接被发往海外代理并超时。

**修复方案**：
- 在 `Runtime::from_config` 构造规则表时，**在所有用户场景与场景组之前**，注入一个系统内置最高优先级旁路组（仅内存态，不落盘到 `config.scenes`）：
  - `id: "__bypass__"`，`name: "旁路直连"`，`enabled: true`，`outbound: "direct"`
  - `rules`: 由 `config.bypass.effective_cidrs()` 转换的 `IP-CIDR,<cidr>,no-resolve` 列表（外加 `DEFAULT_BYPASS`）。
- **优点**：
  - macOS（`macos_mode.rs`）和 Windows（`windows_mode.rs`）两端的 TCP 与 UDP 路由决策**同时一次性生效**，无需在两套平台循环里分别打补丁；
  - `conns` 里命中内网的连接会清晰显示 `scene = "旁路直连"`、`outbound = "direct"`，排查极方便。

---

## 6. 控制面 API 与 CLI 扩展

### 6.1 `znet-daemon/src/api.rs` 新增 RPC

在 `Request` 枚举新增：

```rust
/// 场景组清单（含来源、开关状态、子场景摘要与规则计数）。
SceneGroupList,

/// 开关整个场景组（订阅来源的组启用时自动互斥关闭其他订阅组）。
SceneGroupToggle {
    #[serde(alias = "name")]
    id: String,
    /// None 表示翻转。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
},

/// 单独开关场景组内的某个子场景（如临时关闭订阅里的直连规则或代理规则）。
SceneGroupSubToggle {
    group_id: String,
    scene_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
},

/// 新增或更新手动场景组（禁止覆写 Subscription 来源的托管组）。
UpsertSceneGroup {
    group: znet_core::SceneGroup,
},

/// 删除手动场景组（Subscription 来源的组须通过删除订阅或关闭 import_rules 移除）。
DeleteSceneGroup {
    id: String,
},
```

- `Request::Status` 返回 JSON 中补充 `scene_groups` 摘要数组（含 `id`、`name`、`enabled`、`source`、`skipped_rule_count` 及每个子场景的 `id`/`name`/`enabled`/`outbound`/`rule_count`），方便 UI 单次轮询渲染主控台，避免在 `Status` 中传输数千条原始规则文本。
- `SceneGroupList` 可选参数 `include_rules: bool`（默认 `false`），按需拉取规则明细（防止 UI 轮询大 JSON 卡顿）。

### 6.2 `znet-cli` 新增子命令
```text
znet-cli scene-group list [--with-rules]
znet-cli scene-group toggle <组ID或名称> [--on|--off]
znet-cli scene-group sub-toggle <组ID> <子场景ID> [--on|--off]
```
同时 `znet-cli status` 终端输出追加 `scene groups` 分区展示各组开关与规则统计。

---

## 7. Flutter 桌面 UI 设计（`apps/flutter/lib/`）

延续 [UI-DESIGN.md](file:///Users/zhzh/workspace/rea_repo/z-net/UI-DESIGN.md) 的高密度磁贴设计，不破坏现有布局：

1. **客户端与模型（`daemon_client.dart` / `mock_daemon_client.dart`）**：
   - 新增 `SceneGroupSummary`、`SubSceneSummary` 模型；
   - 新增 `listSceneGroups()`、`toggleSceneGroup(id, enabled)`、`toggleSceneGroupSub(groupId, sceneId, enabled)`。
2. **主控台（`pages/console_page.dart`）**：
   - 在「场景」2×2 磁贴区中，将自定义场景与场景组统一以磁贴展示（或分「我的场景」与「订阅分流组」两小节）：
     - **整张卡片点击**：调用 `SceneGroupToggle` 一键开关整组；开启订阅组时若原先有其他订阅组开启，UI 同步反映互斥切换结果。
     - **卡片信息**：标题（如 `饿饭分流规则`）、来源微标签（`订阅`）、副标题等宽数字摘要（如 `直连 1077 · 代理 3567`）、右上角状态徽章（`已开启` / `未开启`）。
     - **右下角 `详情 ↗`**：打开右侧抽屉，展示该组内子场景列表（可单独切换 `直连规则` / `代理规则` 开关、查看各子场景绑定的线路、查看跳过规则计数与样例）。
   - **默认出口联动提示（关键体验）**：
     - 当任意订阅场景组处于 `enabled == true` 且 `default_exit != "direct"` 时，在主控台场景区上方/下方展示一条柔和提示条：
       > 「已启用订阅分流规则，建议将默认出口切换为直连（`direct`），避免国内应用（如 WorkBuddy）绕行海外节点。」+ `[一键切换为直连]` 按钮（调用 `ExitSet { outbound: "direct" }`）。
3. **订阅管理页（`subscription_ui.dart`）**：
   - 添加/编辑订阅表单增加「导入订阅分流规则」开关（默认开启，对应 `import_rules`）；
   - 订阅卡片上展示解析到的规则摘要（如 `规则: 直连 1077 / 代理 3567`）。

---

## 8. 分阶段实施计划与验收标准

建议按以下 5 个独立可验证的阶段依次落地：

### Phase 1：`znet-core` & `znet-sub`（模型与解析）
- 修改 `crates/znet-core/src/scene.rs`、`crates/znet-core/src/lib.rs`。
- 修改 `crates/znet-sub/src/models.rs`、`crates/znet-sub/src/parser.rs`。
- **验收**：
  - 单元测试覆盖：带 `#` 注释的 Clash 规则、3 列/4 列（`no-resolve`）、`DIRECT`/`REJECT`/中文策略组名归类、`GEOIP`/`DST-PORT`/`MATCH` 静默跳过、非 Clash Base64 订阅空规则、旧版 `SubscriptionCache` JSON 反序列化兼容。
  - `cargo test -p znet-core -p znet-sub` 全绿。

### Phase 2：`znet-daemon` 配置、同步、互斥与 `bypass` 修复
- 修改 `crates/znet-daemon/src/config.rs`、`snapshot.rs`、`runtime.rs`、`subscriptions.rs`、`state.rs`。
- 注入 `__bypass__` 最高优先级直连规则组，修复内网地址落入默认代理问题。
- 实现订阅刷新/导入/删除与托管 `SceneGroup` 的联动，及订阅组启用互斥逻辑。
- **验收**：
  - 单元测试覆盖：
    1. 优先级：`__bypass__` > 用户自定义场景 > 订阅直连子场景 > 订阅代理子场景 > `default_exit`；
    2. 互斥：开启订阅组 B 自动关闭订阅组 A，但保留用户自定义场景和 `Manual` 组状态；
    3. 刷新订阅保留 `enabled` 开关，删除订阅级联删除托管组；
    4. `172.20.0.120`、`192.168.31.202` 在 `default_exit = sub:efan` 时命中 `__bypass__` 走 `direct`。
  - `cargo test -p znet-daemon` 全绿。

### Phase 3：控制面 API 与 `znet-cli`
- 修改 `crates/znet-daemon/src/api.rs`、`crates/znet-cli/src/main.rs`。
- **验收**：
  - UDS 集成测试覆盖 `scene-group list / toggle / sub-toggle` 和 `status` 摘要输出；
  - `cargo test --workspace` 全绿。

### Phase 4：Flutter 桌面端 UI
- 修改 `apps/flutter/lib/daemon_client.dart`、`mock_daemon_client.dart`、`pages/console_page.dart`、`subscription_ui.dart`。
- **验收**：
  - `flutter analyze` 与 `flutter test` 全绿；
  - 主控台磁贴整卡开关、互斥切换、详情抽屉子场景开关、以及「默认出口非 `direct`」提示条均正常工作。

### Phase 5：端到端回归验证（macOS 实机）
1. 刷新 `efan` 订阅，确认生成 `sub:efan` 场景组（含直连约 1077 条、代理约 3567 条）。
2. 将 `default_exit` 设为 `direct`，启用 `sub:efan` 场景组，开启 macOS 单 TUN 接管。
3. 验证：
   - 访问海外站点（如 `google.com`、`github.com`）→ `znet-cli conns` 显示命中 `sub:efan/proxy` 走 `sub:efan`；
   - 使用 **WorkBuddy**（访问 `www.workbuddy.cn`、`taotoken.net`）→ `znet-cli conns` 显示走 `direct`，不再报 TLS 断连 / 关闭 VPN 错误；
   - 访问局域网 IP（`172.20.x.x` / `192.168.x.x`）→ 命中 `__bypass__` 走 `direct`；
   - 新增第二条订阅并开启其场景组 → 自动关闭 `sub:efan` 场景组，存量连接平滑收敛。
