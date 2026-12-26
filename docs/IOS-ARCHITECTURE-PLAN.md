# z-net iOS / iPadOS 架构与实施方案（兼顾后续 Android 演进）

> **状态**：总体技术路线已确定（经 Codex 两轮源码级联合评审修订），关键架构假设待 M0 真机验证后进入工程定稿。\
> **已锁定前提**：1）复用 `apps/flutter` 兼顾后续 Android；2）首版基线为 B2 远端 L3 接入网关 + 轻代理（含 Hybrid 并发模式）；3）首版仅发海外区 App Store + TestFlight，不考虑中国大陆区。\
> **关联文档**：[`ARCHITECTURE.md`](../ARCHITECTURE.md) · [`PLAN.md`](../PLAN.md) · [`UI-DESIGN.md`](../UI-DESIGN.md) · [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md) · [`docs/REMOTE-CONTROL-DESIGN.md`](./REMOTE-CONTROL-DESIGN.md)

---

## 1. 核心架构决策汇总

| 决策项 | 定稿方案 | 关键边界与说明 |
| --- | --- | --- |
| **UI 与跨端技术栈** | 复用 `apps/flutter`（覆盖 macOS / Windows / iOS / iPadOS / 未来 Android）+ 极薄原生隧道壳层（iOS Swift `NEPacketTunnelProvider` / 未来 Android Kotlin `VpnService`） | Flutter Engine 仅运行于 Host App，**严禁进入 `NEPacketTunnelProvider`**；M1 前移拆分 `app.dart` 桌面耦合状态机；V1 iPadOS 保持单 Scene（`UIApplicationSupportsMultipleScenes=false`）完整支持分屏与 Stage Manager 动态缩放 |
| **首版运行模式** | 首版必达 3 种模式：**`gateway-only`**、**`proxy-only`**、**`hybrid`（B2 家庭内网 + 轻代理同隧道并发）** | 原生 EasyTier 嵌入（`mesh-native`）作为编译期隔离的非阻塞 M0 Spike 门控项 |
| **B2 网关协议与角色** | **标准 WireGuard**：移动端采用 Rust **`boringtun::noise::Tunn`**（包级 API，不依赖系统 TUN fd）；Linux 服务端采用 **Linux 内核 WireGuard** + 独立可选 **`MobileGateway`** 角色 | `LinuxHeadlessBackend` 保持原职责不变；`MobileGateway` 显式启用，需网络管理权限；**要求网关具备公网 IPv4 端口映射、可达 IPv6 或自建公网入口**（CGNAT 且无公网入口不支持标准 WireGuard 直连） |
| **双独立 Rust FFI 产物** | **`znet-host-ffi`**（Host App 通过 `dart:ffi` 调用：配置编译、`znet-sub`、`znet-rules`、`metrics.sqlite`）与 **`znet-mobile-ffi`**（Extension 独占：`znet-engine`，零 SQLite / 订阅 / Flutter） | 独立编译、独立检查依赖树与最终二进制；平台 VPN / Keychain / App Group 经 `MethodChannel` / `EventChannel` 接入 |
| **50 MiB 内存红线** | 以 **50 MiB** 为保守内部工程约束（不假定为 Apple 固定 API 契约），目标稳态 **≤ 32 MiB**、峰值 **≤ 40 MiB**（含 `hybrid` 独立档位） | 将现有 `tcp_relay.rs` 的 64 MiB 静态 `TCP_BYTES` 改为每 Engine 实例的 `RelayBudget`，计入 Reader 16 KiB scratch buffer 与跨语言包池 |
| **移动端远程管理** | 保留 `remote_peer_online()` 原语义；在 `MobileGateway` 新增**仅绑定 WireGuard 内网地址的移动端管理入口**，校验设备公钥/IP/撤销状态与管理 ACL，复用 `ControlScope::Remote` | 解决当前 `server.rs` 拒绝非 EasyTier Peer 的源码阻塞；远程管理 HMAC 密钥仅存 Host 专属 Keychain，不共享给 Extension |
| **分发与合规策略** | **首版仅发海外区 App Store + TestFlight**，不考虑中国大陆区 | 使用 Apple Developer 组织账号满足 App Review 5.4；维护明确海外 storefront 白名单与加密出口合规核验；V1 部署目标 **iOS / iPadOS 17.0**（保持现有 SwiftPM，无 Podfile） |

---

## 2. 核心矛盾诊断：为什么桌面双 TUN 架构不能直接移植

桌面端（[`ARCHITECTURE.md`](../ARCHITECTURE.md)）采用 **双 TUN 解耦 + 托管官方 `easytier-core` 子进程 + 12-crate `znetd`**，在 iOS / iPadOS 上存在 7 项结构性约束：

| 桌面端机制 | 仓库源码位置 | iOS / iPadOS 平台约束 | 移动端改造 |
| --- | --- | --- | --- |
| **双独立 TUN 网卡** | `znet-daemon/src/main.rs`、`tun_runner.rs` | 消费级 VPN 仅允许 **1 个 `NEPacketTunnelProvider`**（Android `VpnService` 同理） | 单 TUN 内置 L3 分类器，同隧道支持 `gateway-only` / `proxy-only` / `hybrid` |
| **托管 `easytier-core` 子进程** | `znet-overlay/src/subprocess.rs` | iOS 沙盒严禁 `fork/exec` | 首版走 B2 远端 L3 网关（移动端零 EasyTier 链接，无 LGPL 静态链接负担） |
| **桌面级内存配额** | `znet-stack/src/tcp.rs`（2048 × 128 KiB）、`tcp_relay.rs`（`TCP_BYTES = 64 MiB` 静态信号量） | Packet Tunnel 按 **50 MiB** 保守预算设计（iPad 16 GB 同样受限） | 统一 `EngineLimits` + 实例级 `RelayBudget`；重组件剥离至 Host App |
| **进程路径分流** | `znet-platform/src/process.rs`、`pipeline.rs` | 消费级 Packet Tunnel 无 PID/进程路径能力（Per-App VPN 仅限 MDM） | 移动端导入含进程规则的配置时**默认标为不兼容，须用户显式确认替代规则后才可激活**，绝不静默删规则导致安全流量漏出 |
| **SQLite + 更新 + 订阅解析** | `znet-metrics`（bundled `rusqlite`）、`znet-updater`、`znet-sub` | SQLite 挤占 Extension 预算；App Store 2.5.2 禁止应用内热更新 | SQLite、历史统计、订阅拉取/编译全留 Host App（`znet-host-ffi`）；彻底剔除 `znet-updater` |
| **UDS / 回环 TCP 控制面** | `znet-daemon/src/server.rs`、`daemon_client.dart` | Host App 随时被挂起或划掉；Extension 须完全独立存活 | `NETunnelProviderSession.sendProviderMessage` + App Group 四阶段分代配置 |
| **根证书与接口绑定** | `znet-proxy`（`rustls-native-certs`）、`znet-transport/src/os.rs`（`IP_BOUND_IF`） | iOS 无 macOS `SecTrustCopyAnchorCertificates`；NE 自身出站 socket 自动绕过隧道 | 移动端根证书切换为 `webpki-roots` / `rustls-platform-verifier`；Rust 预留 `trait PlatformNetwork`（兼容未来 Android `VpnService.protect()`） |

> **禁用私有 API 红线**：严禁使用 `packetFlow.value(forKeyPath: "socket.fileDescriptor")`。全部 IP 包读写必须走公开的 `NEPacketTunnelFlow.readPacketObjects` / `writePacketObjects`。

---

## 3. 总体跨端架构（Desktop + iOS / iPadOS + 未来 Android）

```mermaid
flowchart TB
    subgraph UI["apps/flutter（统一 UI 层，M1 完成桌面/移动解耦）"]
        SHELL["DesktopShell / MobileShell（四档响应式）"]
        CTRL["共享业务控制器（Tunnel / Profile / Connection / RemotePeer）"]
        SHELL --> CTRL
    end

    CTRL -->|"Desktop: UDS / TCP HMAC"| ZNETD["znet-daemon（桌面双 TUN）"]

    subgraph IOS_HOST["iOS / iPadOS Host App（Flutter 单 Scene / 单 Engine）"]
        CTRL -->|"dart:ffi（异步 Isolate）"| HOST_FFI["znet-host-ffi"]
        HOST_FFI --> PROFILE["znet-profile / znet-sub / znet-rules"]
        HOST_FFI --> SQLITE["metrics.sqlite（Host 独占）"]
        CTRL -->|"MethodChannel / EventChannel"| COORD["ZNetAppleControlKit（TunnelCoordinator）"]
        CTRL -->|"MobileGatewayTransport"| RCTL["远端节点管理（HMAC 经隧道）"]
    end

    subgraph APPLE_EXT["Apple 原生轻扩展（零 Flutter Engine）"]
        WIDGET["Widget / Control Center / App Intents"] --> COORD
    end

    subgraph SHARED["App Group + 分层 Keychain"]
        AG["profiles/ · runtime/status.bin · traffic_deltas.ring · events.ring"]
        KC_SHARED["Shared Keychain（WG 私钥 / 代理凭据）"]
        KC_HOST["Host-only Keychain（远程管理 HMAC 密钥）"]
    end

    PROFILE --> AG
    AG --> SQLITE
    COORD --> KC_SHARED
    CTRL --> KC_HOST

    subgraph IOS_NE["NEPacketTunnelProvider（独立进程 · 50 MiB 硬限 · 纯 Swift + Rust）"]
        SWIFT_NE["PacketTunnelProvider.swift + NWPathMonitor"]
        MOB_FFI["znet-mobile-ffi（ZNetEngine.xcframework）"]
        ENGINE["znet-engine（单 TUN L3 分类 + boringtun + 精简 smoltcp）"]
        SWIFT_NE <--> MOB_FFI <--> ENGINE
    end

    COORD <-->|"NETunnelProviderSession.sendProviderMessage"| SWIFT_NE
    AG <--> SWIFT_NE
    KC_SHARED --> SWIFT_NE

    subgraph ANDROID_FUTURE["未来 Android 端（复用同一套分层）"]
        AND_SVC["Kotlin VpnService + PlatformNetwork.protect()"]
        AND_FFI["znet-mobile-ffi（JNI .so）"]
        AND_SVC <--> AND_FFI
    end
```

---

## 4. 数据面、B2 网关与 Hybrid 单隧道分流设计

### 4.1 首版四种模式定义（前三种为首版必达）

| 模式 | 家庭内网 / EasyTier VIP | 互联网流量 | 首版状态 |
| --- | --- | --- | --- |
| **`gateway-only`** | 经 WireGuard → B2 网关 | 系统直连或网关默认出口 | **首版必须** |
| **`proxy-only`** | 按系统路由 | 经精简 `smoltcp` → 订阅代理节点 | **首版必须** |
| **`hybrid`** | **经 WireGuard → B2 网关** | **经精简 `smoltcp` → 订阅代理节点** | **首版必须** |
| **`mesh-native`** | EasyTier `OverlayPacketPlane` | 按策略 | 编译期隔离（M0 非阻塞门控） |

```mermaid
flowchart TB
    APP["iPhone / iPad 应用"] --> TUN["单 NEPacketTunnelProvider"] --> CLASS["znet-engine L3 Classifier"]

    CLASS -->|"家庭网段 / EasyTier VIP / 内网管理"| WG["boringtun::noise::Tunn（WireGuard）"]
    CLASS -->|"*.et.net / 家庭私有 DNS"| GDNS["网关内网 DNS 转发器"]
    CLASS -->|"Fake-IP / 代理规则流量"| STACK["精简 smoltcp TCP + 轻 UDP NAT"]
    CLASS -->|"受保护目标且网关断开"| DROP["Fail-Closed 拒绝（禁止回落）"]

    GDNS --> WG
    STACK --> RULES["znet-rules 场景与规则引擎"] --> PROXY["裁剪版 znet-proxy"]

    WG -->|"标准 WireGuard UDP"| GW["Linux / NAS MobileGateway（内核 WireGuard）"]
    GW --> LAN["家庭 LAN（192.168.x.x）"]
    GW --> ET["EasyTier 原生网卡（VIP / 对端）"]
    GW --> EXIT["网关共享出口 / 代理策略"]
    PROXY --> UP["远端代理服务器"]

    APP -->|"系统有限 excludedRoutes"| DIRECT["物理网络"]
```

### 4.2 B2 网关服务端（`MobileGateway`）与客户端协议定型

- **Linux 服务端角色正交设计**：
  - 保留 `LinuxHeadlessBackend` 现有职责（不接管宿主机默认路由、不改 `/etc/resolv.conf`）；
  - 新增可选 **`MobileGateway` 角色**（默认关闭，管理员显式启用），服务端固定采用 **Linux 内核 WireGuard**，由独立网关网络管理组件负责 WireGuard 接口、设备公钥、IP forwarding、策略路由、转发 ACL 与回程 SNAT（仅操作 z-net 自有接口与规则，支持幂等安装、异常恢复与卸载清理）；
  - 部署前自检内核 WireGuard 支持、网络管理权限、EasyTier 原生网卡（`no_tun = false`）与目标子网可达性；无特权容器与仅 `--no-tun` 环境**不纳入首版完整 L3 网关兼容范围**。
- **公网可达性前提（产品显式告知）**：
  - 标准 WireGuard 无 EasyTier 打洞/公共中继能力，首版 B2 支持：① 公网 IPv4 + UDP 端口映射；② 可达公网 IPv6；③ 自建公网接入节点。纯 CGNAT 且无公网入口时，客户端与文档明确提示不支持。
- **移动端 WireGuard 实现**：
  - 优先采用 Rust **`boringtun::noise::Tunn`** 包级接口（`encapsulate` / `decapsulate` / `update_timers`），由 `znet-engine` 负责外层 UDP socket、握手定时器、Endpoint 解析、NAT 保活与切网漫游；
  - M0 完成与 Linux 内核 WireGuard 的双向互通、连续传输、重握手、密钥撤销、IPv6 外层验证并输出 ADR 锁定版本与许可证。
- **组网内应用型出口（如 `10.10.0.8:7893`）**：
  - 首版由 B2 远端网关承接出口路由与代理策略，移动端不通过自身 WireGuard 数据面二次拨入内网代理，彻底避免双层用户态 TCP 栈嵌套。

### 4.3 DNS 分流决策表与局域网 CIDR 冲突处理

B2 网关在 WireGuard 内网地址上提供受 ACL 保护的 DNS 转发器，桥接 EasyTier MagicDNS（`100.100.100.101:53`）与授权家庭 DNS：

| DNS 请求类型 | 移动端 DNS Dispatcher 行为 | 允许回退公共 DNS |
| --- | --- | --- |
| `*.et.net`（或配置 `tld_dns_zone`） | 经 WireGuard 请求网关 DNS 转发器，返回真实 VIP | **严禁**（严禁进 Fake-IP） |
| 家庭私有域名 | 经 WireGuard 请求家庭 DNS，返回真实内网 IP | **严禁**（严禁进 Fake-IP） |
| 代理规则命中域名 | 返回 Fake-IP（`198.18.0.0/15`）或由代理侧解析 | 按策略 |
| 明确直连域名 | 返回真实 IP（遵守实际系统路由能力） | 按策略 |
| WireGuard Endpoint / 代理服务器域名 | 走独立 **Bootstrap Resolver**（经物理网络直连解析） | 禁止递归进入隧道 |

- **局域网冲突处理**：配置编译阶段检测家庭 CIDR、EasyTier CIDR、WireGuard CIDR、Fake-IP 段及当前物理 Wi-Fi 网段冲突（如酒店 Wi-Fi 与家庭同为 `192.168.1.0/24`），提供冲突提示、明确路由优先级或网关映射网段，**严禁简单将全部 RFC1918 写入 `excludedRoutes` 导致家庭 NAS 绕过 B2**。

### 4.4 轻代理 / Hybrid 的 Apple TN3120 与 `excludedRoutes` 边界

- `NEIPv4Settings.excludedRoutes` / `NEIPv6Settings.excludedRoutes` 仅作用于 IP 路由，无法等价替代全部域名 `DIRECT` 规则：
  - Host 配置编译阶段执行 CIDR 合并、去重、覆盖消除与冲突校验；
  - V1 以 **IPv4 / IPv6 各自 128 条作为初始工程软限制**（非 Apple 官方上限），M0 真机做 32 / 128 / 256 / 512 / 1024 条阶梯实测；超限须返回明确错误或受支持转换方案，严禁静默扩大旁路或删除受保护内网路由；
  - M0 独立验证 `proxy-only` 与 `hybrid` 的 Packet Tunnel 使用模型，明确远端代理、系统旁路与用户态直连的边界，不将默认本地大量 TCP 重建或纯 DNS 拦截作为产品主用途。

### 4.5 底层 Feature 开关规范

底层 `znet-engine` / `znet-mobile-ffi` 默认 feature 为空，由构建脚本与 CI 显式指定组合，防止依赖无意膨胀：

```toml
[features]
default = []
gateway = []        # WireGuard (boringtun) L3 接入网关
proxy-lite = []     # 精简 smoltcp + 核心代理协议
mesh-native = []    # EasyTier OverlayPacketPlane（M0 非阻塞门控）
hysteria2 = []      # QUIC / H3（独立压测验收）
```

首版正式构建命令显式启用：`--no-default-features --features gateway,proxy-lite`（同时支持 `gateway-only` / `proxy-only` / `hybrid` 运行期模式）。

---

## 5. 50 MiB 内存预算、资源配额与 Rust 内核瘦身

### 5.1 源码级内存热点核查（修正版）

1. **`crates/znet-stack/src/tcp.rs`**：`SOCKET_BUF = 64 KiB`（每连接 128 KiB）、`MAX_ESTABLISHED_CONNS = 2048`、`MAX_PENDING_LISTENERS = 512`（且在创建 Socket 时直接分配固定 `Vec`）。
2. **`crates/znet-daemon/src/forward/tcp_relay.rs`**：已有进程级静态 `TCP_BYTES: Semaphore = 64 MiB`（超过整个 Extension 预算），且每个 Reader 额外分配 `16 KiB` 读取缓冲（112 并发连接仅 Reader 缓冲就占 1.75 MiB）。→ 必须改为每 Engine 实例持有的 **`RelayBudget`**，并将 Reader 缓冲、Pending Listener、握手缓冲、跨语言临时包统一纳入预算。
3. **`crates/znet-daemon/src/tun_common.rs`**：`ROUTED_UDP_CAPACITY = 512`、`CONE_POOL_CAPACITY = 256`、`CONE_ALLOWED_IPS_PER_SOCKET = 1024`。
4. **`crates/znet-stack/src/device.rs` & `dns/pool.rs`**：`MAX_QUEUE = 1024`（RX+TX 约 2.93 MiB）、Fake-IP 缓存 `8192` 条。
5. **重型依赖传导**：`znet-metrics` 直接依赖 bundled `rusqlite` 和 `znet-platform`；`znet-sub` 通过 `znet-proxy` 间接引入 `quinn`、`h3`、`rustls-native-certs`；`forward/line.rs` 与 `udp_adapter.rs` 存在 `Hysteria2` 硬编码分支。

### 5.2 四模式工程内存预算表（含 `Hybrid` 独立预算，待 M0 真机校准）

| 模块 | `gateway-only` | `proxy-only` | **`hybrid`（首版重点）** | `mesh-native`（门控） |
| --- | ---: | ---: | ---: | ---: |
| Swift / Foundation / NE 基底 | 5.00 MiB | 5.00 MiB | 5.00 MiB | 5.00 MiB |
| Rust 基础运行时与代码驻留 | 2.00 MiB | 2.00 MiB | 2.00 MiB | 2.00 MiB |
| Tokio `current_thread` + 阻塞池（≤2） | 1.00 MiB | 1.50 MiB | 1.50 MiB | 1.50 MiB |
| PacketFlow / FFI / RX-TX 包池 | 2.00 MiB | 2.00 MiB | 2.00 MiB | 2.00 MiB |
| `smoltcp` TCP 缓冲（含 Pending） | 0.00 MiB | 4.00 MiB | 3.00 MiB | 3.00 MiB |
| TCP Relay 排队 + Reader 缓冲 | 0.00 MiB | 3.50 MiB | 2.50 MiB | 2.00 MiB |
| UDP NAT / Cone 状态表 | 0.50 MiB | 1.50 MiB | 1.00 MiB | 1.00 MiB |
| DNS / Fake-IP / 规则表 | 0.50 MiB | 2.00 MiB | 1.50 MiB | 1.50 MiB |
| TLS（`rustls`）与代理工作集 | 0.00 MiB | 3.00 MiB | 2.50 MiB | 2.00 MiB |
| WireGuard（`boringtun`）工作集 | 5.00 MiB | 0.00 MiB | 4.50 MiB | 0.00 MiB |
| EasyTier 原生 L3（仅 `mesh-native`） | 0.00 MiB | 0.00 MiB | 0.00 MiB | 8.00 MiB（待验） |
| 有界遥测 + 日志环 + 控制面 | 0.50 MiB | 0.75 MiB | 0.75 MiB | 0.75 MiB |
| 分配器碎片与系统预留 | 2.50 MiB | 2.75 MiB | 3.25 MiB | 2.25 MiB |
| **目标稳态合计** | **19.00 MiB** | **28.00 MiB** | **29.50 MiB** | **31.00 MiB** |
| 突发峰值额度（切网 / 重载 / 风暴） | +8.00 MiB | +8.00 MiB | +10.00 MiB | +9.00 MiB |
| **工程峰值红线（距 50 MiB 余量）** | **27.00 MiB（余 23）** | **36.00 MiB（余 14）** | **39.50 MiB（余 10.5）** | **40.00 MiB（余 10）** |

> 若 `hybrid` 真机实测接近红线，优先收缩 Pending 监听数、TLS 握手并发、Reader 缓冲（如 8 KiB）与大流数量，**始终保留 WireGuard 控制链路与内网 DNS 最低保底预算**。

### 5.3 统一 `EngineLimits`、动态 MTU 与运行时调优

| 参数 | 桌面现状 | iOS `proxy-only` | iOS `hybrid` | Android 建议基线 |
| --- | ---: | ---: | ---: | ---: |
| TCP RX / TX 单方向缓冲 | 64 KiB | 16 KiB | 12 KiB | 32 KiB |
| 活跃 TCP / Pending 上限 | 2048 / 512 | 112 / 16 | 96 / 12 | 256 / 32 |
| Reader 缓冲 / `RelayBudget` | 16 KiB / 64 MiB | 8 KiB / 2.5 MiB | 8 KiB / 1.75 MiB | 16 KiB / 6 MiB |
| `QueueDevice` 单侧队列 | 1024 | 64 | 48 | 128 |
| UDP 路由 / Cone / 单 Socket IP | 512 / 256 / 1024 | 128 / 32 / 64 | 96 / 16 / 32 | 256 / 64 / 128 |
| Fake-IP / DNS 并发 / TLS 握手并发 | 8192 / 64 / 无 | 2048 / 8 / 4 | 1024 / 6 / 3 | 4096 / 16 / 8 |

- **动态 MTU 与 UDP 能力矩阵**：移除移动端对 `crates/znet-stack/src/udp.rs` 中固定 `UDP_MTU = 1472` 的假设，由隧道模式（WireGuard 外层开销）、外层地址族（IPv4/IPv6）与蜂窝 MTU 共同计算；补齐 IPv6 扩展头、内层分片与 ICMP Packet Too Big；明确各代理协议 TCP/UDP/IPv6 能力矩阵（如 `HTTP CONNECT` 不支持 UDP），所选出口不支持 UDP 时按策略拒绝或走明确授权备用出口，**严禁隐式 DIRECT**。
- **Tokio & Allocator & Profile**：移动端数据面使用 `Builder::new_current_thread().enable_io().enable_time().max_blocking_threads(2)`；首版用 Rust 默认 `System` allocator（M2 再做 `mimalloc` A/B）；新增 `[profile.mobile-release]`：
  ```toml
  [profile.mobile-release]
  inherits = "release"
  opt-level = "s"
  lto = "thin"
  codegen-units = 1
  panic = "abort"
  strip = "debuginfo"
  ```
- **协议裁剪与根证书**：首版启用 `SOCKS5` / `HTTP CONNECT` / `Shadowsocks AEAD` / `Trojan`（及可选 `AnyTLS`）；`Hysteria2` 走独立 `hysteria2` feature（贯穿 Cargo 依赖、模块导出、Factory、`line.rs` 与 `udp_adapter.rs`）；移动端以 `webpki-roots` / `rustls-platform-verifier` 替换 `rustls-native-certs`。

---

## 6. 跨进程架构、远程管理闭环与控制面事务

### 6.1 移动端远程管理（解决 `remote_peer_online()` 阻塞）

- **现状阻塞**：桌面端 `RemoteDaemonClient` 经本地 `znetd` 的 `OverlayOsTransport` 拨号 `VIP:10798`，而被管理端 `server.rs:497-503` + `state.rs:1798-1802` 强制校验 `state.remote_peer_online(ip)`（必须是在线 EasyTier Peer 且非本机 VIP），会直接拒绝 WireGuard 移动客户端。
- **闭环设计**：
  1. **保留 EasyTier Peer 原入口与 `remote_peer_online()` 语义不动**；
  2. `MobileGateway` 新增**仅绑定 WireGuard 内网地址的移动端管理入口**，独立校验移动设备公钥映射、来源 IP、撤销状态与管理 ACL（与共享出口 ACL 权限分离）；
  3. 管理网关自身时复用 `ControlScope::Remote` 命令白名单；管理网内其他 EasyTier Peer 时，由网关提供受限目标转发（仅放行已登记且在线目标节点的管理端口，**采用端到端 challenge + 双向 HMAC 认证，禁止把其他节点的管理密钥交给网关托管**）；
  4. 客户端抽出 `RemoteControlTransport`（桌面走 `DesktopRelayTransport`，移动端走 `MobileGatewayTransport`），保留既有 6 MiB 请求 / 8 MiB 响应上限、命令级超时与会话代际检查；
  5. 远程管理 HMAC 密钥仅存 **Host-only Keychain**，绝不放入 Extension 可读的 Shared Keychain Group。

### 6.2 FFI 批处理契约（PacketFlow ↔ `znet-mobile-ffi`）

- 采用显式批次所有权协议与单调 `engine_id`（防止旧引擎延迟回调污染新隧道）：
  - **M0 起测参数**：单次提交 ≤ 32 包、单批 ≤ 64 KiB、在途待处理批次 ≤ 2、RX/TX 包池总预算 ≤ 2 MiB、同时挂起 `readPacketObjects` = 1；
  - Swift 输入缓冲仅在 FFI 调用期间有效，Rust 返回前完成受控拷贝或取得所有权；Rust 输出由 Swift 批量取出并显式归还；
  - `stopTunnel` 进入 `stopping` 后：停止新读取 → 取消副任务 → 排空/丢弃在途批次 → 释放引擎后再调用 Apple stop completion。

### 6.3 App Group 目录、四阶段配置事务与有界遥测

```text
group.com.znet.shared/
├── profiles/
│   ├── generation-42.bin     # 含 schema_ver / compiler_ver / cap_bits / digest / key_refs / route_summary
│   ├── active.json           # Extension 提交后写入
│   └── last-good.json        # 失败回滚基线
├── runtime/
│   ├── status.bin            # 实时状态与时间戳（Host / Widget 只读）
│   └── traffic_deltas.ring   # 固定记录长度 + 单调序号 + engine_id + 覆盖计数 + 校验 + Host 消费游标
├── diagnostics/
│   └── events.ring           # ≤ 256 KiB 默认脱敏诊断环
└── database/
    └── metrics.sqlite        # 仅 Host App（znet-host-ffi）读写，按序号去重归档
```

- **四阶段配置事务（`desired → prepared → applied → committed`）**：Extension 完成配置校验、Keychain 读密钥、引擎准备与 `setTunnelNetworkSettings` 后，才提交 `active.json`；任一步失败立即回滚旧设置与旧引擎并回报原因。**旧配置引用的密钥在回滚窗口结束前保留，但用户显式撤销的密钥严禁因回滚复活。**
- **控制面入口收口**：在 Apple 侧抽离共享静态库 **`ZNetAppleControlKit`**（含 `TunnelPreferences`、`TunnelCoordinator`、`SharedStatusReader`、`ProfileActivation`），由 Flutter Runner 与 Widget / Control Center / App Intents 共同复用，禁止多入口并发覆写 `active.json` 或假设 Host 进程常驻。
- **切网与休眠自愈**：Swift `NWPathMonitor` + `sleepWithCompletionHandler` / `wake` 驱动 Rust `network_generation` 单调递增（防抖合并 → 取消旧路径 DNS/握手 → 重建 WireGuard/代理外层连接 → 按需 `reasserting`），全面覆盖 Wi-Fi ↔ 5G、双卡、Captive Portal、IPv6-only / NAT64 与夜间待机。

---

## 7. Flutter 跨端解耦与 iOS / iPadOS / Android 自适应设计

### 7.1 `apps/flutter` 架构拆分（M1 落地，不拖到 M3）

现有 `apps/flutter/lib/app.dart`（1800+ 行）深度耦合桌面 `DaemonLauncher`、更新安装器、5 秒全量 `Future.wait` 轮询以及 `remote_credentials.dart` 中的 `Process.run('/bin/chmod')`。因此**不能仅靠实现一个 `MobileDaemonClient` 硬套现有桌面状态机**，必须在 M1 完成分层解耦：

```text
apps/flutter/lib/
├── bootstrap/
│   ├── desktop_bootstrap.dart     # 保留 UDS/TCP DaemonClient + DaemonLauncher + AutoStart
│   └── mobile_bootstrap.dart      # 初始化 znet-host-ffi（异步 Isolate）+ MethodChannel/EventChannel
├── application/                   # 跨五端共享业务控制器（不依赖桌面路径/进程/更新器）
│   ├── dashboard_controller.dart
│   ├── tunnel_controller.dart
│   ├── profile_controller.dart
│   ├── connection_controller.dart
│   └── remote_peer_controller.dart
├── services/                      # 能力接口（桌面与移动分别实现）
│   ├── tunnel_service.dart
│   ├── profile_service.dart
│   ├── telemetry_service.dart
│   ├── remote_control_transport.dart
│   └── credential_store.dart      # 移动端走 Keychain / Android Keystore，替换文件 chmod
├── platform/{desktop,mobile}/
└── shell/{desktop_shell.dart, mobile_shell.dart}
```

- **移动端刷新纪律**：前台由 `EventChannel` 状态流 + 按页按需拉取驱动；进入后台立即停止 UI 轮询；回到前台重新核对隧道状态、配置代际与最新快照。

### 7.2 四档响应式布局与 iPadOS 规范

延续 [`UI-DESIGN.md`](../UI-DESIGN.md) 的「精密网络仪器」视觉规范（`#0B0E14` / `#141923` / `#10B981` / `tabular-nums`）：

| 窗口宽度断点 | 目标形态 | 导航与布局 |
| --- | --- | --- |
| `< 600 dp`（Compact） | iPhone、iPad Slide Over / 1/3 Split View、Android 手机 | 底部 4 Tab（控制台 / 组网 / 连接 / 设置）+ 单栏 `Navigator` + 底部抽屉 |
| `600 – 899 dp`（Medium） | iPad 竖屏 / 1/2 Split View、Android 折叠屏/小平板 | 左侧紧凑 `NavigationRail`（72px）+ 主内容区 |
| `900 – 1199 dp`（Expanded） | iPad 横屏、Stage Manager 标准窗、Android 大平板 | 左侧 212px 导航栏 + 主内容区 + 右侧详情面板 |
| `≥ 1200 dp`（Large） | iPad Pro 横屏 / 外接显示器、macOS / Windows 桌面 | 三栏（导航 + 列表/拓扑 + 常驻 Inspector 面板与远程管理台） |

- **iPadOS V1 明确边界**：保持 `UIApplicationSupportsMultipleScenes = false`（单 Scene、单 FlutterEngine），**完整支持 Split View、Slide Over、Stage Manager 动态窗口缩放与键鼠快捷键**（`⌘1–4`、`⌘K`、`⌘F`、`⌘R`、`⌘,`、Pointer Hover、右键菜单、拖拽导入配置）；多独立窗口（多 Scene）作为 V2 专项。
- **Apple 原生系统入口**（基于 `ZNetAppleControlKit`，零 Flutter Engine）：
  - **P0**：App Intents / Shortcuts（连接、断开、切换场景）；
  - **P1**：桌面 Widget（读取 `runtime/status.bin` 并展示快照时间）、Control Center 开关（iOS 18+ 条件编译与可用性判断）；
  - **P2**：Live Activities（仅用于限时测速/诊断，不做全天候常驻监控）。

---

## 8. Rust Workspace 拆分、依赖红线与 Android 预留

```text
crates/
├── znet-core/             # 直接复用
├── znet-transport/        # 复用 trait；新增 trait PlatformNetwork（预留 Android VpnService.protect() 等）
├── znet-stack/            # 参数化 EngineLimits + 动态 MTU + IPv6 扩展头
├── znet-rules/            # 新增：从 znet-proxy 拆出规则引擎与编译校验（Host 与 Engine 共用）
├── znet-proxy/            # 按 feature 裁剪协议（hysteria2 等）+ 移动端根证书适配
├── znet-telemetry/        # 新增：无 SQLite / 无 znet-platform 的纯计数与环形 DTO
├── znet-overlay-api/      # 新增：公共组网模型 + OverlayPacketPlane trait
├── znet-engine/           # 新增：无平台依赖数据面引擎（单 TUN L3 分类 + boringtun + smoltcp + RelayBudget）
├── znet-profile/          # 新增：Host 侧配置编译、CIDR 合并、冲突检测与 znet-sub 编排
├── znet-host-ffi/         # 新增：Host App 专用 FFI（dart:ffi，含 znet-profile / znet-sub / SQLite）
├── znet-mobile-ffi/       # 新增：Extension 专用 FFI（iOS XCFramework + 未来 Android JNI .so，仅含 znet-engine）
├── znet-daemon/           # 桌面 + Linux Headless（复用 znet-engine + 新增 MobileGateway 角色与移动管理入口）
├── znet-metrics/          # 拆分存储层与桌面平台统计（切断 Host 对 znet-platform 的不必要耦合）
├── znet-sub/              # 仅桌面与 Host 侧（依赖 znet-rules 与轻量 TLS，不拉入 quinn/h3）
├── znet-overlay/          # 桌面 / Linux 托管 easytier-core 子进程
├── znet-diagnostics/      # 复用有界告警状态机
├── znet-updater/          # 仅桌面与 Linux（严禁进入移动端依赖图）
└── znet-cli/              # 仅桌面与 Linux
```

**工程与 CI 硬门禁**：
1. **三套独立构建**：桌面 Daemon、Host FFI（`znet-host-ffi`）、Extension FFI（`znet-mobile-ffi`）分开构建，避免 workspace feature 合并污染依赖树。
2. **依赖与产物审计**：对 `znet-mobile-ffi` 执行 `cargo tree -e features` 与最终归档检查，严禁出现 `Flutter.framework`、`znet-host-ffi`、`rusqlite`、`znet-sub`、`znet-updater` 及非 Extension 安全 API（`APPLICATION_EXTENSION_API_ONLY = YES`）。
3. **`unsafe_code` 策略**：workspace 默认 `forbid`，现有底层平台/传输封装（`znet-platform`、`znet-transport`）与新增 FFI crate（`znet-mobile-ffi`、`znet-host-ffi`）使用显式可审计局部例外（`unsafe_op_in_unsafe_fn = "deny"`）。
4. **Android 演进预留**：在 `znet-transport` / `znet-engine` 预留 `trait PlatformNetwork`（外层 socket `protect()`、网络代际通知、底层网络选择、Bootstrap DNS），避免固化 iOS 专属假设；后续 Android 端仍需独立实现 Kotlin `VpnService`、前台服务通知、Always-on VPN 与 Android Keystore。

---

## 9. 海外区 App Store 工程基线、审核与分发

- **Xcode 工程基线**：最低部署目标升级至 **iOS / iPadOS 17.0**（当前 `project.pbxproj` 为 13.0）；沿用现有 **SwiftPM** 集成（无 Podfile）；构建 SDK 遵循 Apple 当前上传要求；Control Center 开关做 iOS 18+ 条件编译与运行时判断。
- **账号与 Entitlement**：使用 **Apple Developer 组织账号**；Host 与 PacketTunnel 均配置 `packet-tunnel-provider`、`application-groups`、`keychain-access-groups`。
- **App Review 5.4 与合规**：
  - 使用系统 `NETunnelProviderManager`；在用户使用服务前明确披露数据收集与用途，隐私政策严格声明不出售、不用于广告、不向无关第三方披露 VPN 流量数据；首版零第三方广告/统计 SDK；
  - 维护明确海外 **storefront 白名单**（核对目标地区 VPN 许可要求）；完成 App Store Connect **加密出口合规问卷**（涉及 `boringtun` / `rustls` 等非系统加密实现）；
  - 提审准备可直接连通的海外测试网关、测试订阅、远程管理测试凭据与各模式验收说明。
- **On-Demand Rules & TestFlight**：支持蜂窝/非信任 Wi-Fi 自动连接、可信家庭 Wi-Fi 断开、内网域名按需拉起及手动断开防循环；按 `内部 Alpha (5–10) → 内部 Beta (10–30) → 外部 Beta (50–100) → 海外分阶段发布` 推进。

---

## 10. 重排后的 M0–M4 里程碑与量化门禁

> M0 聚焦验证关键技术风险（特别是 **S3 WireGuard、S4 B2 L3、S5 远程管理、S7 Hybrid**），M1 紧接着落地 Rust 拆分与 Flutter 状态机解耦。初始周期 12–16 周，待 M0 实测数据出炉后最终锁定。

### M0：真机架构可行性 Spike（第 1–2 周）

| 编号 | 验证内容 | 通过标准 |
| --- | --- | --- |
| **S0** | Flutter Runner + PacketTunnel Target | 真机启停、Release Archive、签名、Entitlement 与 ASC 上传通过 |
| **S1** | `znet-host-ffi` + `znet-mobile-ffi` 双产物 | 独立编译运行，Extension 产物无 Flutter / SQLite / `znet-sub` |
| **S2** | PacketFlow ↔ Rust 批处理契约 | 双向传输、背压、`engine_id` 隔离、`stopTunnel` 排空无泄漏 |
| **S3** | WireGuard 协议互通 | `boringtun::noise::Tunn` ↔ Linux 内核 WireGuard 互通、重握手、漫游与 IPv6 外层 |
| **S4** | B2 Gateway L3 闭环 | 手机经 `MobileGateway` 访问网关、家庭 LAN 与其他 EasyTier VIP |
| **S5** | 移动端远程管理闭环 | 手机经 WireGuard 管理入口成功管理网关自身及至少 1 个其他在线 Peer |
| **S6** | `proxy-only` 轻代理验证 | 64 并发 TCP/UDP、Fake-IP DNS、规则分流与 TN3120 边界评估 |
| **S7** | **`hybrid` 同隧道并发** | 同时访问家庭 NAS 与订阅代理；网关断连 fail-closed 不泄漏 |
| **S8** | 内存、路由容量与切网矩阵 | `phys_footprint` 实测、`excludedRoutes` 阶梯（32→1024）、IPv6-only/NAT64 与切网恢复 |
| **S9** | 原生 EasyTier 嵌入（非阻塞） | 独立实验：L3 原始包接口与增量内存（≤ 8 MiB 理想，> 16 MiB 暂停） |

### M1：工程化拆分与核心底座落地（第 3–5 周）
- 固化 `MobileGateway`（Linux 内核 WireGuard + 独立权限管理 + 移动远程管理入口 + 内网 DNS 转发器）；
- 完成 Rust crate 拆分：`znet-engine`、`EngineLimits`、`RelayBudget`、`znet-rules`、`znet-telemetry`、`znet-profile`、`znet-host-ffi`、`znet-mobile-ffi`、`PlatformNetwork` trait 与协议 feature 隔离；
- 完成 `apps/flutter` 启动入口、业务控制器、`services/` 抽象与 `CredentialStore` 拆分（不阻塞到 M3）；
- 桌面端全量回归测试通过。

### M2：iOS / iPadOS 网络数据面与控制面闭环（第 6–8 周）
- 落地 `PacketTunnelProvider.swift`、`ZNetAppleControlKit`、四阶段配置事务、Shared Keychain 与 Host-only Keychain、IPv6/NAT64 与 `NWPathMonitor` 切网恢复；
- 验收：真机 24 小时连跑、100 次 Wi-Fi/5G 切换、100 次启停、划掉 Host App 持续运行、`hybrid` 峰值 ≤ 40 MiB。

### M3：Flutter 响应式多端 UI 与 Apple 原生入口（第 9–11 周）
- 落地四档响应式布局（iPhone 4 Tab + iPadOS 三栏/分屏/Stage Manager/外接屏/键鼠快捷键）；
- 接入移动端订阅、场景编辑、`metrics.sqlite` 历史流量与远程节点管理台；
- 落地 App Intents / Shortcuts、Widget、Control Center 开关（iOS 18+）与 On-Demand Rules。

### M4：生产压测与海外 App Store 上架（第 12–16 周）
- 72 小时真机长稳、老机型低内存覆盖、锁屏耗电基准对照、隐私与加密出口合规审计、TestFlight 外部灰度与海外 App Store 分阶段上架。

### 量化发布门禁（建议后续同步至 `docs/IOS-GATES.md`）

| 指标类别 | 发布门槛 | 采集工具 |
| --- | --- | --- |
| 空扩展 + Rust 基线 / 稳态 / 峰值内存 | **≤ 10 MiB / ≤ 32 MiB / ≤ 40 MiB**（含 `hybrid`） | Instruments Allocations / VM Tracker / `phys_footprint` |
| 压测后内存回落 | 压测结束 5 分钟后额外留存 **≤ 3 MiB** | 真机 Jetsam 日志 + MetricKit |
| 72 小时真机长稳 | **0 Jetsam、0 崩溃、无持续增长** | 真机混合流量长跑 |
| 切网恢复 / 纯规则热重载 | Wi-Fi ↔ 5G P95 **≤ 5 s**；规则热重载 P95 **≤ 500 ms** | 真机自动化测试矩阵 |
| 主 App 退出存活 | 上滑关闭主 App 后 VPN 与切网恢复不受影响 | 真机手测 + 自动化 |
| 锁屏待机耗电 | 8 小时额外耗电 **≤ 3 个百分点**（对照未开 VPN） | 真机电池基准对比 |
| IPv6 / NAT64 与安全策略 | IPv6-only/NAT64 可用；受保护目标在网关断开时零回退泄漏 | 运营商实网 + 抓包验证 |
