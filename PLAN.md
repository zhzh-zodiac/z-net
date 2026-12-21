# z-net 整体实施规划

> **状态更新（2026-12-21）**：M0–M3（macOS / Windows 桌面端、多协议订阅分流、Flutter UI）及规划外新增的 **Linux Headless 出口节点**、**跨平台在线更新（`znet-updater`）**、**组网节点测速**与**开机自启管控**均已落地，并演进为**双 TUN 解耦 + 托管官方 `easytier-core` 子进程 + 12 个 Rust crate**（现行架构以 [ARCHITECTURE.md](./ARCHITECTURE.md) 为准）。**M4（iOS 端）已暂停原“三端同构静态嵌入”路线，后续将独立重新规划 iOS 架构方案。**

配套架构见 [ARCHITECTURE.md](./ARCHITECTURE.md)。整体原则：**先跑通最小闭环 → 先在 macOS 上替代你当前的 Clash + `docker-atrust` 日常工作流 → 再扩桌面 GUI / Windows → 独立规划并落地 iOS**。

---

## 1. 工程结构（Cargo Workspace）

在 `z-net/` 下建独立 Rust Workspace，参考并按需复用 `surge/surge-rs/crates/` 中的协议与规则能力，不耦合原仓库的 `rea-engine` / `rea-app`。核心模块收拢为 8 个 crate：

| Crate | 职责 |
| --- | --- |
| `znet-core` | 核心数据结构（`Outbound`、`SceneRuleGroup`、`Endpoint`）、配置模型、场景热更新 |
| `znet-platform` | 平台抽象：TUN（macOS `utun` / WinTun / iOS `packetFlow`）、路由与 DNS 下发/还原、进程路径查询、切网/休眠监听 |
| `znet-overlay` | EasyTier 适配层（`no-tun`、对端与子网路由读取、虚拟 Socket / 独立进程封装、网内出口广播） |
| `znet-transport` | 唯一传输接缝 `Transport` trait：`OsTransport`（绑定物理接口/回环）+ `OverlayTransport` |
| `znet-stack` | 重写后的四元组 `smoltcp` TCP 终结 + UDP NAT + 内置 `fake-ip` DNS 与 `fake-ip-filter` |
| `znet-proxy` | 规则分流引擎（域名 / IP / 进程 + 场景 `enabled` 开关）、出站拨号（SOCKS5 / HTTP / 复用 `rea-proto-*`）、出口服务端（多端口共享 + 准入白名单） |
| `znet-daemon` | 常驻后台服务（管理 TUN/EasyTier 生命周期、连接注册表、切换时断开存量长连接、本地 UDS/NamedPipe 控制 API、配置快照同步） |
| `znet-cli` | 命令行控制与压测工具（M1~M2 阶段的主操作界面） |

UI 层采用 **Flutter 单套代码（`apps/flutter`）覆盖 macOS / Windows / iOS**，通过本地控制 API（桌面 UDS/NamedPipe）或 `MethodChannel` + App Group（iOS）与内核交互；iOS 的 `NEPacketTunnelProvider` 扩展保留约 200~300 行极薄 Swift 胶水直接调 Rust `XCFramework`（不嵌入 Flutter Engine）。

---

## 2. 已敲定的技术选型与原则

| 决策项 | 最终方案 |
| --- | --- |
| **实现原则** | **全 Rust 内核**：参考已有开源项目（`sing-box`、`anytls-go`、Clash/Mihomo、`surge/surge-rs`）的协议与逻辑自行用 Rust 实现，不直接引入 GPL Go 内核 |
| **EasyTier 接入与分发** | 三端统一进程内嵌入 `easytier-core`；iOS 打 `EasyTier.framework` 并附 LGPL-3.0 声明，走 **TestFlight + 非中国区 App Store**（定位为私有虚拟组网/网络工具） |
| **3 端 UI 技术栈** | **Flutter（macOS / Windows / iOS 一套 UI）** + Rust 内核 + iOS 极薄 Swift `NEPacketTunnelProvider` 胶水 |
| **代理协议优先级** | 首期直接复用本地 **`rea-proto-anytls`（TCP）**，补齐 **AnyTLS UDP（参考 UoT 协议自研 Rust 实现）** 与 **`URLTest`** 自动测速选优；其余特殊协议由旁路由兜底 |

---

## 3. 分阶段里程碑

### M0：底座搭建与前置改造（1~2 天）
**目标**：初始化 Workspace，补齐从 `surge/surge-rs` 迁移必须先改的底层抽象。
- 初始化 `z-net` Cargo Workspace（8 个核心 crate）。
- 完成 3 处底层改造：
  1. 定义 `Transport` trait 与 `OsTransport`；
  2. 将 `rea-proto-socks5` 客户端与服务端解除 `TokioTcp` / `TcpListener` 硬编码；
  3. 设计四元组 `smoltcp` TCP 监听表与 UDP NAT（解决原 `rea-tcpip` 并发同目标丢 SYN 问题）。

### M1：桌面最短闭环 — macOS ↔ macOS（约 1~2 周）
**目标**：纯 CLI + daemon，打通核心数据面并验证性能与旁路由兼容性。
- **核心任务**：
  - `znet-platform`（macOS `utun` + 特权 helper + 路由/DNS 接管与完整退出还原）。
  - `znet-overlay` 接入锁定 commit 的 EasyTier 2.7（`no-tun` + 虚拟 socket）。
  - `znet-stack` + `znet-proxy` 打通单 TUN → 覆盖网 SOCKS5/HTTP → 出口机出网。
- **阶段验收**：
  - macOS A 选 macOS B 为出口，`curl` 看到 B 的公网 IP，TCP 单流吞吐与 UDP/QUIC 稳定。
  - 接入现有 EasyTier 旁路由，可同时访问家庭 NAS 网段与旁路由原生出口。
  - 停止 daemon 后，系统路由表与 DNS 与启动前逐项一致。

### M2：多线路分流与场景开关 — 替代本机 Clash 脚本（约 2 周）
**目标**：让你自己在 macOS 上日常切换过来，彻底告别现在的 `Script.js` 和手动注释规则。
- **核心任务**：
  - 客户端内置 `fake-ip` DNS（1~5 s 短 TTL）+ `fake-ip-filter` 白名单（参考开源清单自研实现）。
  - 多 Outbound 并行：同时挂载本机 `docker-atrust`（`127.0.0.1:1080`）、旁路由 `OpenClash-ET`（HTTP）、**AnyTLS（TCP + 补齐 UoT UDP）+ `URLTest` 自动测速** 与直连。
  - 场景规则组一键开关（如 `company-vpn`、`ai-direct`、`global-proxy`），切换时主动关闭受影响的存量长连接并清 DNS 缓存。
  - macOS 进程路径匹配（支持 `ChatGPT.app` / `Gemini.app` 定向分流）。
  - Docker `vpnkit` / aTrust 网关 IP 默认 `DIRECT + no-resolve` 旁路。
  - 休眠唤醒与切网监听（`NWPathMonitor` / `SCDynamicStore` 自动刷新 `IP_BOUND_IF` 与重探）。
  - 单机多端口共享（出口机同时暴露默认出站与本机 `docker-atrust` 端口）+ 对端白名单/凭据准入控制。
- **阶段验收**：
  - 关闭 Clash Verge，仅靠 `z-net` 在 macOS 上稳定日常办公（公司内网 + AI 专线 + AnyTLS 出海 + 家庭 NAS 四路并行，合盖唤醒不断网）。
  - 另一台 Mac 经 EasyTier 直接借用本机的 `docker-atrust` 访问公司内网。

### M3：Flutter 桌面 UI + Windows 端落地（约 2~3 周）
**目标**：做到对用户“简单易用、减少复杂配置”，补齐 Windows 端与跨设备同步。
- **核心任务**：
  - **Flutter 极简 UI**：一套代码覆盖 macOS / Windows（并为 M4 iOS 复用），仅保留 4 块主视图——网络/设备状态、场景开关卡片（一键开关公司内网/AI 专线/家庭网段）、默认出口与 `URLTest` 节点状态、实时连接查看。
  - **Windows 平台层**：Wintun + SYSTEM 服务、IP Helper API 路由、`IP_UNICAST_IF` 旁路、NRPT/适配器 DNS 接管与还原、进程路径查询、`NotifyIpInterfaceChange` 切网恢复。
  - **无中心协同**：EasyTier 网内共享线路自动发现 + 规则/场景配置快照一键同步（网内拉取 / 二维码）。
- **阶段验收**：
  - Windows 与 macOS 双向互通、均可作为应用型出口，新设备加入网络后无需手写规则即可同步场景配置。

### M4：iOS 端 Spike 与落地（Spike 与 M2/M3 并行）
**目标**：先验证 Apple 50 MB 内存硬限，再复用 Flutter UI + 极薄 Swift NE 扩展发 TestFlight / 外区 App Store。
- **Step 1（真机 Spike，2~3 天）**：
  - 不接完整 UI，仅将 `easytier-core` + 最小 Rust 协议栈编为 `XCFramework` 接入极薄 Swift `NEPacketTunnelProvider`，在真机跑 30 分钟高吞吐视频与后台切回，实测峰值内存与电量。
- **Step 2（按 Spike 结果落地 Flutter + Swift NE）**：
  - **内存达标**：复用 M3 的 Flutter UI，交付完整客户端（加入网络 + 家庭网段 + 场景开关 + 在外面直接借用家里 Mac 的 `docker-atrust` 和旁路由出网），先发 TestFlight 给朋友测试，再提审非中国区 App Store。
  - **内存超限**：务实收敛为「仅组网 + 家庭网段 + 旁路由 L3 出口」（省去客户端第二份 smoltcp）。
