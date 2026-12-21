# z-net 系统架构文档

> 本文档为 z-net 当前架构的唯一真相（同步至 `v0.0.30` 的 12-crate 双 TUN 解耦实现）。历史增量设计稿已归档至 [`docs/archive/`](./docs/archive/README.md)。

## 1. 目标与边界

z-net 将 **虚拟组网（EasyTier）** 与 **多线路分流代理（全 Rust 自研协议栈）** 整合进统一体验，覆盖 **Windows / macOS 桌面客户端** 与 **Linux 无头出口节点（Headless Exit Node）**，解决“组网 + 代理 + 本地容器 VPN（如 `docker-atrust`）需要写脚本、切档案、多工具拼装”的痛点。

核心能力：
1. **虚拟组网与出口共享**：设备互访、自动承接旁路由发布的家庭网段、一键共享本机线路（如默认出站或 `docker-atrust`）给组网内其他设备，带 `ExitAcl` 准入与 RFC 1929 凭据校验。
2. **多线路并行分流与场景开关**：在同一台设备上同时挂载多条命名线路（`Direct`、本机 `docker-atrust`、组网内对端/旁路由代理、订阅与外部代理节点），按**域名 / IP / 进程路径**并行分流，通过场景卡片与互斥订阅场景组热开关。
3. **可观测与自愈**：内置实时流量指标（SQLite WAL + CLI `top` + 可选只读 Web 面板）、分层自发现健康预警、切网/休眠自动恢复与操作审计日志。

明确边界：
- 不做 MITM、HTTP 脚本改写、抗检测混淆与多网络同时在线；不做出口串联。
- **iOS 端架构单独重新规划**：由于 Apple `NEPacketTunnelProvider` ~50 MB 内存硬限与无法起子进程的约束，本仓库已移除桌面端遗留的单 TUN / `easytier-native` 静态链接路径，桌面与 Linux 专注双 TUN 托管子进程架构，iOS 后续另行设计轻量方案。

---

## 2. 整体架构：双 TUN 解耦 + 统一 `Transport` 模型

桌面端（Windows / macOS）采用 **双 TUN 解耦架构**，让虚拟组网与代理分流各自独立、互不掣肘：

1. **网卡 1：EasyTier 原生 TUN（托管官方 `easytier-core` 子进程，`no_tun = false`）**
   - `znetd` 托管官方原版 `easytier-core` 子进程（默认端口 `11010`、回环 RPC `127.0.0.1:15888`，默认 `bind_device = true`、`accept_dns = false`、`disable_sym_hole_punching = true`）。
   - EasyTier 原生管理自身虚拟网卡（Windows `et0` / macOS `utunY`）、静态/DHCP VIP、MTU、对端子网路由、入站/出站、UDP 原端口透传、ICMP/PMTUD、P2P 打洞与中继。
   - CrossDesk、SSH、RDP、SMB、Ping 等组网内双向直连流量直接进出 EasyTier 原生 TUN，**完全不经过 `z-net` 代理栈**，零双层 `smoltcp` 损耗，同时彻底隔离 LGPL-3.0 静态链接边界。
2. **网卡 2：`z-net` 代理 TUN（Windows Wintun `znet0` / macOS `utunX`）**
   - 使用独立内部链路地址 **`100.127.255.1/30`**（与 Fake-IP `198.18.0.0/15` 及 EasyTier 虚拟网段严格隔离），仅下发自身链路、Fake-IP（`198.18.0.0/15`）及互联网捕获路由（`0.0.0.0/1 + 128.0.0.0/1`）。
   - **生命周期完全解耦**：「系统接管」与「EasyTier 组网」开关互相独立；开关接管、热重载规则不会断开 EasyTier 组网连接。
   - 操作系统按**最长前缀匹配（LPM）**自动分流：虚拟网 CIDR / 家庭子网 → EasyTier 原生 TUN；Fake-IP 与互联网流量 → `z-net` 代理 TUN。
3. **Linux 无头模式（Headless Exit Node）**
   - `LinuxHeadlessBackend` 不创建代理 TUN、不改写宿主机路由或 `/etc/resolv.conf`，仅托管 `easytier-core`、运行 `exit_server` 共享出口、采集接口与连接指标，并支持通过 CLI `top` 或内嵌只读 Web 面板观测。

### 2.1 架构图

```mermaid
flowchart LR
    UI["控制端: Flutter 桌面 App / znet-cli / 只读 Web 面板"]

    subgraph OSRoute["操作系统路由表 (最长前缀匹配 LPM)"]
        R1["精确路由: 虚拟网 CIDR / 家庭子网<br/>(由 easytier-core 自行维护)"]
        R2["接管路由: Fake-IP + 互联网 /1<br/>(198.18.0.0/15, 0.0.0.0/1, 128.0.0.0/1)"]
    end

    subgraph Overlay["托管官方 easytier-core (no_tun = false)"]
        ET_TUN["EasyTier 原生 TUN (et0 / utunY)<br/>持有真实 VIP (静态 / DHCP)"]
        MESH["P2P / 中继 / 入站 / UDP 透传 / 子网路由"]
    end

    subgraph Daemon["znetd (znet-daemon 编排层)"]
        TUN["z-net 代理 TUN (znet0 / utunX)<br/>100.127.255.1/30"]
        DNS["内置 DNS (Fake-IP + MagicDNS 桥接 + 分级上游回退)"]
        STACK["TCP 四元组 smoltcp (znet-stack)<br/>+ Direct UDP Cone NAT / 扇出护栏"]
        RULE["规则引擎 + 互斥订阅场景组 + 进程归属"]
        PROXY["多协议出站 (znet-proxy)<br/>SOCKS5 / HTTP / AnyTLS / SS / Trojan / VMess / Hy2 / VLESS"]
        OBS["可观测与自愈<br/>znet-metrics (SQLite) · znet-diagnostics (健康预警)"]
        OS["OsTransport (绑定物理网卡)"]
        OV["OverlayOsTransport (强绑定 EasyTier TUN 索引)"]
        EXIT["共享出口服务端 (exit_server + ExitAcl)<br/>bind VIP:Port"]
    end

    ATRUST["本机 docker-atrust (127.0.0.1:1080)"]
    PEER["组网对端 (CrossDesk / 旁路由 / 共享出口)"]
    UP["物理网卡 / 外部代理 / 互联网"]

    UI -.->|"UDS / 回环 TCP (HMAC 鉴权)"| Daemon

    R1 <-->|"双向 L3 透传"| ET_TUN
    ET_TUN <--> MESH
    MESH -->|"bind_device=true 防环路"| UP
    MESH <-->|"P2P / 中继"| PEER

    R2 --> TUN --> DNS --> STACK --> RULE --> PROXY
    DNS -->|"*.et.net MagicDNS"| OV
    PROXY -->|"直连 / 本机服务 / 外部节点"| OS
    OS --> ATRUST
    OS --> UP
    PROXY -->|"组网代理出口 (如 vip:7893)"| OV --> ET_TUN
    ET_TUN -->|"对端访问共享出口"| EXIT --> OS
    STACK -.-> OBS
    PROXY -.-> OBS
```

### 2.2 统一命名 Outbound 模型

| 线路类型 | 典型示例 | 承载方式 | 说明 |
| --- | --- | --- | --- |
| **本地直连** | `direct` | `OsTransport`（绑定物理网卡） | 国内流量、私网段、`vpnkit` / aTrust 网关旁路 |
| **本地服务出口** | `docker-atrust`（`127.0.0.1:1080`） | 本机 SOCKS5 / HTTP CONNECT | 可进一步经 `exit_server` 共享给组网内其他设备 |
| **应用型组网出口** | 对端或旁路由代理（如 `OpenClash` `vip:7893`） | `OverlayOsTransport` 强绑定 EasyTier TUN 索引 | EasyTier 未就绪或断线时直接拦截防环路 |
| **外部代理与订阅节点** | AnyTLS / SS / Trojan / VMess / Hysteria2 / VLESS + `URLTest` | `znet-proxy` 经 `OsTransport` 直连上游 | 由 `znet-sub` 拉取解析并生成互斥订阅场景组 |

---

## 3. Cargo Workspace 与模块边界（12 个 Crate）

workspace 级默认 `unsafe_code = "forbid"`，仅在 `znet-platform` 与 `znet-transport` 的系统调用边界局部放开并要求 `unsafe_op_in_unsafe_fn = "deny"`。

| Crate | 核心职责 | 不负责 |
| --- | --- | --- |
| `znet-core` | 纯契约类型（`Endpoint` / `Target` / `Outbound` / `SceneRuleGroup` / `NetError` 与保留端口常量），零 I/O | 任何平台、网络或状态 |
| `znet-transport` | 唯一传输接缝 `Transport` trait（`dial` / `listen` / `bind_udp`）与 `OsTransport` / `MockTransport` | EasyTier 与代理协议语义 |
| `znet-overlay` | 官方 `easytier-core` 子进程托管、`easytier-cli` JSON 解析、`OverlayOsTransport` 防环路传输桥接 | 分流规则与代理协议 |
| `znet-platform` | macOS `utun` + `libproc` 进程识别 + 路由/DNS 接管与逆序还原；Windows Wintun + IP Helper + NRPT + SCM 服务；Linux 接口/DNS 探测；切网与休眠唤醒监听 | 代理协议与配置持久化 |
| `znet-stack` | 完整四元组 `smoltcp`（v0.14）TCP 终结器（含接收窗口背压）、UDP NAT 编解码、内置 Fake-IP DNS（`198.18.0.0/15`）与 `fake-ip-filter` | 上游拨号与规则评估 |
| `znet-proxy` | 全量自研出站协议（SOCKS5 TCP+UDP、HTTP CONNECT、AnyTLS TCP+UoT v2、SS AEAD、Trojan、VMess AEAD、Hysteria2 QUIC/H3、VLESS）、规则引擎（域名/IP/进程/场景开关）、`URLTest`、出口多端口分发与 `ExitAcl` | TUN、系统路由与配置落盘 |
| `znet-sub` | 远端订阅拉取（SSRF 防护、重定向/分块/大小上限）、YAML/JSON/base64/URI 解析、区域分组与本地私有缓存 | 运行期热替换与数据面 |
| `znet-metrics` | 无锁原子计数 + 120s 波形 RingBuffer + SQLite WAL 分层持久化（分钟/小时/天、分线路下钻、TTL 与磁盘配额保护） | HTTP 服务与守护进程状态机 |
| `znet-diagnostics` | 有界非阻塞观测采集器、异常聚合与告警状态机（`Observing → Active → Recovered`）、STUN 路径分裂 / Cone 池压力 / Direct 故障 / UDP 端口扫频告警 | 平台巡检实现与日志落盘 |
| `znet-updater` | 跨平台在线更新核心：SemVer 比较、Manifest 解析、Ed25519 签名与 SHA-256 流式校验、轻量 `rustls` HTTPS 下载器、更新状态机与 Linux 原子替换/回滚 | 桌面端提权重启 UI 与 daemon 控制面 |
| `znet-daemon` | `znetd` 常驻进程编排：双 TUN 数据面主循环、Direct UDP Cone NAT（EIM+ADF）与端口扇出护栏、连接注册表与收敛、内置组网节点测速（`10799`）、控制面（UDS / Windows HMAC TCP）、订阅定时刷新、在线更新调度、配置快照同步、共享出口与只读 Web 监控面板 | 底层协议编解码、指标存储与告警聚合细节 |
| `znet-cli` | 命令行客户端（`args` / `client` / `render` / `update`），支持 `status`、`net`（含 `speedtest`）、`scene`、`exit`、`sub`、`conns`、`metrics` / `top`、`diagnostics`、`update`、`bench` 等 | 守护进程业务逻辑 |

UI 层位于 `apps/flutter/`（仅依赖 `crypto` 的极简 Flutter 桌面客户端），经控制面 JSON-Lines 协议与 `znetd` 通信，涵盖主控台、组网拓扑与节点测速、实时连接与域名反查场景、流量统计下钻、软件在线更新及桌面端开机自启管控。

---

## 4. 关键数据面与稳定性机制

- **Fake-IP + `fake-ip-filter` + MagicDNS 桥接**：
  - `*.et.net`（或配置的 `tld_dns_zone`）优先经 `OverlayOsTransport` 转发至 EasyTier MagicDNS（`100.100.100.101:53`）；
  - 其余域名经内置 `FakeIpDns` 返回 `198.18.0.0/15` 短 TTL（1–5s）假 IP，入 TUN 后反查域名并按 `ATYP=3` / 协议域名字段透传上游；
  - 命中 `fake-ip-filter` 的域名（含 EasyTier 发现/中继域名、aTrust 认证域名、本地后缀、STUN/NTP 及用户追加规则）经物理上游 DNS 分级回退直连解析。
- **Direct UDP Cone NAT（EIM + ADF）与端口扇出护栏**：
  - 直连真实 IP UDP 走 `DirectConePool`（同一本地源端口复用物理 UDP socket + 严格地址过滤 ADF），保障 CrossDesk / WebRTC / ICE 的 STUN 与 P2P 打洞；
  - 默认开启 `disable_sym_hole_punching = true` 并在数据面实施 UDP 端口扇出速率限制，防止异常扫端口触发企业防火墙/IPS 封禁；
  - 命中代理线路的 UDP 按协议能力（SOCKS5 UDP ASSOCIATE / AnyTLS UoT v2 / SS / Trojan / VMess / Hysteria2 / VLESS）透传，不支持 UDP 时对 QUIC/fake-ip 返回 ICMP Port Unreachable 引导回落 TCP。
- **场景开关、互斥订阅组与连接收敛**：
  - 每个订阅对应 1 个托管 `SceneGroup`，同一时刻最多启用 1 个订阅场景组；内置 `__bypass__` 场景将回环、私网、Docker `vpnkit`（`192.168.65.0/24`）及 aTrust 网关（`100.64.0.0/10`）强制 `DIRECT + no-resolve`；
  - 切换场景或出口时通过 `ConnectionRegistry` 主动取消受影响的存量长连接并刷新系统 DNS 缓存。
- **切网与休眠唤醒恢复**：
  - 平台网络监听事件（macOS 路由/睡眠唤醒、Windows `NotifyIpInterfaceChange`/电源唤醒）驱动 `RecoverySupervisor`，自动刷新 `OsTransport` 物理网卡绑定、重绑 `OverlayOsTransport` 接口索引、清理陈旧会话并按需重下发路由/DNS。
- **内置组网节点测速（`DEFAULT_SPEEDTEST_PORT = 10799`）**：
  - macOS / Windows / Linux Headless 在组网获得 VIP 后自动监听 `VIP:10799`（仅放行已知对端 VIP，支持会话并发锁与断连取消），经 `OverlayOsTransport` 直测 EasyTier 虚拟内网 RTT/抖动与多流上下行带宽，不经过代理栈（详见 [`docs/SPEEDTEST-DESIGN.md`](./docs/SPEEDTEST-DESIGN.md)）。
- **跨平台在线更新（`znet-updater`）**：
  - 支持 `stable` / `beta` 通道、Ed25519 签名校验（配置公钥时强制 fail-closed）、HTTPS 域名白名单、SHA-256 流式校验与活动代理出口回退拨号；macOS / Windows 桌面端经独立安装器平滑替换，Linux Headless 支持备份、原子替换与健康检查失败自动回滚（详见 [`docs/ONLINE-UPDATE-DESIGN.md`](./docs/ONLINE-UPDATE-DESIGN.md)）。
- **桌面端开机自启管控**：
  - 以操作系统真实状态为唯一事实来源（macOS LaunchDaemon + User LaunchAgent、Windows SCM Service + `HKCU\...\Run`），支持后台服务与 GUI 独立开关且不中断当前网络会话（详见 [`docs/AUTO-START-DESIGN.md`](./docs/AUTO-START-DESIGN.md)）。
- **安全与信任边界**：
  - **控制面**：Unix 使用受控权限 UDS；Windows 回环 TCP 强制校验 `is_loopback` 并采用 32 字节密钥的 HMAC 挑战-响应鉴权。
  - **共享出口**：`exit_server` 仅监听 EasyTier 实时 VIP，统一走 `ExitAcl`（默认 fail-closed 仅回环，可配对端 VIP 白名单与 SOCKS5 RFC 1929 凭据）。
  - **退出还原**：`TakeoverSession` 保证任意退出路径按逆序一次性还原系统路由与 DNS，并附带各平台紧急网络复位脚本（`scripts/reset-network-*`）。

---

## 5. 平台支持矩阵

| 能力 | macOS | Windows | Linux（Headless） | iOS |
| --- | --- | --- | --- | --- |
| **当前状态** | 已发布（`.dmg`） | 已发布（`.zip` / 安装器） | 已发布（headless bundle） | 待重新规划架构 |
| **角色** | 客户端 + 应用型出口 | 客户端 + 应用型出口 | 组网节点 + 共享出口 + 监控 | 规划中 |
| **代理 TUN** | `utun` + 特权 helper | Wintun 0.14.1 + SCM SYSTEM 服务 | 无（不接管宿主机路由） | 规划中 |
| **路由 / DNS** | helper 路由 + `networksetup` | IP Helper API + NRPT | 只读探测 `/proc/net/route` & `/etc/resolv.conf` | — |
| **进程分流** | 原生 `libproc` + TTL 缓存 | IP Helper API | 不适用 | — |
| **防环路** | `IP_BOUND_IF` | `IP_UNICAST_IF` | 多网卡/策略路由直连 | — |
| **UI / 运维** | Flutter App + `znet-cli` | Flutter App + `znet-cli` | `znet-cli`（含 `top`）+ 内嵌只读 Web 面板 | — |

---

## 6. 专题设计文档索引

- 整体实施规划：[`PLAN.md`](./PLAN.md)
- UI / UX 设计规范：[`UI-DESIGN.md`](./UI-DESIGN.md)
- 在线更新方案与实现：[`docs/ONLINE-UPDATE-DESIGN.md`](./docs/ONLINE-UPDATE-DESIGN.md) · [`docs/ONLINE-UPDATE-IMPLEMENTATION.md`](./docs/ONLINE-UPDATE-IMPLEMENTATION.md)
- 组网节点间测速设计：[`docs/SPEEDTEST-DESIGN.md`](./docs/SPEEDTEST-DESIGN.md)
- 桌面端开机自启设计：[`docs/AUTO-START-DESIGN.md`](./docs/AUTO-START-DESIGN.md)
- 未决事项与合规决策：[`OPEN-QUESTIONS.md`](./OPEN-QUESTIONS.md)
- 历史归档设计稿：[`docs/archive/README.md`](./docs/archive/README.md)
