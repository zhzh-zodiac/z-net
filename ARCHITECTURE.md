# z-net 架构设计与可行性分析

## 1. 目标与边界

z-net 把 **虚拟组网（EasyTier）** 与 **多线路分流代理（借鉴 `surge/surge-rs` 逻辑）** 整合进同一个跨平台 App（Windows / macOS / iOS），解决“组网 + 代理 + 本地容器 VPN（如 `docker-atrust`）需要写脚本、切档案、多工具拼装”的痛点。

核心目标分两层渐进落地：
1. **基础能力（组网 + 出口）**：设备互访、自动拉取旁路由共享的家庭网段（始终高于互联网出口）、一键让本机流量经组网内指定机器出网。
2. **完全形态（多线路并行分流 + 一键开关）**：在同一台设备上同时挂载多条命名线路（本机 `docker-atrust`、旁路由 OpenClash、组网内另一台电脑的出口、外部代理节点、直连），按**域名 / IP / 应用进程**并行分流，并在 App 内通过**场景卡片一键开启或关闭**；同时可将本机线路（如 `docker-atrust`）经 EasyTier 共享给组网内的手机或其他电脑使用。

不做大而全：不做 MITM、脚本改写与多网络同时在线；不支持出口串联（设备对外提供出口时，其自身出站强制走物理网络或明确指定的上游，不回灌隧道）。

---

## 2. 整体架构

### 2.1 核心思路：单 TUN + 统一多 Outbound 模型

每台客户端只由 z-net 管理**唯一一个 TUN**，EasyTier 以 `no-tun` 模式运行，不创建系统网卡、不下发系统路由。

在代理引擎眼里，所有出网目标统一抽象为**命名的 Outbound（线路）**，可并行存在、按规则命中，也可整体切换默认出口：

| 线路类型 | 典型示例 | 承载方式 | 说明 |
| --- | --- | --- | --- |
| **本地直连** | `Direct` | 物理网卡直连（绑定物理接口） | 国内流量、私网段、容器 VPN 网关 IP 旁路 |
| **本地服务出口** | `docker-atrust`（`127.0.0.1:1080`） | 本机 SOCKS5 / HTTP CONNECT | 无需写 Clash 脚本，且可进一步经 EasyTier 共享给手机/其他设备 |
| **应用型组网出口** | 组网内 Mac/Windows 或旁路由代理（如 `OpenClash` `vip:7893`） | 经 EasyTier 虚拟 Socket 走标准 SOCKS5（TCP+UDP）或 HTTP CONNECT | 桌面端无需开启系统转发/NAT，天然兼容第三方 SOCKS5/HTTP 代理 |
| **路由器型组网出口** | 已有 EasyTier 的 OpenWrt 旁路由 | EasyTier 原生 L3 exit node / 子网代理 | 旁路由无需安装 z-net，适合家庭网段访问与整机 L3 出网 |
| **外部代理节点** | Trojan / Hysteria2 / SS / Snell 等 | `rea-proto-*` 直连上游 | 复用已有协议栈 |

### 2.2 架构图

```mermaid
flowchart LR
    UI["z-net App UI<br/>(组网 / 线路管理 / 场景一键开关)"]
    TUN["单 TUN + 内置 DNS (fake-IP)<br/>(utun / Wintun / iOS packetFlow)"]
    ROUTE{"按地址分流"}

    subgraph ClientEngine["客户端分流与协议栈"]
        STACK["四元组 TCP/UDP 终结 (smoltcp)<br/>+ 进程路径识别 (桌面端)"]
        RULE["规则引擎 (域名 / IP / 进程)<br/>+ 场景开关状态 (enabled)"]
    end

    subgraph TransportLayer["统一传输层 (Transport)"]
        OS["OsTransport (物理网卡 / 回环)"]
        OV["OverlayTransport (EasyTier 虚拟 Socket)"]
    end

    subgraph Overlay["EasyTier 覆盖网 (no-tun)"]
        MESH["P2P 穿透 / 发现 / 中继 / 子网路由"]
    end

    ATRUST["本机 docker-atrust<br/>(127.0.0.1:1080 SOCKS5)"]
    ROUTER["旁路由 (已有 EasyTier)<br/>子网代理 / OpenClash HTTP / L3 Exit"]
    LAN["家庭局域网 (NAS)"]
    PEER_EXIT["组网内桌面出口 (Windows / macOS)<br/>SOCKS5/HTTP 服务端 → 直连或上游"]
    UP["外部代理节点 / 互联网"]

    UI -.-> TUN
    UI -.-> RULE
    TUN --> ROUTE
    ROUTE -->|"1. 虚拟网 IP / 家庭子网 / 整机 L3 出口"| MESH
    ROUTE -->|"2. 规则分流流量 (含 fake-IP)"| STACK
    STACK --> RULE

    RULE -->|"公司内网场景"| OS
    OS -->|"SOCKS5 (ATYP=3 传域名)"| ATRUST
    RULE -->|"直连 / 外部代理"| OS
    OS --> UP

    RULE -->|"AI 专线 / 组网出口场景"| OV
    OV <--> MESH

    MESH -->|"子网路由 / L3 Exit"| ROUTER
    ROUTER --> LAN
    MESH -->|"HTTP / SOCKS5"| ROUTER
    MESH -->|"SOCKS5 / HTTP"| PEER_EXIT
    PEER_EXIT --> UP
```

### 2.3 关键数据流与防坑约定

- **路由优先级**：`虚拟网 CIDR` > `旁路由发布的家庭网段` > `互联网接管（0.0.0.0/1 + 128.0.0.0/1）`。用两条 `/1` 路由接管全局而不覆盖默认网关，同时 EasyTier 与 `OsTransport` 物理出站显式绑定物理接口（`IP_BOUND_IF` / `IP_UNICAST_IF`）。
- **客户端 `fake-ip` + `fake-ip-filter` + 域名透传（`ATYP=3`）**：
  - 针对 `docker-atrust` 这类公司内网 VPN，内网域名在公网 DNS 无法解析（`NXDOMAIN`），客户端必须内置 DNS 并启用 `fake-ip`（如 `198.18.0.0/15`，返回 1~5 s 极短 TTL）。
  - 流程：App 查询内网域名 → z-net 内置 DNS 返回假 IP → 包进 TUN 后反查域名 → 命中「公司内网」场景 → 经 SOCKS5 **`ATYP=3` 透传域名**给 `docker-atrust`（`danted`）或对端出口，由远端完成真实解析。
  - **必须配套 `fake-ip-filter` 白名单**（直接返回真实 IP）：默认包含 EasyTier 中继/发现域名、aTrust 登录认证域名、`*.local`/`*.lan`、NTP/STUN 以及直连的本地服务，避免假 IP 误伤正常联网或回灌到旁路由 L3 出口。
- **场景/规则组一键开关与连接收敛**：
  - 每组规则（如「公司内网」「AI 专线」「常规出海」）维护独立的 `enabled: bool` 与目标 Outbound；在 UI 点开关时热更新内存规则表，不重启 TUN、不断开 EasyTier。
  - **切换时主动收敛**：开关变化或切线路时，主动中断受该规则组影响的存量长连接（HTTP/2、WebSocket、QUIC）并刷新本地 DNS 缓存，避免旧连接残留或公网 `NXDOMAIN` 负缓存导致切换后短时不可用。
- **单机多线路共享与访问隔离**：
  - 当一台桌面机同时共享多条本地线路（例如主出口 + 本机 `docker-atrust`）时，出口机按**每条可共享线路映射独立虚拟端口**暴露（如 `vip:1080` 为默认出站、`vip:1081` 桥接本机 `127.0.0.1:1080`），分流规则统一留在客户端，不在出口机做二次规则分流。
  - **准入隔离**：应用型出口服务端不做无鉴权裸奔，按对端设备身份 / 虚拟 IP 白名单或组网内自动下发的隐藏凭据控制访问权限，防止公司内网出口暴露给同网络内不信任的设备。
- **多端出口发现与配置同步**：
  - 依托 EasyTier 虚拟网实现无中心服务器的轻量协同：桌面机开启线路共享后在网内广播可用线路清单（手机/其他电脑入网即可自动发现「Mac · 公司内网」）；规则与场景配置支持跨设备一键拉取快照或二维码导入，避免三端重复手配。
- **休眠唤醒与切网自动恢复**：
  - 监听系统网络变更事件（macOS `NWPathMonitor`/`SCDynamicStore`、Windows `NotifyIpInterfaceChange`、iOS `NWPathMonitor`）。在合盖唤醒、Wi-Fi ↔ 5G 或有线 ↔ 无线切换时，自动刷新 `OsTransport` 绑定的物理接口索引、触发 EasyTier 重连/重探并清理失效会话，避免切网后断流。
- **进程级分流（桌面端）**：
  - 支持按 `PROCESS-NAME` / `PROCESS-PATH` 匹配（例如将 `ChatGPT.app`、`Gemini.app` 单独指向旁路由 `OpenClash`）。
  - macOS 通过 socket 归属查询（`proc_pidinfo` 等系统调用）、Windows 通过 IP Helper API 获取连接对应的进程路径；iOS 因沙箱限制不做进程匹配，仅按域名/IP 分流。
- **防环路与 Docker `vpnkit` 旁路**：
  - TUN 接管全机流量时，默认将回环地址、本地私网段、以及用户标记的 VPN 隧道网关 IP 纳入 `DIRECT + no-resolve` 旁路清单，避免 `docker-atrust` 容器底层隧道流量被宿主机 TUN 截获导致 `vpnkit` 连接风暴。
- **应用型出口协议**：
  - 统一支持标准 **SOCKS5（TCP `CONNECT` + UDP `ASSOCIATE`）** 与 **HTTP CONNECT**，既简化协议，又可直接对接本机 `docker-atrust`、旁路由 OpenClash 以及 mihomo / sing-box 等第三方代理端口。

---

## 3. 核心模块与技术整合

### 3.1 唯一核心抽象：`Transport`

无论目标是本机 `127.0.0.1:1080`、公网代理节点还是 EasyTier 虚拟 IP，代理引擎都通过同一套 `Transport` 接口建连：

```rust
pub enum Endpoint {
    Overlay { ip: IpAddr, port: u16 }, // 走 EasyTier 虚拟 Socket
    Direct  { addr: SocketAddr },      // 走系统物理网卡或本机回环（显式旁路防环路）
}

pub trait Transport: Send + Sync {
    async fn dial(&self, dst: Endpoint) -> Result<Box<dyn StreamConn>, NetError>;
    async fn listen(&self, ep: Endpoint) -> Result<Box<dyn StreamAcceptor>, NetError>;
    async fn bind_udp(&self, ep: Endpoint) -> Result<Box<dyn Datagram>, NetError>;
}
```

### 3.2 EasyTier 接入方式（基于 EasyTier 2.7 实查）

EasyTier 2.7 的 `portable-core` 重构提供了 `proxy-smoltcp-stack` feature 与 `DATA_PLANE_ABI` 虚拟 socket 接口（`data_plane_tcp_connect` / `data_plane_udp_bind` 等），核心许可为 **LGPL-3.0**。工程上有两条清晰路径：

1. **进程内嵌入（适合自用 / 开源分发 / iOS）**：引入锁定 commit 的 `easytier-core`（启用 `proxy-smoltcp-stack`、`no-tun`），由 `OverlayTransport` 对接虚拟 socket。
2. **独立进程 + 本机 IPC / 内置 SOCKS5（适合桌面端闭源分发，或作为低成本 Plan B）**：桌面端将 `easytier-core` 作为子进程运行，彻底隔离 LGPL 链接边界与上游 API 漂移；原型期也可直接利用 EasyTier 原生 `--no-tun` + `--socks5` 快速验证。

### 3.3 借鉴 `surge/surge-rs` 的逻辑（基于实查代码）

z-net 继承 `surge/surge-rs` 的架构思维与成熟协议栈，同时修正实查发现的局限：

| 来源模块 | 借鉴的思路 / 资产 | 实查现状与 z-net 中的改造点 |
| --- | --- | --- |
| `rea-net` | `StreamConn` + `split_conn` 双向并发转发、三档超时分离 | 直接沿用该抽象作为 `Transport` 的流载体 |
| `rea-core` | 「策略决议」与「底层拨号」分离、环路检测 | 将内部写死的 `connect_tcp` 改为注入 `Transport` trait；支持多命名 Outbound |
| `rea-rules` | 四态规则匹配（`NotMatched/Matched/NeedsDns/NeedsScript`） | 扩展规则组 `enabled` 开关位，并在桌面端接入进程路径条件 |
| `rea-dns` | DNS 编解码与上游查询 | 补齐客户端 `fake-ip` 地址池与反查表（`198.18.0.0/15`） |
| `rea-proto-*` | SS / SS2022 / Trojan / VMess / Snell / Hysteria2 / TUIC / AnyTLS / HTTP / WG | **实查缺口**：目前仓库**无 `rea-proto-vless`**；若需直连 VLESS 订阅节点需补写，或优先使用 Hysteria2/Trojan 节点（或将订阅留在旁路由 OpenClash 上） |
| `rea-proto-socks5` | RFC 1928/1929 状态机与 UDP 报头编解码 | **实查需改**：`Socks5Client`、`Socks5Udp` 与 `server` 均写死了 `TokioTcp` / `TcpListener`，需统一泛化为 `StreamConn` / `StreamAcceptor` |
| `rea-tcpip` | `smoltcp` + `AnyIP` 用户态终结 TCP/UDP | **实查需重写监听表**：`TcpProxy::maybe_listen` 目前按 `(dst_ip, dst_port)` 去重而非四元组，并发访问同一目标会丢 SYN；需改为完整四元组连接表 + UDP NAT |
| `rea-tun` / `rea-privhelper` | macOS `utun` 帧格式与特权 helper | macOS 沿用 `utun` + helper；新增 Windows Wintun 与 iOS `NEPacketTunnelProvider` |

---

## 4. 三端（Windows / macOS / iOS）最小落地形态

| 能力 | macOS | Windows | iOS |
| --- | --- | --- | --- |
| **角色** | 客户端 + 应用型出口 | 客户端 + 应用型出口 | **仅客户端** |
| **TUN 实现** | `utun` + 特权 helper（后续上架再换 NE） | Wintun + SYSTEM 后台服务 | `NEPacketTunnelProvider` (`packetFlow`) |
| **路由 / DNS** | helper 下发路由 + `networksetup` | IP Helper API + NRPT / 适配器 DNS | `NEPacketTunnelNetworkSettings` + `NEDNSSettings` |
| **进程分流** | 支持（socket → PID → 路径） | 支持（IP Helper API） | 不支持（仅域名 / IP 分流） |
| **防环路** | `IP_BOUND_IF` 绑定物理网卡 | `IP_UNICAST_IF` 绑定物理网卡 | NE 内创建的 socket 天然绕过隧道 |
| **切网 / 休眠恢复** | `NWPathMonitor` / `SCDynamicStore` 监听并刷新接口绑定 | `NotifyIpInterfaceChange` 监听并刷新接口绑定 | `NWPathMonitor` 监听切网重探 |
| **关键约束** | 退出时完整还原路由与 DNS；旁路 Docker `vpnkit` | 退出时还原路由与 NRPT | **50 MB 内存硬限** + 无法起子进程（LGPL 只能静态链接） |

---

## 5. 技术可行性分析

| 维度 | 可行性 | 关键依据与真实瓶颈 |
| --- | --- | --- |
| **桌面端多线路分流 + 替代 Clash 脚本** | **高** | `Transport` 统一了本机 `docker-atrust`、旁路由 HTTP/SOCKS5 与 EasyTier 虚拟出口；配合 `fake-ip` + `rea-rules` + 进程查询，可完整替代当前“Clash 全局脚本 + 手动注释 + 切档案”的工作流。唯一需实测调优的是双层用户态栈（客户端 smoltcp + EasyTier 虚拟栈）的跨机吞吐与 CPU。 |
| **旁路由共存与复用** | **高** | 家庭旁路由零改动即可同时提供：子网代理（NAS）、OpenClash HTTP/SOCKS5 代理（AI 专线）以及原生 L3 exit。 |
| **iOS 客户端** | **中低（需先做 Spike）** | Apple `NEPacketTunnelProvider` 存在 ~50 MB 内存硬上限，同进程塞入 Tokio + EasyTier Core + 双份 smoltcp 极易触发 Jetsam。若 Spike 压不进红线，iOS 应降级为「仅组网 + 家庭网段 + 路由器型出口」。 |
| **EasyTier 上游依赖** | **中** | `portable-core` / `DATA_PLANE_ABI` 仍在迭代，锁定 commit 并用 `Transport` 隔离适配层可将变更面收敛在单个模块内。 |

---

## 6. 分阶段验证路线

先从最小闭环验证核心技术，再补齐完全形态，避免一上来铺太开：

1. **P0 桌面端最短闭环（macOS ↔ macOS）**：
   打通 `单 TUN → 四元组 smoltcp → EasyTier (no-tun + 虚拟 socket) → 对端 SOCKS5/HTTP → 互联网`，验证跨机 TCP 单流吞吐、UDP/QUIC 稳定性，以及与现有旁路由子网路由/出口互通。
2. **P1 多线路分流与场景开关（替代本机 Clash 脚本）**：
   接入客户端 `fake-ip`、多 Outbound 配置、规则组一键开关、macOS 进程路径匹配与 `vpnkit` 旁路，实测单 App 同时跑通「本机 `docker-atrust` 内网 + 旁路由 AI 专线 + 默认出网」，并验证跨机共享本机 `docker-atrust`。
3. **iOS NE 内存 Spike（与 P0/P1 并行）**：
   不写复杂 UI，仅将 `easytier-core` + 最小协议栈编进真机 `NEPacketTunnelProvider` 跑高吞吐流量，实测峰值内存与后台恢复，决定 iOS 端最终能力边界。
