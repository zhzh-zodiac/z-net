# z-net 架构梳理报告

> 只读梳理。证据统一写成 `路径:行号`，路径相对仓库根 `z-net/`。标注「推断」的结论已给出依据，标注「未验证」的已进入待确认项。

## 【项目总览】

z-net 是一个跨平台（macOS / Windows / iOS）的「虚拟组网 + 多线路分流代理」单 App 内核：它把 EasyTier 覆盖网与自研代理引擎塞进同一个进程，用**唯一一个 TUN** 接管全机流量，把出网目标统一抽象成**命名 Outbound（线路）**，按域名 / IP / 进程规则并行分流到本机容器 VPN、旁路由、组网内对端出口或外部代理节点。代码规模 51,060 行 Rust（124 文件）+ 8,669 行 Dart，637 处测试标记，成熟度处于「桌面端可跑真机、iOS 未落地」的阶段 → `Cargo.toml:1-29` · `ARCHITECTURE.md:5-11` · `ARCHITECTURE.md:151-161` · 规模数据为本地 `wc`/`grep` 实测。

## 【技术栈】

| 项 | 选型 | 证据 |
| --- | --- | --- |
| 语言 / 运行时 | Rust 2021，rust-version 1.85，Cargo workspace（9 个 crate） | `Cargo.toml:1-20` · `crates/` |
| 异步 | tokio（multi-thread runtime，`rt-multi-thread` + `net`/`signal`） | `crates/znet-daemon/Cargo.toml:31` · `crates/znet-daemon/src/main.rs:101-104` |
| 用户态协议栈 | smoltcp 0.14（`medium-ip` + `proto-ipv4/6` + `socket-tcp`），AnyIP | `crates/znet-stack/Cargo.toml:12-21` |
| 覆盖网 | EasyTier 2.7，git rev 锁定，`--no-tun` | `crates/znet-overlay/Cargo.toml:20-24` · `crates/znet-overlay/src/subprocess.rs:446-486` |
| 代理协议 | 自实现 SOCKS5/HTTP/AnyTLS/SS/Trojan/VMess/Hysteria2（rustls + quinn/h3） | `crates/znet-proxy/Cargo.toml:11-60` |
| 配置 / 序列化 | TOML（`toml`）+ serde/serde_json/serde_yaml | `crates/znet-daemon/src/config.rs:79-109` |
| 控制面协议 | JSON Lines，Unix Domain Socket（Windows 走回环 TCP） | `crates/znet-daemon/src/api.rs:1-12` · `crates/znet-daemon/src/server.rs:27-47` |
| UI | Flutter 单套代码覆盖三端，无第三方包依赖 | `apps/flutter/pubspec.yaml:1-12` · `apps/flutter/lib/main.dart:1-12` |
| 平台系统调用 | libc（macOS utun）/ windows-sys（Wintun、IP Helper） | `crates/znet-platform/Cargo.toml:23-28` |
| unsafe 策略 | workspace 级 `forbid`，仅 `znet-platform` / `znet-transport` 局部放开 | `Cargo.toml:26-27` · `crates/znet-platform/Cargo.toml:10-19` |

## 【分层架构】

**分层依据（三个视角交叉推导，不是照搬目录）** → `crates/znet-daemon/src/tun_runner.rs:327-579`

1. **数据形态**把链路切成 7 段互不重叠的变换：控制请求 → 装配产物（规则/线路/DNS）→ 逐包判定 → IP 报文 → 四元组 + 字节流 → Endpoint → 连接；平台层不产生新数据形态，只把「计划」变成系统状态 → `crates/znet-daemon/src/runtime.rs:87-370` · `crates/znet-daemon/src/forward.rs:350-543` · `crates/znet-platform/src/macos/plan.rs:14-60`
2. **职责/所有权**确认每段的独占资源：L3 独占唯一 TUN 与系统路由/DNS，L6 独占物理网卡绑定与 EasyTier 实例生命周期，L7 独占特权操作 → `crates/znet-daemon/src/tun_runner.rs:147-211` · `crates/znet-daemon/src/main.rs:320-333` · `crates/znet-platform/src/macos/tun.rs:104`
3. **功能/能力**校验命名：每层都能一句话说清「这里把什么变成什么」，说不清的（如「持久化」「日志」）不作独立层，落到所属阶段 → `crates/znet-daemon/src/conns.rs:128-160`

**关键判断：层的边界与 crate 边界不一致。** 规则引擎 `RuleTable` 物理上在 `znet-proxy`，但它在数据面是**分流决策**而非出站协议，数据形态是「MatchContext → 线路名」，因此归 L3 而非 L5 → `crates/znet-proxy/src/rules.rs:364-460` · `crates/znet-daemon/src/pipeline.rs:214-250`。同理订阅 `znet-sub` 只在装配期把文本变成 Outbound，归 L2 → `crates/znet-daemon/src/runtime.rs:130-155`。

| 层 | 职责 | 能力 | 数据变换 | 证据 |
| --- | --- | --- | --- | --- |
| L1 交互层 | 表达用户意图，不做任何判定 | 场景开关、线路管理、状态展示、诊断 | 用户操作 → 控制请求（JSON Lines 一行） | `apps/flutter/lib/daemon_client.dart:418-455` · `crates/znet-cli/src/lib.rs:88-146` |
| L2 控制面 | 独占「配置真相」与状态机；装配运行期 | status / scene toggle / exit set / reload / snapshot / 订阅 | 控制请求 → 状态变更 + 编译后的运行期（RuleTable / LineRouter / FakeIpDns） | `crates/znet-daemon/src/server.rs:108-145` · `crates/znet-daemon/src/api.rs:241` · `crates/znet-daemon/src/state.rs:206-291` · `crates/znet-daemon/src/runtime.rs:87-370` |
| L3 接管与分流 | 独占唯一 TUN、系统路由与 DNS；逐包判定 | 单 TUN 接管、fake-ip DNS、旁路防环、场景决议、连接收敛 | IP 帧 → { DNS 应答, Egress::Overlay, Egress::Stack } | `crates/znet-daemon/src/tun_runner.rs:147-211` · `crates/znet-daemon/src/tun_runner.rs:327-579` · `crates/znet-daemon/src/dispatch.rs:138-156` · `crates/znet-daemon/src/pipeline.rs:127-250` |
| L4 协议栈与中继 | 把 IP 报文变成可转发的连接 | 四元组 TCP 终结、UDP NAT、连接注册与取消 | IP 报文 → 四元组 → 字节流 / 数据报 | `crates/znet-stack/src/tcp.rs:81-200` · `crates/znet-stack/src/nat.rs:56-130` · `crates/znet-daemon/src/forward.rs:981-1130` |
| L5 出站协议与线路 | 把 (Target, 字节流) 变成上游连接 | 协议客户端/服务端、URLTest 选优、出口多端口分发 | Target + 字节流 → 加密/明文上游连接 | `crates/znet-proxy/src/socks5/mod.rs:85-111` · `crates/znet-proxy/src/exit.rs:284-330` · `crates/znet-proxy/src/urltest.rs:194` |
| L6 传输承载 | 独占「怎么连出去」这一件事 | 物理网卡绑定（防环）、EasyTier 虚拟 Socket、Mock | Endpoint → StreamConn / StreamAcceptor / Datagram | `crates/znet-transport/src/transport.rs:17-44` · `crates/znet-transport/src/os.rs:139-243` · `crates/znet-overlay/src/transport.rs:25-110` |
| L7 平台系统 | 独占特权操作与系统状态 | utun/Wintun 设备、路由与 DNS 下发、进程归属、切网监听、逆序还原 | 接管计划 → 系统命令 / 帧编解码 | `crates/znet-platform/src/macos/plan.rs:14-60` · `crates/znet-platform/src/macos/tun.rs:67-140` · `crates/znet-platform/src/process.rs:170-216` |

**依赖方向**：L1 → L2 → L3 → {L4 → L5} → L6；L3 → L7；L7 的事件回流到 L3。反向依赖只允许 L3 → L7 的事件回调（`RecoverySink`），没有 L7 主动调 L3 的路径 → `crates/znet-daemon/src/pipeline.rs`。**覆盖网流量绕过 L5（规则引擎与代理协议），经 L4（`overlay_tcp` / `overlay_udp`）直连 L6（`OverlayTransport`）**，这是单 TUN 架构的核心分叉 → `crates/znet-daemon/src/tun_runner.rs`。

**信任边界（两条）**：
- 控制面边界：Unix socket 默认仅 root 可写；`--service` 模式才放宽到 `0o666`，Windows 走回环 TCP 且强制校验 `is_loopback` → `crates/znet-daemon/src/server.rs:101-104` · `crates/znet-daemon/src/server.rs:40-45`。这条边界隔开「能改配置的人」与「数据面」。
- 出口边界：共享出口与默认直连出口均只监听 EasyTier 虚拟 VIP 端口，统一经 `ExitAcl` 校验对端 IP 白名单（默认仅回环、不裸奔）与可选 SOCKS5 RFC 1929 凭据认证 → `crates/znet-daemon/src/exit_server.rs` · `crates/znet-daemon/src/main.rs`。

## 【模块明细】

| 模块 | 负责 | 不负责 | 关键文件 | 证据 |
| --- | --- | --- | --- | --- |
| `znet-core` | 纯契约：Endpoint / Target / Outbound / SceneRuleGroup / NetError，零 I/O | 任何平台、协议、状态 | `endpoint.rs` `outbound.rs` `scene.rs` | `crates/znet-core/src/lib.rs:1-14` · `crates/znet-core/src/endpoint.rs:17-31` |
| `znet-transport` | 唯一传输接缝 `Transport`（dial/listen/bind_udp）+ OsTransport/Mock | EasyTier、协议语义 | `transport.rs` `os.rs` `mock.rs` | `crates/znet-transport/src/lib.rs:1-35` |
| `znet-overlay` | EasyTier 配置生成、实例生命周期、对端/子网路由、虚拟 Socket 桥接 | 分流决策、协议 | `provider.rs` `subprocess.rs` `native.rs` `transport.rs` | `crates/znet-overlay/src/lib.rs:8-45` |
| `znet-platform` | utun/Wintun 设备、路由与 DNS 计划与还原、进程归属、网监 | 隧道协议、规则 | `macos/` `windows/` `netmon.rs` `process.rs` | `crates/znet-platform/src/lib.rs:1-60` |
| `znet-stack` | 四元组 smoltcp TCP 终结、UDP NAT、fake-ip DNS 与 filter | 拨号、规则 | `tcp.rs` `nat.rs` `dns/` | `crates/znet-stack/src/lib.rs:1-28` |
| `znet-proxy` | 出站协议播号、出口服务端、规则引擎实现、URLTest | TUN、系统状态、配置持久化 | `socks5/` `http/` `anytls/` `rules.rs` `exit.rs` `urltest.rs` | `crates/znet-proxy/src/lib.rs:1-45` |
| `znet-sub` | 订阅拉取、解析（YAML/JSON/base64）、区域分组、缓存 | 装配与热替换 | `fetch.rs` `parser.rs` `models.rs` | `crates/znet-sub/src/fetch.rs:119-430` · `crates/znet-sub/src/models.rs:184` |
| `znet-daemon` | 常驻进程：TUN/覆盖网生命周期、数据面编排、连接注册、控制 API、配置持久化 | 协议实现细节 | `tun_runner.rs` `data_loop` `api.rs` `state.rs` `runtime.rs` `forward.rs` | `crates/znet-daemon/src/lib.rs:1-40` · `crates/znet-daemon/src/tun_runner.rs:327` |
| `znet-cli` | 三个严格分离的模块：args（语法）/ client（传输）/ render（展示） | 业务逻辑 | `args.rs` `client.rs` `render.rs` | `crates/znet-cli/src/lib.rs:1-20` |
| `apps/flutter` | 控制面板：主控台、组网页、连接页、设置页、订阅导入 | 任何网络逻辑 | `app.dart` `pages/` `daemon_client.dart` | `apps/flutter/lib/app.dart:15-18` · `apps/flutter/lib/app.dart:650` |

## 【数据流表】

| 数据实体 | 来源 | 去向 | 载体 | 变换 | 持久化 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| 控制请求 | Flutter App / znet-cli | ControlServer → api::handle → DaemonState | UDS 或回环 TCP 上一行 JSON | 反序列化为 `Request` 枚举，未知 cmd 即失败；失败返回 `ok=false` 不抛异常 | 部分写命令原子落盘到 `znet.toml` | `crates/znet-daemon/src/server.rs:108-145` · `crates/znet-daemon/src/api.rs:35-200` |
| ZnetConfig（TOML） | 磁盘配置 / 控制面写入 | Runtime → RuleTable / LineRouter / SharedDns | TOML 文本 | `validate()` 后编译规则表、线路表、fake-ip 池；失败保留旧运行期 | `znet.toml`，原子写临时文件 | `crates/znet-daemon/src/config.rs:202-210` · `crates/znet-daemon/src/runtime.rs:319-341` |
| 订阅文本 | 远端 HTTP(S) 订阅 URL | znet-sub 解析 → Outbound 列表 → 运行期线路表 | base64 / YAML / JSON | 解析节点与区域分组，注入 `sub:<id>/<node>` 命名，装载前校验节点名与数量上限 | `<cache_dir>/<sub_id>.json` | `crates/znet-sub/src/fetch.rs:119` · `crates/znet-daemon/src/runtime.rs:130-155` |
| TUN IP 帧 | 系统 TUN（utun / Wintun） | Dispatcher → Egress::Overlay 或 Egress::Stack | 4 字节地址族头 + 裸 IP 报文 | 取目的 IP，按「旁路 → 虚拟网 → 子网 → 接管 → 栈」顺序判定 | 无（内存计数 `DataPlaneStats`） | `crates/znet-daemon/src/tun_runner.rs:468-525` · `crates/znet-daemon/src/dispatch.rs:138-156` |
| DNS 查询报文 | 应用发出的 UDP:53 | DnsInterceptor → 假 IP 应答；filter 白名单域名转上游 | UDP 载荷（DNS 报文） | 分配 `198.18.0.0/15` 假 IP 与 1~5s TTL，写入反查表；未命中原样透传 | 内存 `FakeIpDns` 池（reload 复用不清空） | `crates/znet-daemon/src/pipeline.rs:127-164` · `crates/znet-stack/src/dns/mod.rs:130` |
| TCP 四元组 | TUN 内到达的 SYN | TcpTerminator → TcpRelay.establish → LineRouter.dial | smoltcp socket + 双向字节流通道 | 每个四元组独立建监听 socket，握手后按 scene 选线路，假 IP 目标反查域名转 `ATYP=3` | 内存 `ConnectionRegistry`（可被收敛取消） | `crates/znet-stack/src/tcp.rs:170-200` · `crates/znet-daemon/src/forward.rs:1121-1160` |
| UDP 数据报 | TUN 内非 53 的 UDP | UdpSessionTable → Transport；回程经 `reply_tx` 写回 TUN | UDP 载荷（≤1200 字节） | 按 `(src,dst)` 建会话复用 socket，空闲 60s 回收，超 MTU 直接丢弃 | 内存会话表 | `crates/znet-daemon/src/tun_common.rs:169-263` · `crates/znet-daemon/src/tun_common.rs:265-316` |
| 上游协议流 | LineRouter 选中的 Line | 上游代理 / 直连目标 | 加密或明文 TCP 流，Hysteria2 走 QUIC | 按协议封装（SOCKS5 ATYP / HTTP CONNECT / TLS / AEAD），域名优先透传由远端解析 | 无 | `crates/znet-proxy/src/socks5/mod.rs:85-111` · `crates/znet-daemon/src/forward.rs:350-543` |
| 出口共享连接 | 组网内对端设备 | exit_server → 本机线路 | EasyTier 虚拟 TCP（VIP:端口） | 端口→线路映射，可桥接上游 SOCKS5；对端白名单过滤 | 无 | `crates/znet-daemon/src/exit_server.rs:209-274` · `crates/znet-daemon/src/sharing.rs:112-190` |
| 状态快照 | DaemonState | znet-cli / App UI | `Response.data` JSON | 汇总 phase / TUN 名 / 对端 / 路由 / 连接数 / 场景开关 | 无 | `crates/znet-daemon/src/state.rs:907` · `crates/znet-daemon/src/api.rs:241-280` |

## 【主调用链】

```text
1. 进程入口：znetd main → parse_args → run_with_runtime → run          → crates/znet-daemon/src/main.rs:72-106
2. 配置装载：ZnetConfig::load_validated（校验失败直接退出）            → crates/znet-daemon/src/config.rs:202
3. 控制面先 bind：ControlServer::bind（UDS 或回环 TCP）                → crates/znet-daemon/src/main.rs:188-189
   └─ 分支 A（--dry-run）：只打印接管计划预览 + 起控制面，不碰系统状态  → crates/znet-daemon/src/main.rs:740-802
4. 物理出口探测：macos_mode::probe_physical_interface / Windows 等价物
   → OsTransport::with_interface_index / with_interface_name           → crates/znet-daemon/src/main.rs:252-277
5. 覆盖网拉起：EasyTierProvider::start（native 或 subprocess）        → crates/znet-daemon/src/main.rs:309-319
6. 运行期装配：Runtime::build_with_overlay_slot
   → outbounds / urltest / scenes / subscriptions 编译成
     LineRouter + RuleEngine + SharedDns + UrlTest 组                  → crates/znet-daemon/src/runtime.rs:87-370
7. 状态装配：DaemonState::new().with_runtime().with_registry()...      → crates/znet-daemon/src/main.rs:350-385
8. 进入接管循环：real_mode → takeover_cycle → backend.enter_takeover
   → 下发路由/DNS，拿到 TUN 写端与读通道                               → crates/znet-daemon/src/tun_runner.rs:147-324
9. 数据面主循环 data_loop（单 tokio select 循环，10ms tick）：          → crates/znet-daemon/src/tun_runner.rs:327-579
   9.1 收帧 rx.recv                                                      → :468
   9.2 DnsInterceptor 命中 UDP:53 → 直接写回假 IP 应答，continue         → :476-484
   9.3 未命中的 UDP:53 → 异步转发上游物理 DNS（信号量限并发）            → :487-506
   9.4 packet::dst_ip → Dispatcher::decide 得 Egress                     → :508-525
   9.5 Egress::Overlay → overlay_udp.forward / overlay_tcp.on_packet     → :527-539
   9.6 Egress::Stack   → fake-ip 的 UDP 回 ICMP Port Unreachable；
       UDP:443 命中代理线路也回 ICMP 逼浏览器回落 TCP；
       其余 UDP 进 stack_udp.forward，TCP 进 tcp.on_packet               → :540-576
10. TCP 单连接：TcpTerminator::poll 出 Established → TcpRelay::establish
   → SceneRouter::decide（反查域名 + 进程归属）→ LineRouter::dial
   → Line::connect（SOCKS5/HTTP/AnyTLS/SS/Trojan/VMess/Hysteria2/Direct）
   → Transport::dial → split_conn 双向 spawn                           → crates/znet-daemon/src/forward.rs:1121-1337
11. 退出：TakeoverSession::restore 逆序还原路由与 DNS，registry.converge_all → crates/znet-daemon/src/tun_runner.rs:308-317
```

## 【状态与事件轨】

| 轨道 | 状态/事件 | 触发点 | 恢复锚点 | 证据 |
| --- | --- | --- | --- | --- |
| 守护进程阶段机 | `Stopped / Starting / Running / Stopping / Degraded / Paused` | 接管成功、接管失败、用户暂停、dry-run | `state.phase()` + `takeover_desired` 双开关；失败落 `Paused` 并保留 `takeover_error` | `crates/znet-daemon/src/state.rs:33-46` · `crates/znet-daemon/src/tun_runner.rs:164-203` |
| 覆盖网世代 | `overlay_generation` 递增 | `net join` / 配置写入 | supervisor 每 1s 比对世代，变化即停旧实例、按新 `[network]` 重启 | `crates/znet-daemon/src/main.rs:495-543` |
| 运行期世代 | `state.epoch()` | reload / 场景开关 / 出口切换 | `data_loop` 每 tick 比对 epoch，变化则替换 router/scene_router/dns 并清空 UDP 会话 | `crates/znet-daemon/src/tun_runner.rs:436-457` |
| 覆盖网快照 | 对端与子网路由 | 每 3s 轮询 | 拉取失败只告警不降级，避免抖动误判 | `crates/znet-daemon/src/main.rs:559-567` |
| 订阅刷新 | 到期刷新 | 60s tick + 每订阅 300s 退避 | `fetched_at_millis` 决定是否 due | `crates/znet-daemon/src/subscriptions.rs:415-445` |
| 连接收敛 | `Converge::Scene / Exit / All` | 场景开关、切出口 | 取消句柄 + `DnsCachePurge` 绑在一个动作里，断连接必清 DNS | `crates/znet-daemon/src/conns.rs:128-160` · `crates/znet-daemon/src/conns.rs:249` |
| 健康巡检 | `Healthy / Healed / PhysicalRefreshed / NeedReapply` | recovery tick（≥2s） | 热刷新物理接口绑定；需重下发时置 `need_reapply` 让循环退出重建 | `crates/znet-daemon/src/tun_runner.rs:387-426` · `crates/znet-daemon/src/tun_runner.rs:51-66` |
| 系统还原 | `TakeoverSession::restore` | 任意退出路径 | 用 `Box<dyn FnOnce>` 保证只执行一次、逆序回滚 | `crates/znet-daemon/src/tun_runner.rs:86-112` · `crates/znet-platform/src/restore.rs:49` |

## 【架构风险与关注点】

| 编号 | 风险 | 影响 | 证据 |
| --- | --- | --- | --- |
| R1 | **（已修复）** 共享出口与默认直连出口现已统一走 `ExitAcl`：空 `allowed_peers` 继承全局 `sharing.acl`（默认仅回环，拒绝其他对端），非空则收窄为指定对端白名单，并接入 SOCKS5 RFC 1929 凭据校验 | 升级自旧配置且留空 `allowed_peers` 的共享出口需补白名单；Flutter 表单与列表已同步说明 | `crates/znet-daemon/src/exit_server.rs` · `crates/znet-daemon/src/main.rs` · `apps/flutter/lib/pages/network_page.dart` |
| R2 | **（已修复）** `sharing.acl` 与 `daemon.shared_exits` 已收口为唯一 `ExitAcl` 策略（`shared_exit_acl`），移除仅打印不监听的 `runtime.sharing()` 误导日志 | 全局 `sharing.acl` 设 `deny_all` / 凭据时对所有共享出口一致生效 | `crates/znet-daemon/src/main.rs` · `crates/znet-daemon/src/config.rs` |
| R3 | LGPL 边界未拍板：默认 feature 就是进程内静态链接 EasyTier | 桌面端闭源分发存在合规负债；改子进程是架构级改动 | `crates/znet-daemon/Cargo.toml:15` · `OPEN-QUESTIONS.md:41-42` |
| R4 | **（背压已修复；单 loop 架构保留）** `TcpTerminator::poll_with` + `TcpRelay::pump` 已改为基于 smoltcp 接收窗口的背压，不再因 `try_send` 满直接断连；数据面仍为单 select 循环 | 慢连接不再莫名断开；极端单核饱和下的 DNS/握手延迟仍需持续关注 | `crates/znet-stack/src/tcp.rs` · `crates/znet-daemon/src/forward.rs` |
| R5 | **（限流告警已补齐；双层栈待压测）** 双层用户态栈（客户端 smoltcp + EasyTier 内部 smoltcp），上限 2048/512 触发时已记录 `TerminatorStats` 计数并按 ≥5s 限频告警 | 不再静默丢弃 SYN；跨机高并发吞吐与 CPU 仍待实测调优 | `crates/znet-stack/src/tcp.rs` · `crates/znet-daemon/src/forward.rs` · `ARCHITECTURE.md:169` |
| R6 | fake-ip 目标与 UDP 基本互斥：UDP:443 命中代理线路时返回 ICMP Port Unreachable 强制回落 TCP | QUIC/Hysteria2 作为**客户端出站**可用，但**被分流的应用**无法走 UDP 代理；UDP 代理能力只覆盖 IP-CIDR 类目标 | `crates/znet-daemon/src/tun_runner.rs` |
| R7 | **（已修复）** `NetworkMonitor` → `RecoverySupervisor` → `RecoveryBridge` 已接入 `tun_runner::data_loop`（`recovery_notify` 事件驱动 + 低频轮询兜底），macOS 系统探测命令已加 2s 超时与停止信号中断 | 切网事件即时触发 `check_and_heal`，退出时先停监听再还原路由/DNS 且不会被卡住 | `crates/znet-platform/src/netmon.rs` · `crates/znet-daemon/src/tun_runner.rs` |
| R8 | **（已修复）** `dataplane::DataPlane::pump_once` 与 `tun_runner::data_loop` 已统一调用 `Dispatcher::decide_packet`，并补齐 `config.rs::validate()` 订阅组互斥校验 | 消除双轨分流漂移，热重载复用 `Dispatcher` | `crates/znet-daemon/src/dispatch.rs` · `crates/znet-daemon/src/dataplane.rs` · `crates/znet-daemon/src/tun_runner.rs` |
| R9 | **（已修复）** macOS 默认进程识别已切换为原生 `libproc` + 3s TTL 缓存；规则表增加 `evaluate_without_process` 快路径、异步查询按四元组 singleflight 合并、TCP 超时退化无进程评估并记录限频告警与错误计数 | 不再依赖 `lsof` 阻塞主循环，无关连接零排队，权限不足可观测 | `crates/znet-platform/src/process/macos.rs` · `crates/znet-proxy/src/rules.rs` · `crates/znet-daemon/src/pipeline.rs` · `crates/znet-daemon/src/forward.rs` |
| R10 | iOS 只有 Flutter Runner，没有 PacketTunnel target；`tun_available()` 只覆盖 macOS/Windows | iOS 端当前不可用；50MB 内存红线使「三端同构」不成立 | `crates/znet-platform/src/lib.rs:63` · `apps/flutter/ios/` 目录下无扩展 target · `ARCHITECTURE.md:171` |

## 【待确认项】

1. **未验证**：`znet-cli` 是否覆盖全部控制命令。`Request` 有 30+ 变体，`request_for` 只映射了一部分，`Sub { request }` 走原始 JSON 透传，实际覆盖面需在 `crates/znet-cli/src/args.rs` 全文核对。
2. **未验证**：进程归属在 Windows 侧的实现完整度。只看到 `znet-platform/src/windows/process.rs:1-387` 与 `SystemIpHelper`，未核对 IP Helper API 的失败路径是否同样静默。
3. **未验证**：`native`（进程内嵌入）与 `subprocess`（子进程）两条 EasyTier 路径的行为差异。默认 feature 走 native，但 `transport` 门面只暴露 `OverlayDataPlane`，两条路径在 UDP 语义上是否等价需要跑 `merger_e2e` 实测。
4. **未验证**：`SCENE-GROUPS-DESIGN.md` 描述的「订阅场景组互斥（最多启用 1 个）」是否已在代码里强制。`runtime.rs:185-197` 只是按 `is_subscription()` 分组拼接 id，没看到互斥校验。
5. **未验证**：打包脚本 `scripts/package-macos.sh` 的签名/公证流程；`dist/` 下的 dmg 是否为最新构建。
6. **材料不足**：没有 CI 配置（无 `.github/workflows`），637 处测试是否全绿需本地跑 `cargo test --workspace` 才能确认。

## 【架构图】

见对话内联 SVG（README 风格分层图）与同目录下 `architecture.svg`（1440 宽白底独立文件）。图只表达层次、调用主路径与事件轨；证据全部在上文正文。
