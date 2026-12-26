# WP5 移动 Host 接线

以下是 Flutter 调用约定。WP6 的 iOS Host 和未来的 Android Host 需要实现原生处理器。缺少隧道桥时，用户可重试或进入演示模式。演示数据不会写入实际隧道。

## 隧道

`com.znet/tunnel` 使用 StandardMethodCodec。查询返回可编码为 JSON 的数据。操作成功返回空值，失败返回 PlatformException，错误信息不得包含密钥或订阅内容。

| 方法 | 参数或返回值 |
| --- | --- |
| getStatus | 返回状态 Map，见下方示例 |
| getTraffic | 返回与桌面 metrics overview 一致的 Map，Hero 读取 proxy_total 和 series_proxy |
| getConnections | 返回活动连接 Map 列表，字段与桌面 conns 一致 |
| startTunnel、stopTunnel、flushDns | 无参数 |
| applyConfig | generation 为整数，指定已提交的配置代际 |
| selectOutbound | outbound 为线路名 |
| setMode | mode 取 gateway-only、proxy-only 或 hybrid |

```json
{
  "phase": "running",
  "mode": "hybrid",
  "generation": 42,
  "virtual_ipv4": "10.90.0.2",
  "network_name": "example",
  "gateway_id": "home",
  "gateway_vip": "10.90.0.1",
  "control_port": 10797,
  "peers": [{"peer_id":"work","vip":"10.144.0.8","control_port":10798}],
  "connections": 3,
  "exit": "direct",
  "outbounds": [{"name":"direct","type":"direct"}],
  "scenes": [],
  "scene_groups": [],
  "subscriptions": []
}
```

停用时 phase 用 paused。场景组沿用 SceneGroupSummary 格式。网关地址必须来自可信的当前配置，使用隧道内 IP，Host 负责确保该地址经 VPN 路由。peers 仅列出可管理节点。proxy-only 和非运行状态不开放管理入口。

`com.znet/tunnel_events` 为 EventChannel。每条事件提示 Flutter 重新读取状态，Host 应在状态、路由或代际变化后发送，避免在 getStatus 中发事件。后台暂停刷新，恢复前台时重新读取状态和当前页面快照。

## 密钥与管理

`com.znet/credentials` 的 read、save、clear 都接收字符串 id，save 另外接收字符串 token。read 返回字符串或 null。id 是网络名、节点 ID 和 VIP 组成的 JSON 数组字符串。iOS 使用 Host 专用 Keychain，禁止 Extension 读取。Android 使用 Keystore 保护密钥。未勾选记住时仅保留会话值。

管理其他节点前需先连接网关并记住网关管理密钥。网关收到的首帧只包含签名后的 mobile_forward 目标。网关切换至透传后 Flutter 独立验证目标节点挑战和响应。请求和响应分别限制为 6 MiB 和 8 MiB。

## 订阅

离线导入由 Dart Isolate 调用 znet_host_parse_subscription 和 znet_host_string_free。iOS 需要把两个符号链接并导出到 Host 进程，Android 需要打包 libznet_host_ffi.so。

Flutter 约定由 Host 专用 MethodChannel `com.znet/profiles` 的 importSubscription 提交订阅。离线参数为 id、name、import_rules 和解析后的 cache，在线参数为 subscription 和 refresh。Host 负责持久化、在线抓取和配置事务，成功返回后 getStatus.subscriptions 应已包含对应 id。原始管理密钥不得写入共享目录。

## 验证边界

Flutter 测试模拟原生通道，TCP 测试使用回环服务端。真机仍需检查隧道启停及后台恢复、Keychain 隔离、配置事务、真实网关与目标节点双重鉴权，以及 iPad 分屏和外接键盘。
