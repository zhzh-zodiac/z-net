# z-net 历史设计文档归档

本目录存放已完成落地或已被新架构替代的历史设计与分析文档；当前系统架构以根目录 [`ARCHITECTURE.md`](../../ARCHITECTURE.md) 为唯一真相。

| 文档 | 内容摘要 | 归档原因 |
| --- | --- | --- |
| `TASKS.md` | Wave 0–3.5 早期并行任务拆解 | 已全部完成交付 |
| `ARCHITECTURE-ANALYSIS.md` / `architecture*.svg` | 2026-12-07 双 TUN 重构前的单 TUN 架构梳理 | 已被双 TUN 解耦架构与 11 crate 结构替代 |
| `SCENE-GROUPS-DESIGN.md` | 订阅规则托管与互斥场景组（`SceneGroup`）设计 | 已落地至 `znet-sub` / `znet-daemon` / Flutter |
| `UDP-AND-WAKE-RECOVERY-DESIGN.md` | UDP 代理数据面与休眠唤醒恢复闭环 | 已落地至 `znet-platform` / `znet-daemon` |
| `SUBSCRIPTION-UDP-DESIGN.md` | 订阅协议（SS/Trojan/VMess/Hysteria2/VLESS）UDP 能力 | 已落地至 `znet-proxy` / `znet-daemon` |
| `CONE-UDP-NAT-DESIGN.md` | Direct UDP Cone NAT（EIM + ADF）改造 | 已落地至 `znet-daemon`（`DirectConePool`） |
| `HEALTH-WARNINGS-DESIGN.md` | 系统接管自发现与健康预警状态机 | 已落地并拆分为独立 crate `znet-diagnostics` |
| `UDP-PORT-SPRAY-AND-AUDIT-DESIGN.md` | EasyTier 默认关闭对称打洞、UDP 扇出护栏与操作审计 | 已落地至 `znet-overlay` / `znet-diagnostics` / `znet-daemon` |
