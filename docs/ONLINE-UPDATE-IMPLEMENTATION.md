# 在线更新实现与验收

实现入口：`crates/znet-updater`、`crates/znet-cli/src/update.rs`、
`apps/flutter/lib/updater_applier.dart`。原始方案见 ONLINE-UPDATE-DESIGN.md。

## 配置与控制面

旧配置无需改动。可选配置示例：

```toml
[update]
enabled = true
channel = "stable"
auto_check = true
check_interval_hours = 24
feed_url = "https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json"
fallback_urls = []
```

切换 beta 且仍使用默认 feed 时，实际查询固定 beta 发布中的 `beta.json`。
自定义 feed 和 fallback 必须为 HTTPS；每次重定向也校验来源。
忽略版本持久化为 `ignored_version`。配置保存成功会清空旧的更新结果。

控制请求使用既有 JSON Lines 协议：

- `update-check`：异步检查，立即返回检查中的状态。
- `update-status`：返回状态、当前版本、Manifest、签名状态、进度、暂存路径和配置。
- `update-download`：异步下载，可选 `platform`；只接受本机平台。
- `update-cancel`：取消检查或下载，失败的 `.part` 文件会清理。
- `update-ignore`：`version` 为版本字符串或 null。
- `update-config-set`：`config` 为完整更新配置（缺少的字段用默认值）。

检查和下载期间会拒绝另一个更新任务或配置修改。

## CLI 与安装

```sh
znet-cli --version
znet-cli update check
znet-cli update status
znet-cli update download
sudo znet-cli update apply --yes
sudo znet-cli update apply --yes --force --channel beta --feed-url https://mirror.example/beta.json
```

CLI 无 daemon 时直接检查与下载；Linux apply 会重新检查 Manifest，复用内容相同的
已下载 Linux 包，安装前再次校验。`--force` 跳过忽略版本并强制重新下载，仍禁止降级。
Linux 只从 ustar/gzip 中读取四个固定二进制，拒绝链接、特殊条目、路径穿越和超大解包。
新文件先准备到 `/usr/local/bin/.znet-update-lock`，再 rename；重启或版本/状态健康检查
失败会恢复原文件并重启旧服务。回滚失败时保留该目录供人工恢复。

桌面端必须点击下载，再点击「重启并安装」并确认。Windows 安装版保持特权服务独立运行；
便携版用 PowerShell 等待 UI 退出、备份和覆盖、重启。macOS 验证归档路径和内向链接、
检查代码签名，复制到目标同目录后备份/替换，重启失败则恢复；不可写时才调用 osascript。
新 UI 启动后沿用原有后台服务版本检查和升级入口。

## 发布配置

仓库变量 `ZNET_UPDATER_PUBLIC_KEY`：32 字节 Ed25519 公钥，hex 或 base64。
Secret `ZNET_UPDATER_PRIVATE_KEY`：PKCS#8 PEM，或 32 字节种子的 hex。
配置公钥后必须同时提供匹配私钥，生成脚本会校验密钥匹配；客户端缺签名或验签失败即拒绝。
不配置公钥时使用 HTTPS 来源限制、完整大小和 SHA-256 校验，状态明确标记未验签。

```sh
python3 scripts/generate-update-manifest.py
python3 scripts/generate-update-manifest.py --assets release-assets --version v1.2.3
```

生成脚本要求四端资产均存在且与 SHA256SUMS.txt 一致。stable 发布 `latest.json`，
beta 发布 `beta.json`；CI 同步到版本 Release，并为 beta 维护固定 feed Release。
macOS 更新归档仅包含 `z-net.app`，Windows zip 保持现有便携目录结构。

## 验收边界

自动化覆盖：SemVer、Manifest/平台选择、验签和缺签名策略、HTTPS 重定向/分块/截断/
体积限制/进度、取消与暂存复用、真实 gzip/tar 解包、Linux 重启失败回滚、旧配置默认值、
控制面持久化、CLI 参数与输出、Flutter 横幅/设置交互、脚本生成与本地文件完整性。

实际 Windows 安装器/便携版覆盖安装、macOS 管理员授权与应用重启、Linux systemd 真机
替换，以及真实 GitHub Release 发布需在各目标环境继续验收；本次开发不执行系统安装或发布。
