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
```

桌面端暂时只提供稳定版更新，设置中保留自动检查开关。手动和自动检查都读取稳定版清单和对应的 `.sig` 文件。
即使旧配置选过 Beta 或设置了 Beta 备用地址，后台也只检查稳定版。读取状态不会改写配置文件。
在桌面端保存设置后，通道恢复为稳定版，检查间隔和已忽略版本保持不变。
桌面应用与后台服务可以分别升级。旧服务仍使用旧仓库或 Beta 时，客户端会暂停检查并提示先升级后台服务。远端只报告有效通道，无法确认稳定版时也会提示升级远端服务。

| 通道 | 内置检查地址 |
| --- | --- |
| stable | `https://github.com/zhzh-zodiac/z-net/releases/latest/download/latest.json` |
| beta（仅限命令行显式指定） | `https://github.com/zhzh-zodiac/z-net/releases/download/beta/beta.json` |

加载旧配置时，`feed_url` 和 `fallback_urls` 中的原官方地址会自动映射到源仓库的对应地址。
保存 `znet.toml` 时省略默认地址。历史配置显式指定的 Beta 和备用地址按旧版可识别的形式写回，便于回退后台版本。当前实际使用的地址以本机 `update-status` 返回值为准。
后台只接受官方清单地址，下载和重定向仍会检查 HTTPS 来源。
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

在线更新保留主控台的系统接管开关。已安装的后台服务独立运行，更新客户端时只查询状态，等待正在进行的网络还原结束。若还原失败，停止安装。由客户端启动的子进程会先收到 `pause-takeover`，确认路由和 DNS 已还原后再退出，重启时读取原有的 `daemon.auto_takeover`。

单独升级后台服务时保留已有服务配置。首次安装仍导入用户配置，从客户端子进程切换到系统服务时仍可迁移较新的用户配置。

## 发布配置

仓库变量 `ZNET_UPDATER_PUBLIC_KEY`：32 字节 Ed25519 公钥，hex 或 base64。
Secret `ZNET_UPDATER_PRIVATE_KEY`：PKCS#8 PEM，或 32 字节种子的 hex。
发布流程要求公私钥匹配。客户端缺少内置公钥、清单缺签名或验签失败时均拒绝更新。

```sh
python3 scripts/generate-update-manifest.py
python3 scripts/generate-update-manifest.py --assets release-assets --version v1.2.3
```

生成脚本要求四端资产均存在且与 SHA256SUMS.txt 一致。安装包链接默认指向 `zhzh-zodiac/z-net` 的版本标签。
stable 发布 `latest.json`，beta 发布 `beta.json`。CI 为 beta 维护固定的 `beta` 标签。
配置 `PUBLIC_RELEASE_PAT` 后，CI 还会同步发布到旧仓库，供尚未升级的客户端检查更新。
macOS 更新归档仅包含 `z-net.app`，Windows zip 保持现有便携目录结构。

## 验收边界

自动化覆盖：SemVer、Manifest/平台选择、验签和缺签名策略、HTTPS 重定向/分块/截断/
体积限制/进度、取消与暂存复用、真实 gzip/tar 解包、Linux 重启失败回滚、旧配置默认值、
控制面持久化、CLI 参数与输出、Flutter 横幅/设置交互、脚本生成与本地文件完整性。

实际 Windows 安装器/便携版覆盖安装、macOS 管理员授权与应用重启、Linux systemd 真机
替换，以及真实 GitHub Release 发布需在各目标环境继续验收；本次开发不执行系统安装或发布。
