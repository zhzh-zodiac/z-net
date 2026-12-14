# z-net 在线更新（Online Update）全面开发方案

> 版本：v1.0（2026-12-14）
> 覆盖范围：macOS (arm64, ad-hoc 签名)、Windows (x64, Inno Setup + Portable)、Linux Headless (x86_64, systemd)、GitHub Actions 发布流水线。

---

## 1. 已确认的产品与工程决策

1. **发布源**：默认使用公开仓库 `Alioth-AI/z-net` 的 GitHub Releases（`https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json`），并在 `[update]` 配置中预留 `feed_url` 与 `fallback_urls` 镜像扩展口。
2. **桌面端触发策略**：默认「**自动静默检查 + 横幅/弹窗提示，用户点击后再下载并安装**」；不自动静默重启或打断当前网络会话。
3. **Linux 节点更新模式**：以手动执行 `znet-cli update check` / `znet-cli update apply` 为主，内置备份、原子替换、重启健康检查与失败自动回滚。
4. **macOS 签名现状**：短期内维持 ad-hoc 签名（`codesign --force --deep --sign -`），采用轻量自研 `.tar.gz` 原子替换 `z-net.app` 方案（清理 `com.apple.quarantine` 后重启，再复用现有 `isMacosHelperOutdated` 引导升级 root helper）。

---

## 2. 整体架构与模块划分

将版本解析、Manifest 解析、Ed25519 验签、HTTPS 流式下载与 SHA-256 校验统一沉淀在独立 Rust crate **`crates/znet-updater`** 中，遵守 workspace `unsafe_code = "forbid"`，并复用 workspace 已有依赖（`tokio` / `rustls` / `tokio-rustls` / `rustls-native-certs` / `ring` / `sha2` / `hex` / `base64` / `url` / `serde` / `serde_json`），不引入重型第三方 HTTP 框架。

```text
crates/znet-updater/
├── Cargo.toml
├── build.rs                 # 注入 ZNET_VERSION / ZNET_GIT_SHA / ZNET_UPDATER_PUBLIC_KEY
└── src/
    ├── lib.rs               # 版本信息、SemVer 比较、默认发布源常量、公开 API
    ├── manifest.rs          # latest.json 数据模型、平台 key 映射（macos-arm64 / windows-x64-* / linux-x86_64）
    ├── verify.rs            # Ed25519 (ring) 验签 + SHA-256 流式校验 + 防降级与域名白名单校验
    ├── http.rs              # 基于 rustls + tokio-rustls 的轻量 HTTPS 客户端（支持 301/302/303/307/308 重定向、进度回调、体积上限、超时）
    ├── manager.rs           # 状态机（Idle/Checking/Available/UpToDate/Downloading/Verifying/Ready/Failed）、取消令牌、暂存目录管理
    └── linux_apply.rs       # Linux Headless 原子替换 /usr/local/bin/* + 备份 + systemctl restart + 状态健康检查 + 失败自动回滚
```

各上层模块职责：
- **`znet-daemon`**：
  - `config.rs` 新增 `[update]` 配置段（`enabled`、`channel`、`auto_check`、`check_interval_hours`、`feed_url`、`ignored_version`），兼容旧配置零改动升级。
  - `api.rs` 新增版本字段到 `status` 响应（`version`、`git_sha`、`build_target`），并新增更新控制命令：`update-check`、`update-download`、`update-cancel`、`update-status`、`update-ignore`、`update-config-set`。
  - `main.rs` 支持 `--version` / `-V` 输出当前构建版本。
- **`znet-cli`**：
  - 支持 `--version` / `-V`。
  - 新增 `znet-cli update <check|download|apply|status>` 子命令：
    - `check`：优先通过 daemon 查询（若 daemon 未运行则直接本地调用 `znet-updater` 查询），展示当前版本、最新版本、更新日志与体积。
    - `download`：下载并校验安装包到本地暂存目录。
    - `apply [--yes] [--force] [--channel stable|beta] [--feed-url <url>]`：Linux 下执行「下载/复用暂存包 → 校验 → 备份 → 原子替换 → `systemctl restart znetd` → 健康检查（失败自动回滚）」。
- **`apps/flutter`**（保持零额外第三方包依赖）：
  - 通过 `--dart-define=ZNET_VERSION=...` 注入应用版本（回退 `status['version']`）。
  - `daemon_client.dart` & `mock_daemon_client.dart` 补充更新相关控制面方法。
  - `updater_applier.dart`（新文件）：封装桌面端**本地应用已校验安装包**的逻辑：
    - **Windows 安装版**（检测到同目录存在 `unins000.exe`）：detached 拉起 `setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS`，随后退出 Flutter UI（**保持 `ZNetDaemon` 运行，不中断网络**）。
    - **Windows 便携版**：detached 拉起 PowerShell 辅助脚本，等待当前 `z-net.exe` PID 退出 → 解压覆盖安装目录 → 重新启动 `z-net.exe`。
    - **macOS**：校验下载的 `.tar.gz` 含 `z-net.app/Contents/MacOS/znetd`，解压到暂存目录并清除 `com.apple.quarantine`，detached 拉起 shell 辅助脚本（不可写时经 `osascript ... with administrator privileges` 提权）：等待当前 PID 退出 → 备份旧 `.app` 为 `.bak` → 原子 `mv` 新 `.app` → `open -n` 重启新 App → 清理 `.bak`（失败自动回滚 `.bak`）。
  - `app.dart` + `pages/settings_page.dart`：
    - 启动 5 秒后若 `auto_check == true` 且超过冷却周期则静默调用 `update-check`。
    - 发现新版本且未被忽略时，在主界面顶部展示非侵入式「新版本可用」横幅，并提供「查看详情 / 立即更新」「忽略此版本」。
    - 设置页新增「软件更新」卡片：展示当前版本（App + Daemon）、检查更新按钮、通道切换（`stable` / `beta`）、自定义镜像源 `feed_url`、自动检查开关、下载进度条与「重启并安装」按钮。
    - 新版启动后，复用现有 `DaemonLauncher.isServiceOutdated()` 检测后台特权服务是否需要一键同步升级。

---

## 3. 版本号与 Manifest 规范

### 3.1 版本注入（Single Source of Truth）
- `crates/znet-updater/build.rs`：
  - 优先读环境变量 `ZNET_VERSION`（去掉前导 `v` 规范化为 SemVer，如 `0.0.15`）；
  - 其次尝试 `git describe --tags --exact-match` / `git describe --tags --always`；
  - 最后回退 `CARGO_PKG_VERSION`。
  - 同步导出 `ZNET_BUILD_VERSION`、`ZNET_BUILD_GIT_SHA`、`ZNET_BUILD_TARGET`、`ZNET_UPDATER_PUBLIC_KEY`（可选）。
- 严格 SemVer 解析器（在 `znet-updater/src/lib.rs` 实现，零依赖）：支持 `MAJOR.MINOR.PATCH` 及可选预发布后缀（如 `0.0.15-beta.1`），遵循 SemVer 2.0 排序规则（正式版 > 同版本号预发布版）。

### 3.2 `latest.json`（及 `beta.json`）格式
```json
{
  "schema_version": 1,
  "version": "0.0.15",
  "tag": "v0.0.15",
  "channel": "stable",
  "pub_date": "2026-12-14T13:00:00Z",
  "notes": "Release notes markdown...",
  "platforms": {
    "macos-arm64": {
      "url": "https://github.com/Alioth-AI/z-net/releases/download/v0.0.15/z-net-v0.0.15-macos-arm64.tar.gz",
      "sha256": "<64-char lowercase hex>",
      "size": 12345678
    },
    "windows-x64-installer": {
      "url": "https://github.com/Alioth-AI/z-net/releases/download/v0.0.15/z-net-v0.0.15-windows-x64-setup.exe",
      "sha256": "<64-char lowercase hex>",
      "size": 12345678
    },
    "windows-x64-portable": {
      "url": "https://github.com/Alioth-AI/z-net/releases/download/v0.0.15/z-net-v0.0.15-windows-x64.zip",
      "sha256": "<64-char lowercase hex>",
      "size": 12345678
    },
    "linux-x86_64": {
      "url": "https://github.com/Alioth-AI/z-net/releases/download/v0.0.15/z-net-v0.0.15-linux-x86_64.tar.gz",
      "sha256": "<64-char lowercase hex>",
      "size": 12345678
    }
  }
}
```

### 3.3 安全校验策略
1. **Ed25519 签名校验**：
   - 若编译期注入了 `ZNET_UPDATER_PUBLIC_KEY`（32 字节 hex 或 base64），**强制 fail-closed**：必须成功拉取 `latest.json.sig`（64 字节 raw signature 的 base64/hex）并通过 `ring::signature::ED25519` 验签，否则直接拒绝更新。
   - 若编译期未配置 `ZNET_UPDATER_PUBLIC_KEY`（例如尚未在 GitHub Secrets 配置私钥的首发过渡期），仍允许拉取 `latest.json`（若存在 `.sig` 则提示状态），并**严格校验**：
     - 仅允许 `https://`；
     - 默认源下载资产 URL 必须落在允许域名（`github.com` / `objects.githubusercontent.com` / `release-assets.githubusercontent.com`）或与用户显式配置的 `feed_url` 同源；
     - 下载文件字节大小与 SHA-256 必须与 `latest.json` 声明完全一致；
     - 严格防降级（`remote > current`）。
2. **路径穿越防护**：
   - 下载文件名与解压 tar 条目禁止包含 `..`、绝对路径或恶意符号链接。
   - 暂存文件先写 `.part`，校验 SHA-256 通过后再原子 `rename` 为最终文件。

---

## 4. CI/CD 与打包脚本改造

1. **`scripts/z-net-installer.iss`**：
   - 将 `RestartApplications=yes` 开启（或保持兼容），确保静默更新完成后自动拉起新版 `z-net.exe`。
2. **`scripts/package-macos.sh`**：
   - 增加 `--tar` 参数（或在 `--dmg` 时一并/按参数产出 `z-net-macos-${arch}.tar.gz`，仅打包 `z-net.app`）。
   - 支持读取 `ZNET_VERSION` 传给 `flutter build macos --release --dart-define=ZNET_VERSION=...`。
3. **`scripts/package-windows.ps1`**：
   - 支持读取 `ZNET_VERSION` 传给 `flutter build windows --release --dart-define=ZNET_VERSION=...`。
4. **`scripts/generate-update-manifest.py`**（新增，仅用 Python 标准库 + 可选 `cryptography` / `openssl` 签名）：
   - 在 CI `release` job 中根据 `release-assets/` 下的产物和 `SHA256SUMS.txt` 生成 `latest.json`（正式版）或 `beta.json`（预发布版）。
   - 若环境中存在 `ZNET_UPDATER_PRIVATE_KEY`（PEM / hex），自动生成 `latest.json.sig`。
5. **`.github/workflows/release.yml`**：
   - 三端构建均注入 `ZNET_VERSION=${{ steps.meta.outputs.version }}` 与 `ZNET_UPDATER_PUBLIC_KEY=${{ vars.ZNET_UPDATER_PUBLIC_KEY }}`。
   - `build-macos` 除 `.dmg` 外额外产出并上传 `z-net-${ver}-macos-arm64.tar.gz`。
   - `release` job 调用 `scripts/generate-update-manifest.py`，并将 `latest.json`（及可选 `latest.json.sig`）一并上传到私有仓库与 `Alioth-AI/z-net` 公开仓库。

---

## 5. 测试与验收标准

1. **Rust 单元测试与集成测试**（`cargo test --workspace` 全绿）：
   - SemVer 解析与比较（正式版、预发布版、前导 `v`、非法格式）。
   - Manifest 解析、平台 key 选择（macOS arm64、Windows installer/portable、Linux x86_64）。
   - Ed25519 验签（合法签名通过、篡改字节拒绝、缺失签名 fail-closed）。
   - SHA-256 校验、防降级拒绝、HTTPS 与域名白名单校验、本地 mock HTTP/HTTPS 重定向与进度回调测试。
   - Linux `linux_apply` 备份、原子替换与失败自动回滚测试（使用临时目录与 mock 回调）。
   - `znet-daemon` 配置向后兼容（无 `[update]` 段的旧 `znet.toml` 正常加载）与控制面 API 测试。
   - `znet-cli` 参数解析与渲染测试（`update check/status/download/apply`）。
2. **Flutter 静态检查与测试**（`flutter analyze --no-fatal-infos && flutter test` 全绿）：
   - `UpdateBanner` 显示、点击忽略、下载进度与「重启并安装」交互。
   - 设置页「软件更新」卡片交互（检查更新、通道切换、镜像源配置）。
   - `updater_applier.dart` 平台脚本生成与路径校验单测。
3. **脚本与 CI 校验**：
   - 本地运行 `python3 scripts/generate-update-manifest.py` 验证生成的 `latest.json` 格式正确。
   - 校验 `.github/workflows/release.yml` YAML 语法与所有脚本语法（`bash -n`）。
