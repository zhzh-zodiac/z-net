//! 命令行参数解析。
//!
//! 手写解析而不是引入 `clap`：Wave 1 只有五个子命令，手写的错误信息更贴近
//! z-net 自己的语义（例如「`net join` 必须给 `--ip`」），也少一个依赖。
//!
//! 语法：
//!
//! ```text
//! znet-cli status
//! znet-cli net join --network <name> --ip <vip/cidr> [--peer <uri>]...
//! znet-cli net routes
//! znet-cli scene list
//! znet-cli scene toggle <name> [--on|--off]
//! znet-cli conns
//! znet-cli exit set --name <outbound>
//! znet-cli bench [--rounds <n>]
//! znet-cli help | --help | -h
//! ```
//!
//! `--socket <path>` 可出现在任意位置，覆盖默认控制 socket 路径。

use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use znet_core::{
    DEFAULT_EXIT_DISCOVERY_PORT, DEFAULT_PEER_EXIT_PORT, DEFAULT_REMOTE_CONTROL_PORT,
    DEFAULT_SPEEDTEST_PORT,
};
use znet_daemon::config::{ExitAclConfig, SharedExitConfig};
use znet_daemon::metrics::{BreakdownSort, MetricDimension, ResetTarget, TimeRange};

/// CLI 子命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Update {
        action: String,
        yes: bool,
        force: bool,
        channel: Option<String>,
        feed_url: Option<String>,
        local: Option<crate::update::DesktopUpdate>,
    },
    Sub {
        request: String,
    },
    SubImportFile {
        id: String,
        name: Option<String>,
        file: PathBuf,
    },
    Json(Box<Command>),
    /// 状态总览。
    Status,
    UpgradeStatus,
    PauseTakeover,
    DisableTakeover,
    UpgradePrepare {
        id: String,
        mode: String,
        version: String,
    },
    UpgradeFinish {
        id: String,
        cancel: bool,
    },
    Diagnostics {
        limit: Option<usize>,
        alert_id: Option<String>,
    },
    SetSymHolePunching {
        enabled: bool,
    },
    /// 加入组网。
    NetJoin {
        instance_name: Option<String>,
        network_name: String,
        virtual_ipv4: String,
        peers: Vec<String>,
        enable_exit_node: Option<bool>,
    },
    /// 覆盖网路由清单。
    NetSpeedtest {
        target: String,
        duration_secs: u8,
        streams: u8,
        mode: znet_daemon::speedtest::SpeedtestMode,
    },
    NetRoutes,
    RemoteControlStatus,
    RemoteControlInit {
        peers: znet_daemon::config::RemoteControlConfig,
        port: Option<u16>,
        rotate: bool,
        config: Option<PathBuf>,
    },
    ShareList,
    ShareAdd {
        exit: SharedExitConfig,
    },
    ShareRemove {
        id: String,
    },
    ShareAcl {
        acl: ExitAclConfig,
    },
    ShareDiscover {
        peer: IpAddr,
    },
    /// 场景规则组清单（开关状态 + 目标线路）。
    SceneList,
    SceneGroupList {
        include_rules: bool,
    },
    SceneGroupToggle {
        id: String,
        enabled: Option<bool>,
    },
    SceneGroupSubToggle {
        group_id: String,
        scene_id: String,
        enabled: Option<bool>,
    },
    OutboundList,
    UpsertOutbound {
        file: PathBuf,
    },
    DeleteOutbound {
        name: String,
    },
    UpsertScene {
        file: PathBuf,
    },
    DeleteScene {
        id: String,
    },
    /// 场景开关；`enabled` 为 `None` 表示翻转。
    SceneToggle {
        /// 场景 ID 或展示名（`company-vpn` / `公司内网`）。
        name: String,
        enabled: Option<bool>,
    },
    /// 活跃连接清单（命中场景 / 线路）。
    Conns,
    /// 设置默认出口。
    ExitSet {
        outbound: String,
    },
    /// 控制面往返压测。
    Bench {
        rounds: u32,
    },
    /// 本地校验配置文件（不需要 daemon）。
    Validate {
        config: PathBuf,
    },
    /// 触发 / 查看 URLTest 结果。
    UrlTest {
        group: Option<String>,
    },
    /// 热重载配置文件（读取文件后发给 daemon）。
    Reload {
        config: PathBuf,
    },
    SnapshotExport {
        out: Option<PathBuf>,
    },
    SnapshotImport {
        file: PathBuf,
        replace: bool,
    },
    /// 开关诊断日志。
    LogSet {
        enabled: bool,
    },
    /// 查看/清空诊断日志。
    LogTail {
        limit: Option<usize>,
        clear: bool,
    },
    /// 紧急一键还原网络配置（默认走 daemon，连不上或传 `--local` 时直接本地清理）。
    ResetNetwork {
        local: bool,
    },
    /// 实时流量监控总览（整机 / EasyTier / 共享出口速率与波形）。
    MetricsOverview {
        series_secs: Option<usize>,
    },
    /// 多维流量排行（对端 / 出口 / 域名 / IP / 进程）。
    MetricsBreakdown {
        dim: MetricDimension,
        range: TimeRange,
        origin: Option<String>,
        outbound: Option<String>,
        limit: Option<usize>,
        sort: BreakdownSort,
    },
    /// 历史分桶趋势（1h / 24h / today / 7d / 30d）。
    MetricsHistory {
        scope_type: String,
        scope_key: Option<String>,
        range: TimeRange,
    },
    /// 重置监控统计。
    MetricsReset {
        target: ResetTarget,
        key: Option<String>,
    },
    /// 终端实时刷新监控看板（适合 SSH 无 GUI 服务器）。
    MetricsTop {
        interval_secs: u64,
        dim: MetricDimension,
        limit: usize,
    },
    /// 帮助。
    Help,
}

/// 解析结果：子命令 + 可选的 socket 覆盖。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub command: Command,
    pub socket: Option<PathBuf>,
}

/// 参数错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError {
    pub message: String,
    /// 调用方是否只是要帮助（不打错误前缀）。
    pub wants_help: bool,
}

impl UsageError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            wants_help: false,
        }
    }

    fn help() -> Self {
        Self {
            message: String::new(),
            wants_help: true,
        }
    }
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wants_help {
            return f.write_str(USAGE);
        }
        write!(f, "{}\n\n{}", self.message, USAGE)
    }
}

impl std::error::Error for UsageError {}

/// 帮助文本。
pub const USAGE: &str = "\
znet-cli - z-net 控制与压测工具

用法:
  znet-cli sub list | add <id> <url> [--name <name>] [--ua <ua>] [--policy auto|direct|proxy:<name>] [--no-refresh] [--no-regions]
  znet-cli sub import <id> (--file <path> | --text <content>) [--name <name>]
  znet-cli sub refresh [id] | select <id> [--region <code>] [--auto | --node <node>] | rm <id>
  znet-cli --version | -V               查看构建版本
  znet-cli update <check|status|download|apply> [--yes] [--force]
                 [--channel stable|beta] [--feed-url HTTPS_URL]
  znet-cli update <check|download> --local --platform <平台> --client-version <版本>
                 [--channel stable|beta] [--sha256 <已确认的安装包摘要>] [--json]
                                        在线检查、下载和 Linux 回滚更新
  znet-cli status                       查看守护进程状态
  znet-cli disable-takeover             持久关闭自动接管并暂停
  znet-cli pause-takeover               临时暂停系统接管，保留启动时的接管偏好
  znet-cli diagnostics [--limit N] [--alert-id ID]  查看预警详情
  znet-cli net join --network <名称> --ip <虚拟IP/CIDR> [--peer <uri>]...
                      [--enable-exit-node | --no-enable-exit-node]
                                        加入组网（生效需重启实例）
  znet-cli net routes                   列出覆盖网路由
  znet-cli net speedtest <vip|hostname> [--duration <1-15>] [--streams <1-8>]
                        [--mode both|upload|download|ping] [--json]
                                        测量组网节点延迟与吞吐（默认 3 秒、4 流、both）
  znet-cli net sym-hole-punching <on|off> 设置对称 NAT 打洞
  znet-cli scene-group list [--with-rules]
  znet-cli scene-group toggle <组ID或名称> [--on|--off]
  znet-cli scene-group sub-toggle <组ID> <子场景ID> [--on|--off]
  znet-cli scene list                   列出场景规则组与开关状态
  znet-cli scene upsert --file <JSON>   新增或更新场景
  znet-cli scene delete <ID>            删除场景
  znet-cli outbound list                列出脱敏线路
  znet-cli outbound upsert --file <JSON> 新增或更新线路
  znet-cli outbound delete <名称>       删除线路
  znet-cli scene toggle <名称> [--on|--off]
                                        一键开关场景（缺省为翻转）
  znet-cli conns                        查看活跃连接与命中场景/线路
  znet-cli reset-network [--local]      一键还原系统网络配置（关闭接管/EasyTier 并清理路由与 DNS）
  znet-cli exit set --name <线路名>      设置默认出口
  znet-cli remote-control init --allow <IP/CIDR>... [--port <端口>]
            [--max-sharing <IP/CIDR>...] [--rotate] [--config <离线配置路径>]
  znet-cli remote-control status         查看本机远程管理状态（不显示密钥）
  znet-cli share list                   查看本机共享出口与全局 ACL
  znet-cli share add --id <id> --name <名称> --outbound <线路> --port <端口>
                     [--peer <IP>]... [--disabled]
  znet-cli share remove --id <id>        删除共享出口
  znet-cli share acl [--allow-any | --no-allow-any]
                     [--allow-loopback | --no-allow-loopback]
                     [--peer <IP/CIDR>]... [--username <用户名> --password <密码>]
                                        替换全局 ACL（默认仅允许本机回环）
  znet-cli share discover --peer <VIP>   探测对端共享出口
  znet-cli metrics [overview] [--secs <秒>]
                                        查看实时流量监控总览与波形
  znet-cli metrics breakdown [--dim peer|outbound|scene|domain|root_domain|ip|process]
                             [--range session|today|7d|30d] [--origin local|shared] [--outbound <name>]
                             [--sort total|speed|up|down|conns] [--limit <N>]
                                        查看多维流量排行榜
  znet-cli metrics history [--scope total|outbound|scene|peer] [--key <键>]
                           [--range 1h|24h|today|7d|30d]
                                        查看历史分桶流量趋势
  znet-cli metrics top [--interval <秒>] [--dim peer|outbound|domain|root_domain|ip] [--limit <N>]
                                        终端实时刷新监控看板（按 Ctrl-C 退出）
  znet-cli metrics reset <all|history|closed_conns|outbound_counter> [--key <名称>]
                                        重置监控统计数据
  znet-cli bench [--rounds <次数>]       控制面往返压测（默认 10 次）
  znet-cli validate --config <路径>      本地校验 znet.toml（不需要 daemon）
  znet-cli urltest [--name <组名>]       触发并查看 URLTest 测速结果
  znet-cli reload --config <路径>        热重载配置（校验后发给 daemon）
  znet-cli snapshot export [--out <文件>] 导出脱敏配置快照
  znet-cli snapshot import --file <文件> [--replace]
                                        导入并热更新配置快照
  znet-cli help                         显示本帮助

全局选项:
  --json           输出 JSON 响应
  --socket <路径>   覆盖控制 socket（默认取 ZNET_SOCKET、系统服务 socket 或临时目录）
";

/// 解析 `std::env::args()`（跳过程序名）。
pub fn parse_env() -> Result<Parsed, UsageError> {
    parse_args(std::env::args_os().skip(1))
}

/// 解析参数序列（不含程序名）。
pub fn parse_args<I, S>(args: I) -> Result<Parsed, UsageError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.into().to_string_lossy().into_owned())
        .collect();

    if args.is_empty() {
        return Err(UsageError::help());
    }

    let mut socket = None;
    let mut json = false;
    let mut positional: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => {
                json = true;
                index += 1;
            }
            "--socket" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| UsageError::new("--socket requires a path"))?;
                socket = Some(PathBuf::from(value));
                index += 2;
            }
            "--help" | "-h" | "help" => {
                return Ok(Parsed {
                    command: Command::Help,
                    socket,
                })
            }
            other => {
                positional.push(other.to_owned());
                index += 1;
            }
        }
    }

    let mut command = parse_command(&positional)?;
    if json {
        command = Command::Json(Box::new(command));
    }
    Ok(Parsed { command, socket })
}

fn parse_command(positional: &[String]) -> Result<Command, UsageError> {
    let Some(head) = positional.first() else {
        return Err(UsageError::help());
    };

    match head.as_str() {
        "update" => parse_update(&positional[1..]),
        "sub" => parse_sub(&positional[1..]),
        "disable-takeover" if positional.len() == 1 => Ok(Command::DisableTakeover),
        "pause-takeover" if positional.len() == 1 => Ok(Command::PauseTakeover),
        "upgrade-status" if positional.len() == 1 => Ok(Command::UpgradeStatus),
        "upgrade-prepare" if positional.len() == 4 => Ok(Command::UpgradePrepare {
            id: positional[1].clone(),
            mode: positional[2].clone(),
            version: positional[3].clone(),
        }),
        "upgrade-finish" | "upgrade-cancel" if positional.len() == 2 => {
            Ok(Command::UpgradeFinish {
                id: positional[1].clone(),
                cancel: head == "upgrade-cancel",
            })
        }
        "status" => {
            ensure_only(positional, 1, "status takes no arguments")?;
            Ok(Command::Status)
        }
        "diagnostics" => {
            let mut limit = None;
            let mut alert_id = None;
            let mut options = positional[1..].chunks(2);
            for option in &mut options {
                match option {
                    [flag, value] if flag == "--limit" && limit.is_none() => {
                        limit = Some(
                            value
                                .parse()
                                .map_err(|_| UsageError::new("invalid diagnostics limit"))?,
                        );
                    }
                    [flag, value]
                        if flag == "--alert-id" && alert_id.is_none() && !value.is_empty() =>
                    {
                        alert_id = Some(value.clone());
                    }
                    _ => {
                        return Err(UsageError::new(
                            "expected diagnostics [--limit N] [--alert-id ID]",
                        ))
                    }
                }
            }
            Ok(Command::Diagnostics { limit, alert_id })
        }
        "net" => parse_net(&positional[1..]),
        "scene-group" => parse_scene_group(&positional[1..]),
        "scene" => parse_scene(&positional[1..]),
        "outbound" => parse_outbound(&positional[1..]),
        "conns" => {
            ensure_only(positional, 1, "conns takes no arguments")?;
            Ok(Command::Conns)
        }
        "reset-network" => match positional.get(1).map(String::as_str) {
            None => Ok(Command::ResetNetwork { local: false }),
            Some("--local") => {
                ensure_only(
                    positional,
                    2,
                    "reset-network --local takes no extra arguments",
                )?;
                Ok(Command::ResetNetwork { local: true })
            }
            Some(other) => Err(UsageError::new(format!(
                "unknown reset-network option: {other} (use --local)"
            ))),
        },
        "log" => match positional.get(1).map(String::as_str) {
            Some("on") => {
                ensure_only(positional, 2, "log on takes no extra arguments")?;
                Ok(Command::LogSet { enabled: true })
            }
            Some("off") => {
                ensure_only(positional, 2, "log off takes no extra arguments")?;
                Ok(Command::LogSet { enabled: false })
            }
            Some("clear") => {
                ensure_only(positional, 2, "log clear takes no extra arguments")?;
                Ok(Command::LogTail {
                    limit: Some(1),
                    clear: true,
                })
            }
            Some("tail") | None => {
                let rest = if positional.len() > 2 {
                    &positional[2..]
                } else {
                    &[]
                };
                let flags = Flags::parse(rest, &["--lines"])?;
                let limit =
                    match flags.single("--lines")? {
                        Some(raw) => Some(raw.parse::<usize>().map_err(|_| {
                            UsageError::new(format!("invalid --lines value: {raw}"))
                        })?),
                        None => None,
                    };
                Ok(Command::LogTail {
                    limit,
                    clear: false,
                })
            }
            Some(other) => Err(UsageError::new(format!(
                "unknown log subcommand: {other} (use on|off|tail|clear)"
            ))),
        },
        "remote-control" => parse_remote_control(&positional[1..]),
        "share" => parse_share(&positional[1..]),
        "metrics" => parse_metrics(&positional[1..]),
        "exit" => parse_exit(&positional[1..]),
        "bench" => parse_bench(&positional[1..]),
        "validate" => {
            let flags = Flags::parse(&positional[1..], &["--config"])?;
            let config = flags
                .single("--config")?
                .ok_or_else(|| UsageError::new("validate requires --config <路径>"))?;
            Ok(Command::Validate {
                config: PathBuf::from(config),
            })
        }
        "urltest" => {
            let flags = Flags::parse(&positional[1..], &["--name"])?;
            Ok(Command::UrlTest {
                group: flags.single("--name")?,
            })
        }
        "reload" => {
            let flags = Flags::parse(&positional[1..], &["--config"])?;
            let config = flags
                .single("--config")?
                .ok_or_else(|| UsageError::new("reload requires --config <路径>"))?;
            Ok(Command::Reload {
                config: PathBuf::from(config),
            })
        }
        "snapshot" => match positional.get(1).map(String::as_str) {
            Some("export") => {
                let flags = Flags::parse(&positional[2..], &["--out"])?;
                Ok(Command::SnapshotExport {
                    out: flags.single("--out")?.map(PathBuf::from),
                })
            }
            Some("import") => {
                let replace = positional[2..]
                    .iter()
                    .filter(|s| s.as_str() == "--replace")
                    .count();
                if replace > 1 {
                    return Err(UsageError::new("--replace may only be given once"));
                }
                let rest: Vec<_> = positional[2..]
                    .iter()
                    .filter(|s| s.as_str() != "--replace")
                    .cloned()
                    .collect();
                let flags = Flags::parse(&rest, &["--file"])?;
                let file = flags
                    .single("--file")?
                    .ok_or_else(|| UsageError::new("snapshot import requires --file <路径>"))?;
                Ok(Command::SnapshotImport {
                    file: PathBuf::from(file),
                    replace: replace == 1,
                })
            }
            _ => Err(UsageError::new("snapshot requires export or import")),
        },
        other => Err(UsageError::new(format!("unknown command {other:?}"))),
    }
}

fn parse_net(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("join") => {
            let flags = Flags::parse_with_switches(
                &rest[1..],
                &["--name", "--network", "--ip", "--peer"],
                &["--enable-exit-node", "--no-enable-exit-node"],
            )?;
            let instance_name = flags.single("--name")?;
            let network_name = flags
                .single("--network")?
                .ok_or_else(|| UsageError::new("net join requires --network <名称>"))?;
            let virtual_ipv4 = flags
                .single("--ip")?
                .ok_or_else(|| UsageError::new("net join requires --ip <虚拟IP/CIDR>"))?;
            Ok(Command::NetJoin {
                instance_name,
                network_name,
                virtual_ipv4,
                peers: flags.multi("--peer"),
                enable_exit_node: flags.toggle("--enable-exit-node", "--no-enable-exit-node")?,
            })
        }
        Some("sym-hole-punching") => match rest.get(1).map(String::as_str) {
            Some(mode @ ("on" | "off")) if rest.len() == 2 => Ok(Command::SetSymHolePunching {
                enabled: mode == "on",
            }),
            _ => Err(UsageError::new("net sym-hole-punching requires on or off")),
        },
        Some("speedtest") => {
            use znet_daemon::speedtest::{SpeedtestMode, SpeedtestOptions};

            let target = rest.get(1)
                .filter(|target| !target.trim().is_empty() && !target.starts_with('-'))
                .ok_or_else(|| UsageError::new("net speedtest requires <vip|hostname>"))?;
            let flags = Flags::parse(&rest[2..], &["--duration", "--streams", "--mode"])?;
            let defaults = SpeedtestOptions::default();
            let bounded = |flag, default, max| {
                flags.single(flag)?.map_or(Ok(default), |value| {
                    value.parse::<u8>().ok().filter(|n| (1..=max).contains(n))
                        .ok_or_else(|| UsageError::new(format!("{flag} requires a value in 1..={max}")))
                })
            };
            let mode = match flags.single("--mode")?.as_deref() {
                None | Some("both") => SpeedtestMode::Both,
                Some("upload") => SpeedtestMode::Upload,
                Some("download") => SpeedtestMode::Download,
                Some("ping") => SpeedtestMode::Ping,
                _ => return Err(UsageError::new("--mode requires both, upload, download or ping")),
            };
            Ok(Command::NetSpeedtest {
                target: target.clone(),
                duration_secs: bounded("--duration", defaults.duration_secs, 15)?,
                streams: bounded("--streams", defaults.streams, 8)?,
                mode,
            })
        }
        Some("routes") => {
            ensure_only(rest, 1, "net routes takes no arguments")?;
            Ok(Command::NetRoutes)
        }
        Some(other) => Err(UsageError::new(format!(
            "unknown net subcommand {other:?} (expected join / routes / speedtest / sym-hole-punching)"
        ))),
        None => Err(UsageError::new(
            "net requires a subcommand (join / routes / speedtest / sym-hole-punching)",
        )),
    }
}

fn parse_remote_control(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("status") => {
            ensure_only(rest, 1, "remote-control status takes no arguments")?;
            return Ok(Command::RemoteControlStatus);
        }
        Some("init") => {}
        _ => return Err(UsageError::new("remote-control requires init or status")),
    }
    let flags = Flags::parse_with_lists(
        &rest[1..],
        &["--port", "--config"],
        &["--rotate"],
        &["--allow", "--max-sharing"],
    )?;
    let mut peers = znet_daemon::config::RemoteControlConfig::default();
    for (flag, nets) in [
        ("--allow", &mut peers.allowed_peers),
        ("--max-sharing", &mut peers.max_sharing_peers),
    ] {
        for value in flags.multi(flag) {
            let net = if let Ok(ip) = value.parse::<IpAddr>() {
                ip.into()
            } else {
                value
                    .parse()
                    .map_err(|_| UsageError::new(format!("{flag} requires IP or CIDR")))?
            };
            nets.push(net);
        }
    }
    if peers.allowed_peers.is_empty() || peers.allowed_peers.iter().any(|n| n.prefix_len() == 0) {
        return Err(UsageError::new(
            "--allow requires explicit peers and forbids /0",
        ));
    }
    let port = flags
        .single("--port")?
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|p| {
                    !matches!(
                        *p,
                        0 | DEFAULT_EXIT_DISCOVERY_PORT
                            | DEFAULT_PEER_EXIT_PORT
                            | DEFAULT_SPEEDTEST_PORT
                    )
                })
                .ok_or_else(|| UsageError::new("--port requires a valid, non-reserved port"))
        })
        .transpose()?;
    Ok(Command::RemoteControlInit {
        peers,
        port,
        rotate: flags.single("--rotate")?.is_some(),
        config: flags.single("--config")?.map(PathBuf::from),
    })
}

fn parse_share(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("list") => {
            ensure_only(rest, 1, "share list takes no arguments")?;
            Ok(Command::ShareList)
        }
        Some("add") => {
            let flags = Flags::parse_with_switches(
                &rest[1..],
                &["--id", "--name", "--outbound", "--port", "--peer"],
                &["--disabled"],
            )?;
            let id = flags.required("--id")?;
            let name = flags.required("--name")?;
            let outbound = flags.required("--outbound")?;
            let port = flags
                .required("--port")?
                .parse::<u16>()
                .ok()
                .filter(|port| {
                    !matches!(
                        *port,
                        0 | DEFAULT_REMOTE_CONTROL_PORT
                            | DEFAULT_EXIT_DISCOVERY_PORT
                            | DEFAULT_PEER_EXIT_PORT
                            | DEFAULT_SPEEDTEST_PORT
                    )
                })
                .ok_or_else(|| UsageError::new("--port requires a valid, non-reserved port"))?;
            let allowed_peers = flags
                .multi("--peer")
                .iter()
                .map(|peer| parse_peer(peer))
                .collect::<Result<_, _>>()?;
            Ok(Command::ShareAdd {
                exit: SharedExitConfig {
                    id,
                    name,
                    outbound,
                    port,
                    allowed_peers,
                    enabled: flags.single("--disabled")?.is_none(),
                },
            })
        }
        Some("remove") => {
            let flags = Flags::parse(&rest[1..], &["--id"])?;
            Ok(Command::ShareRemove {
                id: flags.required("--id")?,
            })
        }
        Some("acl") => {
            let flags = Flags::parse_with_switches(
                &rest[1..],
                &["--peer", "--username", "--password"],
                &[
                    "--allow-any",
                    "--no-allow-any",
                    "--allow-loopback",
                    "--no-allow-loopback",
                ],
            )?;
            let acl = ExitAclConfig {
                allow_any: flags
                    .toggle("--allow-any", "--no-allow-any")?
                    .unwrap_or(false),
                allow_loopback: flags
                    .toggle("--allow-loopback", "--no-allow-loopback")?
                    .unwrap_or(true),
                peers: flags.multi("--peer"),
                username: flags.single("--username")?,
                password: flags.single("--password")?,
            };
            acl.validate()
                .map_err(|error| UsageError::new(error.to_string()))?;
            Ok(Command::ShareAcl { acl })
        }
        Some("discover") => {
            let flags = Flags::parse(&rest[1..], &["--peer"])?;
            Ok(Command::ShareDiscover {
                peer: parse_peer(&flags.required("--peer")?)?,
            })
        }
        _ => Err(UsageError::new(
            "share requires list, add, remove, acl or discover",
        )),
    }
}

fn parse_peer(peer: &str) -> Result<IpAddr, UsageError> {
    peer.parse()
        .map_err(|_| UsageError::new(format!("invalid --peer IP address {peer:?}")))
}

fn parse_scene_group(args: &[String]) -> Result<Command, UsageError> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => Ok(Command::SceneGroupList {
            include_rules: false,
        }),
        ["list", "--with-rules"] => Ok(Command::SceneGroupList {
            include_rules: true,
        }),
        ["toggle", id, tail @ ..] if !id.starts_with("--") => Ok(Command::SceneGroupToggle {
            id: (*id).into(),
            enabled: scene_group_switch(tail)?,
        }),
        ["sub-toggle", group_id, scene_id, tail @ ..]
            if !group_id.starts_with("--") && !scene_id.starts_with("--") =>
        {
            Ok(Command::SceneGroupSubToggle {
                group_id: (*group_id).into(),
                scene_id: (*scene_id).into(),
                enabled: scene_group_switch(tail)?,
            })
        }
        _ => Err(UsageError::new(
            "expected scene-group list, toggle <group>, or sub-toggle <group> <scene>",
        )),
    }
}

fn scene_group_switch(args: &[&str]) -> Result<Option<bool>, UsageError> {
    match args {
        [] => Ok(None),
        ["--on"] => Ok(Some(true)),
        ["--off"] => Ok(Some(false)),
        _ => Err(UsageError::new("expected at most one of --on and --off")),
    }
}

fn parse_scene(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("list") => {
            ensure_only(rest, 1, "scene list takes no arguments")?;
            Ok(Command::SceneList)
        }
        Some("upsert") => {
            let flags = Flags::parse(&rest[1..], &["--file"])?;
            let file = flags
                .single("--file")?
                .ok_or_else(|| UsageError::new("scene upsert requires --file <JSON>"))?;
            Ok(Command::UpsertScene {
                file: PathBuf::from(file),
            })
        }
        Some("delete") => {
            if rest.len() != 2 {
                return Err(UsageError::new("scene delete requires one ID"));
            }
            Ok(Command::DeleteScene {
                id: rest[1].clone(),
            })
        }
        Some("toggle") => {
            let mut name: Option<String> = None;
            let mut enabled: Option<bool> = None;
            let mut index = 1;
            while index < rest.len() {
                match rest[index].as_str() {
                    "--on" | "--off" => {
                        if enabled.is_some() {
                            return Err(UsageError::new(
                                "scene toggle accepts at most one of --on / --off",
                            ));
                        }
                        enabled = Some(rest[index] == "--on");
                        index += 1;
                    }
                    other if other.starts_with("--") => {
                        return Err(UsageError::new(format!(
                            "unknown option {other:?} (allowed: --on / --off)"
                        )));
                    }
                    other => {
                        if name.is_some() {
                            return Err(UsageError::new(
                                "scene toggle takes exactly one scene name",
                            ));
                        }
                        name = Some(other.to_owned());
                        index += 1;
                    }
                }
            }
            let name = name.ok_or_else(|| {
                UsageError::new("scene toggle requires a scene name (ID 或展示名)")
            })?;
            Ok(Command::SceneToggle { name, enabled })
        }
        Some(other) => Err(UsageError::new(format!(
            "unknown scene subcommand {other:?} (expected list / toggle)"
        ))),
        None => Err(UsageError::new(
            "scene requires a subcommand (list / toggle)",
        )),
    }
}

fn parse_outbound(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("list") => {
            ensure_only(rest, 1, "outbound list takes no arguments")?;
            Ok(Command::OutboundList)
        }
        Some("upsert") => {
            let flags = Flags::parse(&rest[1..], &["--file"])?;
            let file = flags
                .single("--file")?
                .ok_or_else(|| UsageError::new("outbound upsert requires --file <JSON>"))?;
            Ok(Command::UpsertOutbound {
                file: PathBuf::from(file),
            })
        }
        Some("delete") => {
            if rest.len() != 2 {
                return Err(UsageError::new("outbound delete requires one name"));
            }
            Ok(Command::DeleteOutbound {
                name: rest[1].clone(),
            })
        }
        _ => Err(UsageError::new("outbound requires list, upsert or delete")),
    }
}

fn parse_metrics_dim(raw: &str) -> Result<MetricDimension, UsageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "outbound" => Ok(MetricDimension::Outbound),
        "scene" => Ok(MetricDimension::Scene),
        "domain" => Ok(MetricDimension::Domain),
        "root_domain" | "root-domain" => Ok(MetricDimension::RootDomain),
        "ip" => Ok(MetricDimension::Ip),
        "process" => Ok(MetricDimension::Process),
        "peer" => Ok(MetricDimension::Peer),
        other => Err(UsageError::new(format!(
            "invalid --dim {other:?} (use peer|outbound|scene|domain|root_domain|ip|process)"
        ))),
    }
}

fn parse_metrics_range(raw: &str) -> Result<TimeRange, UsageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "session" => Ok(TimeRange::Session),
        "today" => Ok(TimeRange::Today),
        "7d" => Ok(TimeRange::Days7),
        "30d" => Ok(TimeRange::Days30),
        "1h" => Ok(TimeRange::Hour1),
        "24h" => Ok(TimeRange::Hours24),
        other => Err(UsageError::new(format!(
            "invalid --range {other:?} (use session|1h|24h|today|7d|30d)"
        ))),
    }
}

fn parse_metrics_sort(raw: &str) -> Result<BreakdownSort, UsageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "total" => Ok(BreakdownSort::Total),
        "speed" => Ok(BreakdownSort::Speed),
        "up" => Ok(BreakdownSort::Up),
        "down" => Ok(BreakdownSort::Down),
        "conns" => Ok(BreakdownSort::Conns),
        other => Err(UsageError::new(format!(
            "invalid --sort {other:?} (use total|speed|up|down|conns)"
        ))),
    }
}

fn parse_metrics(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        None => Ok(Command::MetricsOverview { series_secs: None }),
        Some("overview") => {
            let flags = Flags::parse(&rest[1..], &["--secs"])?;
            let series_secs = match flags.single("--secs")? {
                Some(raw) => Some(
                    raw.parse::<usize>()
                        .map_err(|_| UsageError::new(format!("invalid --secs value: {raw}")))?,
                ),
                None => None,
            };
            Ok(Command::MetricsOverview { series_secs })
        }
        Some("breakdown") => {
            let flags = Flags::parse(
                &rest[1..],
                &[
                    "--dim",
                    "--range",
                    "--origin",
                    "--outbound",
                    "--sort",
                    "--limit",
                ],
            )?;
            let dim = match flags.single("--dim")? {
                Some(raw) => parse_metrics_dim(&raw)?,
                None => MetricDimension::Peer,
            };
            let range = match flags.single("--range")? {
                Some(raw) => parse_metrics_range(&raw)?,
                None => TimeRange::Session,
            };
            let origin = flags.single("--origin")?;
            let outbound = flags.single("--outbound")?;
            let sort = match flags.single("--sort")? {
                Some(raw) => parse_metrics_sort(&raw)?,
                None => BreakdownSort::Total,
            };
            let limit = match flags.single("--limit")? {
                Some(raw) => Some(
                    raw.parse::<usize>()
                        .map_err(|_| UsageError::new(format!("invalid --limit value: {raw}")))?,
                ),
                None => None,
            };
            Ok(Command::MetricsBreakdown {
                dim,
                range,
                origin,
                outbound,
                limit,
                sort,
            })
        }
        Some("history") => {
            let flags = Flags::parse(&rest[1..], &["--scope", "--key", "--range"])?;
            let scope_type = flags
                .single("--scope")?
                .unwrap_or_else(|| "total".to_owned());
            let scope_key = flags.single("--key")?;
            let range = match flags.single("--range")? {
                Some(raw) => parse_metrics_range(&raw)?,
                None => TimeRange::Hours24,
            };
            Ok(Command::MetricsHistory {
                scope_type,
                scope_key,
                range,
            })
        }
        Some("top") => {
            let flags = Flags::parse(&rest[1..], &["--interval", "--dim", "--limit"])?;
            let interval_secs = match flags.single("--interval")? {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| UsageError::new(format!("invalid --interval value: {raw}")))?
                    .max(1),
                None => 1,
            };
            let dim = match flags.single("--dim")? {
                Some(raw) => parse_metrics_dim(&raw)?,
                None => MetricDimension::Peer,
            };
            let limit = match flags.single("--limit")? {
                Some(raw) => raw
                    .parse::<usize>()
                    .map_err(|_| UsageError::new(format!("invalid --limit value: {raw}")))?
                    .clamp(1, 50),
                None => 10,
            };
            Ok(Command::MetricsTop {
                interval_secs,
                dim,
                limit,
            })
        }
        Some("reset") => {
            let target_raw = rest.get(1).ok_or_else(|| {
                UsageError::new(
                    "metrics reset requires <all|history|closed_conns|outbound_counter>",
                )
            })?;
            let target = match target_raw.trim().to_ascii_lowercase().as_str() {
                "all" => ResetTarget::All,
                "history" => ResetTarget::History,
                "closed_conns" | "closed-conns" => ResetTarget::ClosedConns,
                "outbound_counter" | "outbound-counter" => ResetTarget::OutboundCounter,
                other => {
                    return Err(UsageError::new(format!(
                        "invalid reset target {other:?} (use all|history|closed_conns|outbound_counter)"
                    )))
                }
            };
            let flags = Flags::parse(&rest[2..], &["--key"])?;
            let key = flags.single("--key")?;
            if target == ResetTarget::OutboundCounter && key.is_none() {
                return Err(UsageError::new(
                    "metrics reset outbound_counter requires --key <线路名>",
                ));
            }
            Ok(Command::MetricsReset { target, key })
        }
        Some(other) => Err(UsageError::new(format!(
            "unknown metrics subcommand {other:?} (use overview|breakdown|history|top|reset)"
        ))),
    }
}

fn parse_exit(rest: &[String]) -> Result<Command, UsageError> {
    match rest.first().map(String::as_str) {
        Some("set") => {
            let flags = Flags::parse(&rest[1..], &["--name"])?;
            let outbound = flags
                .single("--name")?
                .ok_or_else(|| UsageError::new("exit set requires --name <线路名>"))?;
            Ok(Command::ExitSet { outbound })
        }
        Some(other) => Err(UsageError::new(format!(
            "unknown exit subcommand {other:?} (expected set)"
        ))),
        None => Err(UsageError::new("exit requires a subcommand (set)")),
    }
}

fn parse_bench(rest: &[String]) -> Result<Command, UsageError> {
    let flags = Flags::parse(rest, &["--rounds"])?;
    let rounds = match flags.single("--rounds")? {
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| UsageError::new(format!("bad --rounds value {value:?}")))?,
        None => znet_daemon::api::DEFAULT_BENCH_ROUNDS,
    };
    if rounds == 0 {
        return Err(UsageError::new("--rounds must be greater than 0"));
    }
    if rounds > 10_000 {
        return Err(UsageError::new("--rounds is capped at 10000"));
    }
    Ok(Command::Bench { rounds })
}

fn ensure_only(positional: &[String], expected: usize, message: &str) -> Result<(), UsageError> {
    if positional.len() > expected {
        return Err(UsageError::new(message));
    }
    Ok(())
}

/// 简单的 `--flag value` 收集器。
struct Flags {
    values: Vec<(String, String)>,
}

impl Flags {
    fn parse(args: &[String], allowed: &[&str]) -> Result<Self, UsageError> {
        Self::parse_with_switches(args, allowed, &[])
    }

    fn parse_with_switches(
        args: &[String],
        allowed: &[&str],
        switches: &[&str],
    ) -> Result<Self, UsageError> {
        Self::parse_with_lists(args, allowed, switches, &[])
    }

    fn parse_with_lists(
        args: &[String],
        allowed: &[&str],
        switches: &[&str],
        lists: &[&str],
    ) -> Result<Self, UsageError> {
        let mut values = Vec::new();
        let mut index = 0;
        while index < args.len() {
            let flag = args[index].as_str();
            if switches.contains(&flag) {
                values.push((flag.to_owned(), String::new()));
                index += 1;
                continue;
            }
            if !allowed.contains(&flag) && !lists.contains(&flag) {
                return Err(UsageError::new(format!(
                    "unknown option {flag:?} (allowed: {allowed:?})"
                )));
            }
            let value = args
                .get(index + 1)
                .ok_or_else(|| UsageError::new(format!("{flag} requires a value")))?;
            if value.starts_with("--") {
                return Err(UsageError::new(format!("{flag} requires a value")));
            }
            values.push((flag.to_owned(), value.clone()));
            index += 2;
            if lists.contains(&flag) {
                while let Some(next) = args.get(index).filter(|s| !s.starts_with("--")) {
                    values.push((flag.to_owned(), next.clone()));
                    index += 1;
                }
            }
        }
        Ok(Self { values })
    }

    fn required(&self, flag: &str) -> Result<String, UsageError> {
        self.single(flag)?
            .ok_or_else(|| UsageError::new(format!("{flag} is required")))
    }

    fn toggle(&self, on: &str, off: &str) -> Result<Option<bool>, UsageError> {
        match (self.single(on)?.is_some(), self.single(off)?.is_some()) {
            (true, true) => Err(UsageError::new(format!(
                "{on} and {off} cannot be combined"
            ))),
            (true, false) => Ok(Some(true)),
            (false, true) => Ok(Some(false)),
            (false, false) => Ok(None),
        }
    }

    fn single(&self, flag: &str) -> Result<Option<String>, UsageError> {
        let mut matched = self
            .values
            .iter()
            .filter(|(name, _)| name == flag)
            .map(|(_, value)| value.clone());
        let first = matched.next();
        if matched.next().is_some() {
            return Err(UsageError::new(format!("{flag} may only be given once")));
        }
        Ok(first)
    }

    fn multi(&self, flag: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(name, _)| name == flag)
            .map(|(_, value)| value.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_net_speedtest_defaults_and_options() {
        use znet_daemon::speedtest::SpeedtestMode;

        assert_eq!(
            parse(&["net", "speedtest", "peer"]).unwrap().command,
            Command::NetSpeedtest {
                target: "peer".into(),
                duration_secs: 3,
                streams: 4,
                mode: SpeedtestMode::Both,
            },
        );
        for (mode, expected) in [
            ("both", SpeedtestMode::Both),
            ("upload", SpeedtestMode::Upload),
            ("download", SpeedtestMode::Download),
            ("ping", SpeedtestMode::Ping),
        ] {
            assert_eq!(
                parse(&[
                    "net",
                    "speedtest",
                    "10.0.0.2",
                    "--duration",
                    "15",
                    "--streams",
                    "1",
                    "--mode",
                    mode,
                    "--json"
                ])
                .unwrap()
                .command,
                Command::Json(Box::new(Command::NetSpeedtest {
                    target: "10.0.0.2".into(),
                    duration_secs: 15,
                    streams: 1,
                    mode: expected,
                })),
            );
        }
        assert!(parse(&["net", "speedtest"]).is_err());
        for (flag, value) in [
            ("--duration", "0"),
            ("--duration", "16"),
            ("--streams", "0"),
            ("--streams", "9"),
            ("--mode", "invalid"),
        ] {
            assert!(parse(&["net", "speedtest", "peer", flag, value]).is_err());
        }
    }

    fn parse(args: &[&str]) -> Result<Parsed, UsageError> {
        parse_args(args.iter().copied())
    }

    #[test]
    fn remote_control_arguments() {
        let parsed = parse(&[
            "remote-control",
            "init",
            "--allow",
            "10.0.0.1",
            "::1",
            "--allow",
            "10.2.0.0/16",
            "--max-sharing",
            "192.168.0.0/16",
            "--port",
            "10798",
            "--rotate",
            "--config",
            "local.toml",
        ])
        .unwrap();
        let Command::RemoteControlInit {
            peers,
            port,
            rotate,
            config,
        } = parsed.command
        else {
            panic!()
        };
        assert_eq!(port, Some(DEFAULT_REMOTE_CONTROL_PORT));
        assert!(rotate);
        assert_eq!(config, Some("local.toml".into()));
        assert_eq!(
            peers
                .allowed_peers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.0.0.1/32", "::1/128", "10.2.0.0/16"]
        );
        assert_eq!(peers.max_sharing_peers[0].to_string(), "192.168.0.0/16");
        assert_eq!(
            parse(&["remote-control", "status"]).unwrap().command,
            Command::RemoteControlStatus
        );
        for args in [
            "init",
            "init --allow bad",
            "init --allow ::/0",
            "init --allow 10.0.0.1 --max-sharing bad",
            "init --allow ::1 --port 10799",
            "init --allow ::1 --port 0",
            "init --allow ::1 --rotate --rotate",
            "status --rotate",
        ] {
            assert!(
                parse_args(std::iter::once("remote-control").chain(args.split_whitespace()))
                    .is_err(),
                "{args}"
            );
        }
    }

    #[test]
    fn shared_exit_port_rejects_reserved_ports() {
        let check = |port: &str| {
            parse(&[
                "share",
                "add",
                "--id",
                "office",
                "--name",
                "Office",
                "--outbound",
                "direct",
                "--port",
                port,
            ])
        };
        assert!(check(&DEFAULT_REMOTE_CONTROL_PORT.to_string()).is_err());
        assert!(check(&DEFAULT_SPEEDTEST_PORT.to_string()).is_err());
        assert!(check("10802").is_ok());
    }

    #[test]
    fn parses_outbound_and_scene_mutations() {
        assert_eq!(
            parse(&["outbound", "list"]).unwrap().command,
            Command::OutboundList
        );
        assert_eq!(
            parse(&["outbound", "upsert", "--file", "line.json"])
                .unwrap()
                .command,
            Command::UpsertOutbound {
                file: PathBuf::from("line.json")
            }
        );
        assert_eq!(
            parse(&["outbound", "delete", "proxy"]).unwrap().command,
            Command::DeleteOutbound {
                name: "proxy".into()
            }
        );
        assert_eq!(
            parse(&["scene", "upsert", "--file", "scene.json"])
                .unwrap()
                .command,
            Command::UpsertScene {
                file: PathBuf::from("scene.json")
            }
        );
        assert_eq!(
            parse(&["scene", "delete", "work"]).unwrap().command,
            Command::DeleteScene { id: "work".into() }
        );
        assert!(parse(&["outbound", "upsert"]).is_err());
        assert!(parse(&["scene", "delete"]).is_err());
    }

    #[test]
    fn snapshot_commands_parse_and_reject_missing_file() {
        assert_eq!(
            parse(&["snapshot", "export", "--out", "/tmp/snap.json"])
                .unwrap()
                .command,
            Command::SnapshotExport {
                out: Some(PathBuf::from("/tmp/snap.json"))
            }
        );
        assert_eq!(
            parse(&[
                "snapshot",
                "import",
                "--replace",
                "--file",
                "/tmp/snap.json"
            ])
            .unwrap()
            .command,
            Command::SnapshotImport {
                file: PathBuf::from("/tmp/snap.json"),
                replace: true
            }
        );
        assert!(parse(&["snapshot", "import"]).is_err());
    }

    #[test]
    fn parses_scene_list_toggle_and_conns() {
        assert_eq!(
            parse(&["scene", "list"]).unwrap().command,
            Command::SceneList
        );
        assert_eq!(
            parse(&["scene", "toggle", "公司内网"]).unwrap().command,
            Command::SceneToggle {
                name: "公司内网".into(),
                enabled: None,
            }
        );
        assert_eq!(
            parse(&["scene", "toggle", "company-vpn", "--off"])
                .unwrap()
                .command,
            Command::SceneToggle {
                name: "company-vpn".into(),
                enabled: Some(false),
            }
        );
        assert_eq!(
            parse(&["scene", "toggle", "ai-direct", "--on"])
                .unwrap()
                .command,
            Command::SceneToggle {
                name: "ai-direct".into(),
                enabled: Some(true),
            }
        );
        assert_eq!(parse(&["conns"]).unwrap().command, Command::Conns);
    }

    #[test]
    fn rejects_bad_scene_commands() {
        assert!(parse(&["scene"]).is_err());
        assert!(parse(&["scene", "nope"]).is_err());
        assert!(parse(&["scene", "toggle"]).is_err());
        assert!(parse(&["scene", "toggle", "a", "b"]).is_err());
        assert!(parse(&["scene", "toggle", "a", "--on", "--off"]).is_err());
        assert!(parse(&["scene", "toggle", "a", "--bogus"]).is_err());
        assert!(parse(&["scene", "list", "extra"]).is_err());
        assert!(parse(&["conns", "extra"]).is_err());
    }

    #[test]
    fn parses_status() {
        assert_eq!(
            parse(&["status"]).unwrap(),
            Parsed {
                command: Command::Status,
                socket: None
            }
        );
    }

    #[test]
    fn parses_net_join_with_peers() {
        let parsed = parse(&[
            "net",
            "join",
            "--network",
            "rea-home",
            "--ip",
            "10.144.0.3/24",
            "--peer",
            "tcp://router.lan:11010",
            "--peer",
            "udp://10.0.0.9:11010",
        ])
        .unwrap();
        assert_eq!(
            parsed.command,
            Command::NetJoin {
                instance_name: None,
                network_name: "rea-home".into(),
                virtual_ipv4: "10.144.0.3/24".into(),
                enable_exit_node: None,
                peers: vec![
                    "tcp://router.lan:11010".into(),
                    "udp://10.0.0.9:11010".into()
                ],
            }
        );
    }

    #[test]
    fn parses_exit_node_switches() {
        let base = ["net", "join", "--network", "mesh", "--ip", "10.144.0.3/24"];
        for (flag, expected) in [
            ("--enable-exit-node", true),
            ("--no-enable-exit-node", false),
        ] {
            let mut args = base.to_vec();
            args.push(flag);
            assert!(matches!(parse(&args).unwrap().command,
                Command::NetJoin { enable_exit_node: Some(value), .. } if value == expected
            ));
        }
        let mut args = base.to_vec();
        args.extend(["--enable-exit-node", "--no-enable-exit-node"]);
        assert!(parse(&args)
            .unwrap_err()
            .to_string()
            .contains("cannot be combined"));
    }

    #[test]
    fn rejects_invalid_sharing_arguments() {
        for (args, message) in [
            (&["share", "list", "extra"][..], "takes no arguments"),
            (
                &["share", "add", "--id", "office"][..],
                "--name is required",
            ),
            (
                &[
                    "share",
                    "add",
                    "--id",
                    "office",
                    "--name",
                    "Office",
                    "--outbound",
                    "direct",
                    "--port",
                    "70000",
                ][..],
                "--port requires a valid",
            ),
            (&["share", "remove"][..], "--id is required"),
            (
                &["share", "acl", "--username", "user"][..],
                "requires both username and password",
            ),
            (
                &["share", "acl", "--password", "secret"][..],
                "requires both username and password",
            ),
            (
                &["share", "acl", "--allow-any", "--no-allow-any"][..],
                "cannot be combined",
            ),
            (
                &["share", "discover", "--peer", "wrong"][..],
                "invalid --peer IP address",
            ),
        ] {
            let error = parse(args).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn parses_net_routes_and_exit_set() {
        assert_eq!(
            parse(&["net", "routes"]).unwrap().command,
            Command::NetRoutes
        );
        assert_eq!(
            parse(&["exit", "set", "--name", "atrust"]).unwrap().command,
            Command::ExitSet {
                outbound: "atrust".into()
            }
        );
    }

    #[test]
    fn parses_bench_with_default_and_explicit_rounds() {
        assert_eq!(
            parse(&["bench"]).unwrap().command,
            Command::Bench {
                rounds: znet_daemon::api::DEFAULT_BENCH_ROUNDS
            }
        );
        assert_eq!(
            parse(&["bench", "--rounds", "25"]).unwrap().command,
            Command::Bench { rounds: 25 }
        );
    }

    #[test]
    fn socket_flag_can_appear_anywhere() {
        let a = parse(&["--socket", "/tmp/a.sock", "status"]).unwrap();
        let b = parse(&["status", "--socket", "/tmp/a.sock"]).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.socket, Some(PathBuf::from("/tmp/a.sock")));
    }

    #[test]
    fn help_requests() {
        // 无参数：用法错误但带 `wants_help`（入口据此打印 usage 并正常退出）。
        let empty = parse(&[]).unwrap_err();
        assert!(empty.wants_help);

        for args in [vec!["help"], vec!["--help"], vec!["-h"]] {
            let parsed = parse(&args).unwrap();
            assert_eq!(parsed.command, Command::Help);
        }
    }

    #[test]
    fn rejects_bad_input() {
        let cases: Vec<Vec<&str>> = vec![
            vec!["nope"],
            vec!["status", "extra"],
            vec!["net"],
            vec!["net", "nope"],
            vec!["net", "join"],
            vec!["net", "join", "--network", "n"],
            vec!["net", "join", "--ip", "10.0.0.1/24"],
            vec!["net", "join", "--network"],
            vec!["exit"],
            vec!["exit", "set"],
            vec!["exit", "set", "--name"],
            vec!["exit", "set", "--name", "--socket"],
            vec!["bench", "--rounds", "0"],
            vec!["bench", "--rounds", "abc"],
            vec!["bench", "--rounds", "99999"],
            vec!["bench", "--nope", "1"],
            vec!["--socket"],
        ];
        for args in cases {
            assert!(parse(&args).is_err(), "should reject {args:?}");
        }
    }

    #[test]
    fn duplicate_single_flag_is_rejected() {
        let err = parse(&[
            "net",
            "join",
            "--network",
            "a",
            "--network",
            "b",
            "--ip",
            "10.0.0.1/24",
        ])
        .unwrap_err();
        assert!(err.message.contains("only be given once"), "{err}");
    }

    #[test]
    fn usage_error_renders_usage() {
        let err = parse(&["nope"]).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("unknown command"));
        assert!(text.contains("znet-cli status"));

        let help = UsageError::help().to_string();
        assert!(help.starts_with("znet-cli"), "{help}");
    }
}

fn parse_sub(rest: &[String]) -> Result<Command, UsageError> {
    use serde_json::json;
    let action = rest.first().map(String::as_str).unwrap_or("");
    let id = || {
        rest.get(1)
            .filter(|v| !v.starts_with("--"))
            .cloned()
            .ok_or_else(|| UsageError::new("sub requires an ID"))
    };
    let req = match action {
        "list" => {
            ensure_only(rest, 1, "sub list takes no arguments")?;
            json!({"cmd":"subscription-list"})
        }
        "rm" => {
            ensure_only(rest, 2, "sub rm requires one ID")?;
            json!({"cmd":"subscription-delete", "id":id()?})
        }
        "refresh" => {
            if rest.len() > 2 {
                return Err(UsageError::new("sub refresh accepts one optional ID"));
            }
            json!({"cmd":"subscription-refresh","id":rest.get(1)})
        }
        "add" => {
            let id = id()?;
            let url = rest
                .get(2)
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| UsageError::new("sub add requires a URL"))?;
            let mut refresh = true;
            let mut regions = true;
            let mut options = Vec::new();
            for value in &rest[3..] {
                match value.as_str() {
                    "--no-refresh" if refresh => refresh = false,
                    "--no-regions" if regions => regions = false,
                    _ => options.push(value.clone()),
                }
            }
            let flags = Flags::parse(&options, &["--name", "--ua", "--policy"])?;
            let policy = flags.single("--policy")?.unwrap_or_else(|| "auto".into());
            if policy != "auto"
                && policy != "direct"
                && !policy.strip_prefix("proxy:").is_some_and(|n| !n.is_empty())
            {
                return Err(UsageError::new(
                    "policy must be auto, direct or proxy:<name>",
                ));
            }
            let mut sub = json!({"id":id,"url":url,"name":flags.single("--name")?.unwrap_or(id.clone()),"fetch_policy":policy,"region_groups":regions});
            if let Some(ua) = flags.single("--ua")? {
                sub["user_agent"] = json!(ua);
            }
            json!({"cmd":"subscription-upsert","subscription":sub,"refresh":refresh})
        }
        "import" => {
            let id = id()?;
            let flags = Flags::parse(&rest[2..], &["--name", "--file", "--text"])?;
            let name = flags.single("--name")?;
            match (flags.single("--file")?, flags.single("--text")?) {
                (Some(file), None) => {
                    return Ok(Command::SubImportFile {
                        id,
                        name,
                        file: file.into(),
                    })
                }
                (None, Some(content)) => {
                    json!({"cmd":"subscription-import-text","id":id,"name":name,"content":content})
                }
                _ => {
                    return Err(UsageError::new(
                        "sub import requires exactly one of --file or --text",
                    ))
                }
            }
        }
        "select" => {
            let id = id()?;
            let auto = rest[2..].iter().filter(|s| s.as_str() == "--auto").count();
            let options = rest[2..]
                .iter()
                .filter(|s| s.as_str() != "--auto")
                .cloned()
                .collect::<Vec<_>>();
            let flags = Flags::parse(&options, &["--region", "--node"])?;
            let node = flags.single("--node")?;
            if auto > 1 || (auto > 0 && node.is_some()) {
                return Err(UsageError::new("choose --auto or --node"));
            }
            json!({"cmd":"subscription-select","id":id,"region":flags.single("--region")?,"mode":if node.is_some() {"manual-select"} else {"auto-urltest"},"node":node})
        }
        _ => {
            return Err(UsageError::new(
                "sub requires list / add / import / refresh / select / rm",
            ))
        }
    };
    Ok(Command::Sub {
        request: req.to_string(),
    })
}

#[cfg(test)]
mod subscription_args_tests {
    use super::*;
    #[test]
    fn parses_subscription_commands_and_rejects_conflicts() {
        for args in [
            vec!["sub", "list", "--json"],
            vec![
                "sub",
                "add",
                "demo",
                "https://example.com",
                "--policy",
                "proxy:exit",
                "--no-refresh",
                "--no-regions",
            ],
            vec!["sub", "import", "demo", "--file", "x"],
            vec!["sub", "refresh"],
            vec!["sub", "refresh", "demo"],
            vec!["sub", "select", "demo", "--region", "hk", "--node", "node"],
            vec!["sub", "rm", "demo"],
        ] {
            assert!(parse_args(args).is_ok());
        }
        for args in [
            vec!["sub", "select", "demo", "--auto", "--node", "x"],
            vec!["sub", "import", "demo", "--file", "x", "--text", "y"],
            vec!["sub", "add", "demo", "https://x", "--policy", "bad"],
        ] {
            assert!(parse_args(args).is_err());
        }
    }
}

fn parse_update(args: &[String]) -> Result<Command, UsageError> {
    let action=args.first().filter(|a| ["check","status","download","apply"].contains(&a.as_str())).ok_or_else(|| UsageError::new("update <check|status|download|apply> [--yes] [--force] [--channel stable|beta] [--feed-url HTTPS_URL]"))?.clone();
    let mut yes = false;
    let mut force = false;
    let mut channel = None;
    let mut feed_url = None;
    let mut local = false;
    let mut platform = None;
    let mut current = None;
    let mut digest = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" if action == "apply" && !yes => yes = true,
            "--force" if action == "apply" && !force => force = true,
            "--local" if !local && matches!(action.as_str(), "check" | "download") => local = true,
            "--platform" | "--client-version" | "--sha256" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| UsageError::new("missing local update option"))?
                    .clone();
                match args[i].as_str() {
                    "--platform"
                        if platform.is_none()
                            && matches!(
                                value.as_str(),
                                "macos-arm64" | "windows-x64-installer" | "windows-x64-portable"
                            ) =>
                    {
                        platform = Some(value)
                    }
                    "--client-version"
                        if current.is_none() && value.parse::<znet_updater::Version>().is_ok() =>
                    {
                        current = Some(value)
                    }
                    "--sha256"
                        if action == "download"
                            && digest.is_none()
                            && znet_updater::manifest::valid_digest(&value) =>
                    {
                        digest = Some(value)
                    }
                    _ => return Err(UsageError::new("invalid or duplicate local update option")),
                }
                i += 1;
            }
            "--channel" | "--feed-url" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| UsageError::new("missing update option value"))?
                    .clone();
                if args[i] == "--channel" {
                    if channel.is_some() || !["stable", "beta"].contains(&value.as_str()) {
                        return Err(UsageError::new("invalid update channel"));
                    }
                    channel = Some(value);
                } else {
                    if feed_url.is_some() {
                        return Err(UsageError::new("duplicate feed URL"));
                    }
                    let c = znet_updater::UpdateConfig {
                        feed_url: value.clone(),
                        ..Default::default()
                    };
                    c.validate().map_err(UsageError::new)?;
                    feed_url = Some(value);
                }
                i += 1;
            }
            _ => return Err(UsageError::new("invalid update option")),
        }
        i += 1;
    }
    let local = match (local,platform,current,digest) {
        (false,None,None,None) => None,
        (true,Some(platform),Some(current),digest) if feed_url.is_none() => Some(crate::update::DesktopUpdate{platform,current,digest}),
        _ => return Err(UsageError::new("local check/download requires --local --platform and --client-version without --feed-url")),
    };
    Ok(Command::Update {
        local,
        action,
        yes,
        force,
        channel,
        feed_url,
    })
}
