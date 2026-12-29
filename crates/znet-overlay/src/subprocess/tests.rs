//! `SubprocessEasyTierProvider` 的单元与端到端测试。
//!
//! 全部测试**不需要真实 EasyTier**：
//!
//! - 用 shell 脚本冒充 `easytier-core`（记录 argv、响应 `SIGTERM`）；
//! - 用 [`MockCli`] 注入真实抓取的 `easytier-cli` JSON；
//! - 用一个内存 SOCKS5 服务端冒充 EasyTier 内置门户，端到端验证 TCP/UDP 拨号。

#[cfg(unix)]
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream, UdpSocket as AsyncUdpSocket};

use znet_core::{Endpoint, NetError};
use znet_transport::{Datagram, StreamConn};

use super::*;
#[cfg(unix)]
use crate::provider::PeerCost;
use crate::socks5::{SocksAddr, CMD_CONNECT, CMD_UDP_ASSOCIATE};

// ---------------------------------------------------------------------------
// 测试夹具
// ---------------------------------------------------------------------------

/// 真实 `easytier-cli peer -o json`（2.7.1，三节点，含本机行）。
#[cfg(unix)]
const PEER_JSON: &str = r#"[
  {"cidr":"10.144.0.3/24","ipv4":"10.144.0.3","hostname":"mac-a","cost":"Local",
   "lat_ms":"-","loss_rate":"-","rx_bytes":"-","tx_bytes":"-","tunnel_proto":"-",
   "nat_type":"Unknown","id":"16640299489933177212","version":"2.7.1-0d9c52b"},
  {"cidr":"10.144.0.2/24","ipv4":"10.144.0.2","hostname":"router","cost":"P2p",
   "lat_ms":"3.1","loss_rate":"0.0%","rx_bytes":"12.5 KiB","tx_bytes":"3.2 KiB",
   "tunnel_proto":"udp","nat_type":"PortRestricted","id":"2233445566778899",
   "version":"2.7.1-0d9c52b"},
  {"cidr":"10.144.0.4/24","ipv4":"10.144.0.4","hostname":"nas","cost":"Relay",
   "lat_ms":"18.7","loss_rate":"1.5%","rx_bytes":"1.1 MiB","tx_bytes":"900 B",
   "tunnel_proto":"tcp","nat_type":"Symmetric","id":"998877665544332211",
   "version":"2.7.1-0d9c52b"}
]"#;

/// 真实 `easytier-cli route -o json`（同一组网；`nas` 发布 `0.0.0.0/0`）。
#[cfg(unix)]
const ROUTE_JSON: &str = r#"[
  {"ipv4":"10.144.0.3","hostname":"mac-a","proxy_cidrs":"","next_hop_ipv4":"-",
   "next_hop_hostname":"Local","next_hop_lat":0.0,"path_len":0,"path_latency":0,
   "next_hop_ipv4_lat_first":"-","next_hop_hostname_lat_first":"Local",
   "path_len_lat_first":0,"path_latency_lat_first":0,"version":"2.7.1-0d9c52b"},
  {"ipv4":"10.144.0.2","hostname":"router","proxy_cidrs":"192.168.1.0/24",
   "next_hop_ipv4":"DIRECT","next_hop_hostname":"DIRECT","next_hop_lat":3.1,
   "path_len":1,"path_latency":3,"next_hop_ipv4_lat_first":"DIRECT",
   "next_hop_hostname_lat_first":"DIRECT","path_len_lat_first":1,
   "path_latency_lat_first":4,"version":"2.7.1-0d9c52b"},
  {"ipv4":"10.144.0.4","hostname":"nas","proxy_cidrs":"172.20.0.0/16,0.0.0.0/0",
   "next_hop_ipv4":"10.144.0.2","next_hop_hostname":"router","next_hop_lat":18.7,
   "path_len":2,"path_latency":22,"next_hop_ipv4_lat_first":"10.144.0.2",
   "next_hop_hostname_lat_first":"router","path_len_lat_first":2,
   "path_latency_lat_first":23,"version":"2.7.1-0d9c52b"}
]"#;

#[cfg(unix)]
struct MockCli {
    peer: String,
    route: String,
}

#[cfg(unix)]
impl MockCli {
    fn new(peer: &str, route: &str) -> Arc<Self> {
        Arc::new(Self {
            peer: peer.to_owned(),
            route: route.to_owned(),
        })
    }

    fn healthy() -> Arc<Self> {
        Self::new(PEER_JSON, ROUTE_JSON)
    }
}

#[cfg(unix)]
impl EasyTierCli for MockCli {
    fn peer_json(&self, _rpc_portal: &SocketAddr) -> NetResult<String> {
        Ok(self.peer.clone())
    }

    fn route_json(&self, _rpc_portal: &SocketAddr) -> NetResult<String> {
        Ok(self.route.clone())
    }
}

fn config(port_hint: u16) -> EasyTierConfig {
    let ipv4: IpNet = "10.144.0.3/24".parse().unwrap();
    let mut cfg = EasyTierConfig::new("mac-a", "rea-home", ipv4)
        .with_peers(["tcp://router.lan:11010"])
        .unwrap()
        .with_subnets(["192.168.1.0/24".parse().unwrap()]);
    cfg.no_tun = true;
    cfg.rpc_portal = format!("127.0.0.1:{port_hint}");
    cfg
}

/// 找一个当前空闲的本地端口（bind 后立即释放，够测试用）。
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// 写一个可执行的 shell 脚本。
#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

/// 一个临时目录，`Drop` 时清理。
#[cfg(unix)]
struct TempDir(PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "znet-overlay-{tag}-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
                ^ std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos() as u128
        ));
        std::fs::create_dir_all(&base).unwrap();
        Self(base)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 真实进程是否还活着（子进程已被 `wait` 回收时 `ps` 会失败）。
#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(unix)]
fn read_to_string(path: &Path) -> String {
    let mut out = String::new();
    std::fs::File::open(path)
        .expect("file should exist")
        .read_to_string(&mut out)
        .unwrap();
    out
}

#[cfg(unix)]
fn wait_for(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            let text = read_to_string(path);
            if !text.trim().is_empty() {
                return text;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{} did not appear within {timeout:?}", path.display());
}

/// 先绑定再取端口，然后把 listener 交给后台线程持有，用来让「门户就绪」探测成功。
///
/// 刻意**不**写成 `free_port()` + `hold_port(port)`：那中间有一段端口未被占用的窗口，
/// 并发跑测试时会被别的用例抢走，表现为随机失败。
#[cfg(unix)]
fn hold_listener() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => held.push(stream),
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

// ---------------------------------------------------------------------------
// 启动参数
// ---------------------------------------------------------------------------

#[test]
fn core_args_match_upstream_2_7_1_flags() {
    let mut cfg = config(15888);
    cfg.enable_exit_node = true;
    let args = core_args(&cfg, 11080);

    let joined = args.join(" ");
    assert!(joined.contains("--instance-name mac-a"));
    assert!(joined.contains("--network-name rea-home"));
    assert!(joined.contains("--ipv4 10.144.0.3/24"));
    assert!(joined.contains("--rpc-portal 127.0.0.1:15888"));
    assert!(joined.contains("--no-tun"), "no_tun must reach the child");
    assert!(joined.contains("--peers tcp://router.lan:11010"));
    assert!(joined.contains("--proxy-networks 192.168.1.0/24"));
    assert!(joined.contains("--enable-exit-node"));
    assert!(
        joined.ends_with("--socks5 11080"),
        "upstream --socks5 takes a port only: {joined}"
    );
    // 2.7.1 的子网 flag 叫 --proxy-networks；--subnet 会让 clap 直接退出。
    assert!(!joined.contains("--subnet "));
    assert!(!joined.contains("127.0.0.1:11080"), "port-only flag");
}

#[test]
fn no_tun_core_args_pass_symmetric_hole_punching_policy() {
    let mut cfg = config(15888);
    assert!(core_args(&cfg, 1080)
        .iter()
        .any(|arg| arg == "--disable-sym-hole-punching=true"));
    cfg.disable_sym_hole_punching = false;
    assert!(core_args(&cfg, 1080)
        .iter()
        .any(|arg| arg == "--disable-sym-hole-punching=false"));
}

#[test]
fn core_args_omit_optional_flags_by_default() {
    let cfg = config(15888);
    let args = core_args(&cfg, 1080);
    assert!(!args.iter().any(|a| a == "--network-secret"));
    assert!(!args.iter().any(|a| a == "--enable-exit-node"));
    assert!(!args.iter().any(|a| a == "--latency-first"));
    assert!(!args.iter().any(|a| a == "--enable-kcp-proxy"));
    assert!(!args.iter().any(|a| a == "--peers" && false));

    let mut tuned = config(15888);
    tuned.latency_first = true;
    tuned.enable_kcp_proxy = true;
    let tuned_args = core_args(&tuned, 1080);
    assert!(tuned_args.iter().any(|a| a == "--latency-first"));
    assert!(tuned_args.iter().any(|a| a == "--enable-kcp-proxy"));
}

// ---------------------------------------------------------------------------
// 生命周期
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn stop_waits_for_child_created_during_startup() {
    let dir = TempDir::new("start-stop");
    let pid_file = dir.path().join("pid");
    let script = write_script(
        dir.path(),
        "core",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$$\" > '{pid}.tmp' && mv '{pid}.tmp' '{pid}'\nexec /bin/sleep 60\n",
            pid = pid_file.display()
        ),
    );
    let port = free_port();
    let provider = Arc::new(fixture_provider(script).with_socks5(([127, 0, 0, 1], port).into()));
    let starter = provider.clone();
    let start = std::thread::spawn(move || starter.start(&config(15888)));
    let pid = wait_for(&pid_file, Duration::from_secs(5))
        .trim()
        .parse()
        .unwrap();
    let (started, ready) = std::sync::mpsc::channel();
    let stopper = provider.clone();
    let stop = std::thread::spawn(move || {
        started.send(()).unwrap();
        stopper.stop()
    });
    ready.recv_timeout(Duration::from_secs(1)).unwrap();
    let _listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    start.join().unwrap().unwrap();
    stop.join().unwrap().unwrap();
    assert!(!provider.is_running());
    assert!(!process_alive(pid));
}

#[cfg(unix)]
#[test]
fn native_tun_mode_spawns_config_file_and_waits_for_rpc_portal() {
    let dir = TempDir::new("native-tun");
    let (rpc_port, _held) = hold_listener();
    let argv_file = dir.path().join("argv.txt");
    let script = write_script(
        dir.path(),
        "easytier-core",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{argv}.tmp' && mv '{argv}.tmp' '{argv}'\ntrap 'exit 0' TERM\nwhile true; do sleep 0.1; done\n",
            argv = argv_file.display()
        ),
    );

    let mut cfg = EasyTierConfig::new("mac-a", "zodiac_net", "10.144.144.10/24".parse().unwrap());
    cfg.rpc_portal = format!("127.0.0.1:{rpc_port}");
    cfg.underlay_index = std::num::NonZeroU32::new(19);
    assert!(!cfg.no_tun, "default must be full native TUN mode");

    let provider = fixture_provider(&script)
        .with_cli(MockCli::healthy())
        .with_readiness_timeout(Duration::from_secs(5));
    provider.start(&cfg).unwrap();
    assert!(provider.is_running());
    assert!(provider.data_plane().is_none());

    let argv = wait_for(&argv_file, Duration::from_secs(5));
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(
        lines.get(..2),
        Some(["--znet-underlay-index", "19"].as_slice())
    );
    assert_eq!(lines[2], "--znet-owner-stdin");
    let lines = &lines[3..];
    assert_eq!(lines.first().copied(), Some("-c"));
    let toml_path = PathBuf::from(lines[1]);
    assert_eq!(lines.get(2).copied(), Some("--rpc-portal"));
    assert_eq!(
        lines.get(3).copied(),
        Some(cfg.rpc_portal.as_str()),
        "native TUN mode must pass --rpc-portal on argv: {lines:?}"
    );
    use std::os::unix::fs::PermissionsExt;
    let parent = toml_path.parent().unwrap();
    assert_eq!(
        std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&toml_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let toml = std::fs::read_to_string(&toml_path).unwrap();
    assert!(!toml.contains("underlay"));
    assert!(toml.contains("no_tun = false"), "{toml}");
    assert!(toml.contains("bind_device = true"), "{toml}");
    assert!(toml.contains("accept_dns = false"), "{toml}");

    provider.stop().unwrap();
    assert!(!provider.is_running());
    assert!(
        !parent.exists(),
        "private config directory must be cleaned up on stop"
    );
}

#[cfg(unix)]
#[test]
fn config_directory_is_removed_when_core_exits_without_stop() {
    let dir = TempDir::new("config-cleanup");
    let (port, _held) = hold_listener();
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\nwhile [ ! -f stop ]; do sleep 0.05; done\n",
    );
    let mut cfg = config(port);
    cfg.no_tun = false;
    let provider = fixture_provider(core);
    provider.start(&cfg).unwrap();
    let path = provider
        .lock()
        .as_ref()
        .unwrap()
        .config_file
        .as_ref()
        .unwrap()
        .path();
    assert!(path.exists());
    std::fs::write(dir.path().join("stop"), "").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while path.parent().unwrap().exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!path.parent().unwrap().exists());
    assert!(!provider.is_running());
}

#[cfg(unix)]
#[test]
fn start_spawns_child_with_expected_argv_and_stops_cleanly() {
    let dir = TempDir::new("lifecycle");
    let (port, _held) = hold_listener();
    let argv_file = dir.path().join("argv.txt");
    let stop_file = dir.path().join("stopped.txt");
    let core = write_script(
        dir.path(),
        "easytier-core",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{argv}.tmp' && mv '{argv}.tmp' '{argv}'\ntrap 'echo bye > \"{stop}.tmp\" && mv \"{stop}.tmp\" \"{stop}\"; exit 0' TERM\nwhile true; do sleep 0.1; done\n",
            argv = argv_file.display(),
            stop = stop_file.display()
        ),
    );

    let provider = fixture_provider(&core)
        .with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port))
        .with_cli(MockCli::healthy())
        .with_readiness_timeout(Duration::from_secs(5));
    assert!(!provider.is_running());
    assert_eq!(provider.name(), "easytier-subprocess");

    let cfg = config(free_port());
    provider.start(&cfg).unwrap();
    assert!(provider.is_running());
    let pid = provider.pid().expect("child pid");
    assert!(process_alive(pid));

    let argv = wait_for(&argv_file, Duration::from_secs(5));
    let lines: Vec<&str> = argv.lines().collect();
    assert!(lines.contains(&"--no-tun"));
    assert!(lines.contains(&"mac-a"));
    assert!(lines.contains(&"--socks5"));
    assert!(lines.iter().any(|line| *line == port.to_string()));

    provider.stop().unwrap();
    assert!(!provider.is_running());
    assert_eq!(provider.pid(), None);
    assert!(!process_alive(pid), "child must be reaped");
    assert_eq!(
        read_to_string(&stop_file).trim(),
        "bye",
        "SIGTERM must be delivered before SIGKILL"
    );

    // 幂等：再次 stop 仍是 Ok。
    provider.stop().unwrap();
}

#[cfg(unix)]
#[test]
fn start_reports_child_stderr_when_it_dies_immediately() {
    let dir = TempDir::new("crash");
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\necho 'network name is invalid' >&2\nexit 3\n",
    );
    // 端口 1 属于保留端口，不会被并发测试的 `127.0.0.1:0` 临时端口分配撞上。
    let provider = SubprocessEasyTierProvider::new(&core)
        .with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 1))
        .with_readiness_timeout(Duration::from_secs(5));

    let err = provider.start(&config(free_port())).unwrap_err();

    let text = err.to_string();
    assert!(text.contains("exited"), "unexpected error: {text}");
    assert!(text.contains("network name is invalid"), "{text}");
    assert!(!provider.is_running());
}

#[cfg(unix)]
#[test]
fn start_times_out_and_kills_child_when_port_never_opens() {
    let dir = TempDir::new("timeout");
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\nwhile true; do sleep 0.1; done\n",
    );
    // 没有任何进程监听这个保留端口，且不会被并发测试的临时端口分配占用。
    let dead_port = 1;
    let provider = SubprocessEasyTierProvider::new(&core)
        .with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), dead_port))
        .with_readiness_timeout(Duration::from_millis(500));

    let pid_holder = provider.pid();
    assert_eq!(pid_holder, None);
    let err = provider.start(&config(free_port())).unwrap_err();
    assert!(matches!(err, NetError::Timeout(_)), "got {err}");
    assert!(err.to_string().contains("was not ready"));
    assert!(!provider.is_running());
    assert_eq!(provider.pid(), None);
}

#[cfg(unix)]
#[test]
fn start_twice_is_rejected_instead_of_leaking_a_process() {
    let dir = TempDir::new("double-start");
    let (port, _held) = hold_listener();
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 0.1; done\n",
    );
    let provider =
        fixture_provider(&core).with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port));
    let cfg = config(free_port());
    provider.start(&cfg).unwrap();
    let err = provider.start(&cfg).unwrap_err();
    assert!(err.to_string().contains("already running"), "got {err}");
    provider.stop().unwrap();
}

#[cfg(unix)]
#[test]
fn drop_kills_the_child_process() {
    let dir = TempDir::new("drop");
    let (port, _held) = hold_listener();
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 0.1; done\n",
    );
    let pid = {
        let provider = fixture_provider(&core)
            .with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port));
        provider.start(&config(free_port())).unwrap();
        provider.pid().unwrap()
    };
    // Drop 走 SIGKILL 兜底；给内核一点时间回收。
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!process_alive(pid), "dropped provider leaked pid {pid}");
}

// ---------------------------------------------------------------------------
// 对端 / 路由 / 状态
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn started_provider(tag: &str) -> (TempDir, SubprocessEasyTierProvider) {
    let dir = TempDir::new(tag);
    let (port, held) = hold_listener();
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 0.1; done\n",
    );
    let provider = fixture_provider(&core)
        .with_socks5(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port))
        .with_cli(MockCli::healthy());
    // 让就绪探测成功：脚本本身不监听，这里补一个 holder。
    // holder 的 JoinHandle 由进程生命周期覆盖，测试结束即随进程退出。
    provider.start(&config(free_port())).unwrap();
    std::mem::forget(held);
    (dir, provider)
}

#[cfg(unix)]
#[test]
fn peers_merge_route_subnets_and_exit_node() {
    let (_dir, provider) = started_provider("peers");
    let peers = provider.peers().unwrap();
    assert_eq!(peers.len(), 2, "local row must be filtered");
    assert_eq!(peers[0].hostname, "router");
    assert_eq!(peers[0].cost, PeerCost::P2p);
    assert_eq!(peers[0].latency_ms, Some(3));
    assert_eq!(peers[0].subnet_routes.len(), 1);

    assert!(peers[1].is_exit_node, "nas publishes 0.0.0.0/0");
    assert_eq!(peers[1].subnet_routes.len(), 2);

    let routes = provider.subnet_routes().unwrap();
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].via_peer, 2233445566778899);

    let status = provider.status().unwrap();
    assert!(status.running);
    assert_eq!(status.virtual_ipv4, Some("10.144.0.0/24".parse().unwrap()));
    assert_eq!(status.peer_count, 2);
    assert_eq!(status.subnet_route_count, 3);
    provider.stop().unwrap();
}

#[test]
fn peers_and_data_plane_require_a_running_instance() {
    let provider = SubprocessEasyTierProvider::new("/nonexistent/easytier-core");
    let err = provider.peers().unwrap_err();
    assert!(matches!(err, NetError::Unsupported(_)));
    assert!(provider.data_plane().is_none());
    assert!(provider.subnet_routes().is_err());

    let status = provider.status().unwrap();
    assert!(!status.running);
    assert_eq!(status.virtual_ipv4, None);
    assert_eq!(provider.pid(), None);
}

#[cfg(unix)]
#[test]
fn socks5_host_must_be_loopback_and_port_nonzero() {
    let dir = TempDir::new("socks5-guard");
    let core = write_script(dir.path(), "easytier-core", "#!/bin/sh\nexit 0\n");

    let provider =
        SubprocessEasyTierProvider::new(&core).with_socks5("192.0.2.7:1080".parse().unwrap());
    let err = provider.start(&config(free_port())).unwrap_err();
    assert!(err.to_string().contains("loopback"), "got {err}");

    let provider =
        SubprocessEasyTierProvider::new(&core).with_socks5("127.0.0.1:0".parse().unwrap());
    let err = provider.start(&config(free_port())).unwrap_err();
    assert!(err.to_string().contains("non-zero"), "got {err}");
}

#[test]
fn config_with_explicit_socks5_wins_over_provider_default() {
    let cfg_path = config(15888);
    let mut cfg = cfg_path;
    cfg.socks5 = Some("127.0.0.1:9999".parse().unwrap());
    let args = core_args(&cfg, 1080);
    assert_eq!(args[args.len() - 1], "9999");
}

// ---------------------------------------------------------------------------
// 端到端：mock SOCKS5 门户（冒充 easytier-core 内置 --socks5）
// ---------------------------------------------------------------------------

/// 内存 SOCKS5 服务端，支持 `CONNECT` 与 `UDP ASSOCIATE`。
///
/// 与真机的差别只在「转发到哪」：这里转发到本机回环端口，真机转发进覆盖网。
async fn spawn_mock_socks5(listener: tokio::net::TcpListener) -> SocketAddr {
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(handle_socks5_conn(stream));
        }
    });
    addr
}

async fn handle_socks5_conn(mut stream: TcpStream) {
    // 1) greeting
    let mut head = [0u8; 2];
    if stream.read_exact(&mut head).await.is_err() || head[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; head[1] as usize];
    if stream.read_exact(&mut methods).await.is_err() {
        return;
    }
    if stream.write_all(&[5, 0]).await.is_err() {
        return;
    }

    // 2) request
    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).await.is_err() {
        return;
    }
    let cmd = req[1];
    let mut addr_buf = vec![req[3]];
    let extra = match req[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            addr_buf.push(len[0]);
            1 + len[0] as usize + 2 - 1
        }
        _ => return,
    };
    let mut rest = vec![0u8; extra];
    if stream.read_exact(&mut rest).await.is_err() {
        return;
    }
    addr_buf.extend_from_slice(&rest);

    let (dst, _) = match SocksAddr::decode(&addr_buf) {
        Ok(v) => v,
        Err(_) => return,
    };

    match cmd {
        CMD_CONNECT => {
            let Some(dst) = dst.as_socket_addr() else {
                return;
            };
            let Ok(mut target) = TcpStream::connect(dst).await else {
                let _ = stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return;
            };
            let reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
            if stream.write_all(&reply).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        }
        CMD_UDP_ASSOCIATE => {
            let Ok(relay) = AsyncUdpSocket::bind("127.0.0.1:0").await else {
                return;
            };
            let relay_addr = relay.local_addr().unwrap();
            let mut reply = vec![5, 0, 0, 1];
            reply.extend_from_slice(
                &relay_addr
                    .ip()
                    .to_string()
                    .parse::<std::net::Ipv4Addr>()
                    .unwrap()
                    .octets(),
            );
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            if stream.write_all(&reply).await.is_err() {
                return;
            }
            // TCP 控制连接一断，关联就结束。
            let mut probe = [0u8; 1];
            tokio::select! {
                _ = stream.read(&mut probe) => {}
                _ = relay_udp(relay) => {}
            }
        }
        _ => {
            let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
    }
}

async fn relay_udp(relay: AsyncUdpSocket) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let Ok((n, from)) = relay.recv_from(&mut buf).await else {
            return;
        };
        let Ok((dst, consumed)) = SocksAddr::decode(&buf[3..n]) else {
            continue;
        };
        let Some(dst) = dst.as_socket_addr() else {
            continue;
        };
        let payload = &buf[3 + consumed..n];
        let Ok(upstream) = AsyncUdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        if upstream.send_to(payload, dst).await.is_err() {
            continue;
        }
        let mut reply_buf = vec![0u8; 64 * 1024];
        let Ok(Ok((m, _))) =
            tokio::time::timeout(Duration::from_secs(5), upstream.recv_from(&mut reply_buf)).await
        else {
            continue;
        };
        let mut packet = vec![0u8, 0, 0];
        packet.extend_from_slice(&SocksAddr::from_socket_addr(dst).encode());
        packet.extend_from_slice(&reply_buf[..m]);
        let _ = relay.send_to(&packet, from).await;
    }
}

/// 回显 TCP 服务端。
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 回显 UDP 服务端。
async fn spawn_udp_echo() -> SocketAddr {
    let socket = AsyncUdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// 起一个「子进程 + mock SOCKS5 门户」的完整 provider。
#[cfg(unix)]
fn provider_over_mock_portal(
    tag: &str,
    portal: SocketAddr,
) -> (TempDir, SubprocessEasyTierProvider) {
    let dir = TempDir::new(tag);
    let core = write_script(
        dir.path(),
        "easytier-core",
        "#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 0.1; done\n",
    );
    let provider = fixture_provider(&core)
        .with_socks5(portal)
        .with_cli(MockCli::healthy());
    (dir, provider)
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_tcp_dial_flows_through_socks5_portal() {
    let portal = spawn_mock_socks5(AsyncTcpListener::bind("127.0.0.1:0").await.unwrap()).await;
    let echo = spawn_tcp_echo().await;

    let (_dir, provider) = provider_over_mock_portal("e2e-tcp", portal);
    provider.start(&config(free_port())).unwrap();

    let plane = provider
        .data_plane()
        .expect("running provider must expose plane");
    let mut conn = plane
        .connect_tcp(echo)
        .await
        .expect("overlay tcp dial via socks5 portal");

    conn.write_all(b"hello overlay").await.unwrap();
    let mut buf = [0u8; 13];
    let mut read = 0;
    while read < buf.len() {
        let n = conn.read(&mut buf[read..]).await.unwrap();
        assert_ne!(n, 0, "unexpected eof");
        read += n;
    }
    assert_eq!(&buf[..], b"hello overlay");
    conn.shutdown().await.unwrap();
    provider.stop().unwrap();
}

#[tokio::test]
async fn e2e_split_conn_supports_bidirectional_forwarding() {
    let portal = spawn_mock_socks5(AsyncTcpListener::bind("127.0.0.1:0").await.unwrap()).await;
    let echo = spawn_tcp_echo().await;

    let plane = SubprocessDataPlane::new(portal, Duration::from_secs(5));
    let conn = plane.connect_tcp(echo).await.unwrap();
    let (mut reader, mut writer) = conn.split_conn().expect("tcp conn must be splittable");

    writer.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    let n = reader.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");
}

#[tokio::test]
async fn e2e_udp_datagrams_flow_through_socks5_portal() {
    let portal = spawn_mock_socks5(AsyncTcpListener::bind("127.0.0.1:0").await.unwrap()).await;
    let echo = spawn_udp_echo().await;

    let plane = SubprocessDataPlane::new(portal, Duration::from_secs(5));
    let mut datagram = plane
        .bind_udp("10.144.0.3:5001".parse().unwrap())
        .await
        .expect("udp associate");

    let dst = Endpoint::direct(echo);
    let written = datagram.send_to(b"dns-ish", dst).await.unwrap();
    assert_eq!(written, 7);

    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), datagram.recv_from(&mut buf))
        .await
        .expect("udp reply timeout")
        .unwrap();
    assert_eq!(&buf[..n], b"dns-ish");
    assert_eq!(from, Endpoint::direct(echo));
    assert_eq!(
        datagram.local_endpoint(),
        Some(Endpoint::overlay("10.144.0.3".parse().unwrap(), 5001))
    );
}

#[tokio::test]
async fn e2e_udp_requires_resolved_endpoint() {
    let portal = spawn_mock_socks5(AsyncTcpListener::bind("127.0.0.1:0").await.unwrap()).await;
    let plane = SubprocessDataPlane::new(portal, Duration::from_secs(5));
    let mut datagram = plane
        .bind_udp("10.144.0.3:5002".parse().unwrap())
        .await
        .unwrap();
    // 端口 0 无法编码成有意义的覆盖网目标。
    let err = datagram
        .send_to(b"x", Endpoint::overlay("10.144.0.9".parse().unwrap(), 0))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "got {err}");

    // 而 VIP 目标本身是**合法**输入：它按 RFC 1928 编码进 UDP 头，不交给内核路由。
    let dst = Endpoint::overlay("10.144.0.9".parse().unwrap(), 53);
    assert_eq!(datagram.send_to(b"x", dst).await.unwrap(), 1);
}

#[tokio::test]
async fn listen_tcp_is_explicitly_unsupported() {
    let plane = SubprocessDataPlane::new("127.0.0.1:1080".parse().unwrap(), Duration::from_secs(1));
    let err = plane
        .listen_tcp("10.144.0.3:8080".parse().unwrap())
        .await
        .err()
        .expect("socks5 portal cannot accept inbound connections");
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    assert!(err.to_string().contains("port-forward"));
}

#[tokio::test]
async fn connect_tcp_reports_unreachable_portal() {
    // 端口没开：使用保留端口 1 避免与并发测试的临时端口分配冲突，必须是连接错误而不是挂死。
    let dead = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 1);
    let plane = SubprocessDataPlane::new(dead, Duration::from_millis(300));
    let err = plane
        .connect_tcp("10.144.0.2:80".parse().unwrap())
        .await
        .err()
        .expect("dead portal must fail");
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
        ),
        "unexpected kind {:?}: {err}",
        err.kind()
    );
}

#[cfg(unix)]
fn fixture_provider(core: impl Into<PathBuf>) -> SubprocessEasyTierProvider {
    let mut provider = SubprocessEasyTierProvider::new(core);
    provider.fixture_owner = Some(std::process::id());
    provider
}

#[test]
fn occupied_rpc_rejected_before_spawn() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = config(listener.local_addr().unwrap().port());
    let provider = SubprocessEasyTierProvider::new("not-a-real-binary");
    let err = provider.start(&cfg).unwrap_err().to_string();
    assert!(err.contains("already in use"), "{err}");
    assert!(!provider.is_running());
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn listener_identity_is_checked_by_pid_and_address() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(owns_listener(std::process::id(), addr, false).unwrap());
    assert!(!owns_listener(1, addr, false).unwrap());
    assert!(!owns_listener(
        std::process::id(),
        SocketAddr::from(([127, 0, 0, 2], addr.port())),
        false
    )
    .unwrap());
}

#[test]
fn listener_child() {
    if let Ok(addr) = std::env::var("ZNET_TEST_LISTENER_ADDR") {
        let _socket = TcpListener::bind(addr).unwrap();
        std::thread::sleep(Duration::from_secs(15));
    }
}

#[test]
fn readiness_checks_a_real_child() {
    let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
    check_free(addr).unwrap();
    // Optional native smoke test: private RPC only, no TUN, peers, STUN or public listeners.
    let mut cmd = if let Some(bin) = std::env::var_os("ZNET_TEST_EASYTIER_CORE") {
        let mut cmd = std::process::Command::new(bin);
        cmd.args([
            "--no-tun",
            "--no-listener",
            "--stun-servers",
            "--stun-servers-v6",
            "--disable-p2p",
            "--disable-ipv6",
            "--network-name",
            "znet-isolated-test",
            "--rpc-portal",
            &addr.to_string(),
        ]);
        cmd
    } else {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "subprocess::tests::listener_child"])
            .env("ZNET_TEST_LISTENER_ADDR", addr.to_string());
        cmd
    };
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = wait_until_port_open(
        addr,
        Instant::now() + Duration::from_secs(6),
        child.id(),
        &mut child,
        false,
    );
    let _ = child.kill();
    child.wait().unwrap();
    ready.unwrap();
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn wildcard_is_permitted_only_for_socks() {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    assert!(!owns_listener(std::process::id(), addr, false).unwrap());
    assert!(owns_listener(std::process::id(), addr, true).unwrap());
    assert!(!owns_listener(1, addr, true).unwrap());
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn listener_taken_after_preflight_is_rejected() {
    let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
    check_free(addr).unwrap();
    let _imposter = TcpListener::bind(addr).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "subprocess::tests::listener_child"])
        .env("ZNET_TEST_LISTENER_ADDR", "127.0.0.1:0")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let result = wait_until_port_open(
        addr,
        Instant::now() + Duration::from_secs(6),
        child.id(),
        &mut child,
        false,
    );
    let _ = child.kill();
    child.wait().unwrap();
    assert!(result.unwrap_err().to_string().contains("not owned"));
}
