//! 休眠唤醒与切网恢复监听。
//!
//! 合盖唤醒、Wi-Fi ↔ 5G、有线 ↔ 无线之后，`OsTransport` 绑定的物理接口索引会失效，
//! EasyTier 的 UDP 会话与虚拟 socket 也需要重探（`ARCHITECTURE.md` §2.3）。
//! 本模块把这件事拆成三个可测的部分：
//!
//! | 部分 | 职责 |
//! | --- | --- |
//! | [`NetworkMonitor`] | 探测当前物理接口 + 订阅变更事件 |
//! | [`MacNetworkMonitor`] | macOS 默认实现：`route` / `ifconfig` / `networksetup` 探测 |
//! | [`RecoverySupervisor`] | 收到事件后刷新接口索引并触发重探回调（带去抖 / 去重） |
//!
//! ## 为什么默认实现是轮询而不是 `NWPathMonitor`
//!
//! `NWPathMonitor` 是 Objective-C / Swift API，从纯 Rust 调它需要引入
//! `objc2` / `block2` 与一个常驻 dispatch queue，链接面显著变大。切网恢复对
//! 时延并不敏感（秒级即可），因此先用「定期重新探测 + 事件去重」实现，
//! [`NetworkMonitor`] trait 保持不变，后续换成 `NWPathMonitor` 时上层零改动。
//!
//! 探测命令全部通过 [`CommandExecutor`] 注入，解析函数是纯函数，
//! 因此 `route` / `ifconfig` / `networksetup` 的真实输出样本都能直接单测。

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use crate::error::PlatformError;
use crate::process::CommandExecutor;

/// 默认轮询间隔。
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const PROBE_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

/// Detects elapsed wall time that the monotonic clock did not count.
pub struct ClockJumpWakeDetector {
    previous: Option<(SystemTime, Instant)>,
    threshold: Duration,
}

impl Default for ClockJumpWakeDetector {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

impl ClockJumpWakeDetector {
    pub fn new(threshold: Duration) -> Self {
        Self {
            previous: None,
            threshold,
        }
    }

    /// Updates the baseline even if either clock moved backwards.
    pub fn check(&mut self, wall: SystemTime, mono: Instant) -> bool {
        let Some((previous_wall, previous_mono)) = self.previous.replace((wall, mono)) else {
            return false;
        };
        let (Ok(wall_delta), Some(mono_delta)) = (
            wall.duration_since(previous_wall),
            mono.checked_duration_since(previous_mono),
        ) else {
            return false;
        };
        wall_delta.saturating_sub(mono_delta) > self.threshold
    }
}

/// 物理接口类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceKind {
    /// Wi-Fi（`en0` + `Hardware Port: Wi-Fi`）。
    Wifi,
    /// 蜂窝（iPhone USB 共享 / 5G 模块）。
    Cellular,
    /// 有线（Ethernet / Thunderbolt / USB LAN）。
    Wired,
    /// 其它（`utun`、bridge 等，通常不是我们要绑定的物理出口）。
    Other,
}

impl InterfaceKind {
    /// 稳定标签（日志 / `status` 用）。
    pub fn as_str(self) -> &'static str {
        match self {
            InterfaceKind::Wifi => "wifi",
            InterfaceKind::Cellular => "cellular",
            InterfaceKind::Wired => "wired",
            InterfaceKind::Other => "other",
        }
    }

    /// 是否是需要绑定 / 重绑的物理出口。
    pub fn is_physical(self) -> bool {
        !matches!(self, InterfaceKind::Other)
    }
}

/// 当前默认路由所在的物理接口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalInterface {
    /// 接口名（macOS `en0`）。
    pub name: String,
    /// 接口索引（`IP_BOUND_IF` / `IP_UNICAST_IF` 用）。
    pub index: u32,
    pub kind: InterfaceKind,
    /// 接口上的 IPv4 地址（没有则为 `None`）。
    pub address: Option<IpAddr>,
}

impl PhysicalInterface {
    /// 构造。
    pub fn new(
        name: impl Into<String>,
        index: u32,
        kind: InterfaceKind,
        address: Option<IpAddr>,
    ) -> Self {
        Self {
            name: name.into(),
            index,
            kind,
            address,
        }
    }

    /// 展示名（`en0 (wifi 192.168.1.5)`）。
    pub fn display(&self) -> String {
        match self.address {
            Some(address) => format!("{} ({} {address})", self.name, self.kind.as_str()),
            None => format!("{} ({})", self.name, self.kind.as_str()),
        }
    }
}

/// 系统网络事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEvent {
    /// 合盖唤醒 / 睡眠恢复：无论接口是否变化都要重探。
    Wake,
    /// 默认路由所在接口发生变化（含「没有默认路由了」）。
    InterfaceChanged {
        previous: Option<PhysicalInterface>,
        current: Option<PhysicalInterface>,
    },
}

impl NetworkEvent {
    /// 触发原因（传给重探回调）。
    pub fn reason(&self) -> &'static str {
        match self {
            NetworkEvent::Wake => "wake",
            NetworkEvent::InterfaceChanged { .. } => "interface-changed",
        }
    }
}

/// 事件接收方。
pub trait NetworkEventSink: Send + Sync {
    /// 收到一条系统网络事件。
    fn on_event(&self, event: NetworkEvent);
}

/// 网络监听器。
pub trait NetworkMonitor: Send + Sync {
    /// 探测当前默认路由所在的物理接口。
    fn probe(&self) -> Result<Option<PhysicalInterface>, PlatformError>;

    /// 订阅变更事件；返回的句柄 drop 后停止订阅。
    fn watch(
        &self,
        sink: Arc<dyn NetworkEventSink>,
        interval: Duration,
    ) -> Result<MonitorHandle, PlatformError>;
}

/// 订阅句柄；drop 时停止订阅并等待监听线程退出。
pub struct MonitorHandle {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    #[cfg(target_os = "macos")]
    power_run_loop: Option<Arc<mac_power::RunLoop>>,
    mock_subscription: Option<Arc<MockSubscription>>,
}

impl MonitorHandle {
    /// 空句柄（模拟监听器用）。
    pub fn inert() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            #[cfg(target_os = "macos")]
            power_run_loop: None,
            mock_subscription: None,
        }
    }

    /// 由后台线程构造。
    pub(crate) fn with_thread(stop: Arc<AtomicBool>, thread: std::thread::JoinHandle<()>) -> Self {
        Self {
            stop,
            threads: vec![thread],
            #[cfg(target_os = "macos")]
            power_run_loop: None,
            mock_subscription: None,
        }
    }

    /// 是否已请求停止。
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// 主动停止。
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in &self.threads {
            thread.thread().unpark();
        }
        #[cfg(target_os = "macos")]
        if let Some(run_loop) = &self.power_run_loop {
            run_loop.stop();
        }
    }
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        self.stop();
        self.mock_subscription.take();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// 轮询式监听：定期 `probe` 并与上一次结果比较，变化才发事件。
fn spawn_polling(
    monitor: MacNetworkMonitor,
    sink: Arc<dyn NetworkEventSink>,
    interval: Duration,
    wake_detector: Arc<Mutex<ClockJumpWakeDetector>>,
) -> Result<MonitorHandle, PlatformError> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("znet-netmon".to_owned())
        .spawn(move || {
            let mut previous = monitor.probe_cancellable(&stop_for_thread).ok().flatten();
            while !stop_for_thread.load(Ordering::SeqCst) {
                std::thread::park_timeout(interval);
                if stop_for_thread.load(Ordering::SeqCst) {
                    break;
                }
                if wake_detector
                    .lock()
                    .unwrap()
                    .check(SystemTime::now(), Instant::now())
                {
                    sink.on_event(NetworkEvent::Wake);
                }
                match monitor.probe_cancellable(&stop_for_thread) {
                    Ok(current) => {
                        if stop_for_thread.load(Ordering::Acquire) {
                            break;
                        }
                        if current != previous {
                            sink.on_event(NetworkEvent::InterfaceChanged {
                                previous: previous.clone(),
                                current: current.clone(),
                            });
                            previous = current;
                        }
                    }
                    // 探测失败不改判定：偶发失败不能当成「断网」去触发重连风暴。
                    Err(_) => continue,
                }
            }
        })
        .map_err(|err| PlatformError::Unsupported(format!("spawn netmon thread: {err}")))?;
    Ok(MonitorHandle::with_thread(stop, thread))
}

/// macOS 默认监听器：命令探测、轮询订阅与原生唤醒通知。
pub struct MacNetworkMonitor {
    exec: Arc<dyn CommandExecutor>,
}

impl MacNetworkMonitor {
    /// 用真实系统命令。
    pub fn new() -> Self {
        Self::with_executor(Arc::new(crate::process::SystemExecutor))
    }

    /// 注入执行器（测试用）。
    pub fn with_executor(exec: Arc<dyn CommandExecutor>) -> Self {
        Self { exec }
    }

    fn run(
        &self,
        program: &str,
        args: &[&str],
        stop: &AtomicBool,
    ) -> Result<String, PlatformError> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        self.exec
            .run_cancellable(program, &args, PROBE_COMMAND_TIMEOUT, stop)
    }

    fn probe_cancellable(
        &self,
        stop: &AtomicBool,
    ) -> Result<Option<PhysicalInterface>, PlatformError> {
        let route = self.run("route", &["-n", "get", "default"], stop)?;
        let Some(name) = parse_default_route_interface(&route) else {
            return Ok(None);
        };

        let ifconfig = self.run("ifconfig", &[name.as_str()], stop)?;
        let address = parse_ifconfig_inet(&ifconfig);

        // 探测不到硬件端口表时按接口名退化判断（`en0` 在笔记本上基本都是 Wi-Fi）。
        let kind = self
            .run("networksetup", &["-listallhardwareports"], stop)
            .map(|output| hardware_port_kind(&output, &name))
            .unwrap_or_else(|_| kind_from_interface_name(&name));

        Ok(Some(PhysicalInterface::new(
            name.clone(),
            interface_index(&name),
            kind,
            address,
        )))
    }
}

impl Default for MacNetworkMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkMonitor for MacNetworkMonitor {
    fn probe(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
        self.probe_cancellable(&AtomicBool::new(false))
    }

    fn watch(
        &self,
        sink: Arc<dyn NetworkEventSink>,
        interval: Duration,
    ) -> Result<MonitorHandle, PlatformError> {
        let mut detector = ClockJumpWakeDetector::default();
        detector.check(SystemTime::now(), Instant::now());
        let detector = Arc::new(Mutex::new(detector));
        let handle = spawn_polling(
            Self::with_executor(Arc::clone(&self.exec)),
            Arc::clone(&sink),
            interval,
            Arc::clone(&detector),
        )?;
        #[cfg(target_os = "macos")]
        let handle = mac_power::attach(handle, sink, detector)?;
        Ok(handle)
    }
}

#[cfg(target_os = "macos")]
mod mac_power {
    use super::*;
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::ptr;

    const CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
    const SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
    const SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            context: *mut c_void,
            port: *mut *mut c_void,
            callback: extern "C" fn(*mut c_void, u32, u32, *mut c_void),
            notifier: *mut u32,
        ) -> u32;
        fn IOAllowPowerChange(connection: u32, notification: isize) -> i32;
        fn IODeregisterForSystemPower(notifier: *mut u32) -> i32;
        fn IOServiceClose(connection: u32) -> i32;
        fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> *mut c_void;
        fn IONotificationPortDestroy(port: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: *const c_void;
        fn CFRunLoopGetCurrent() -> *mut c_void;
        fn CFRunLoopAddSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
        fn CFRunLoopRemoveSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
        fn CFRunLoopRun();
        fn CFRunLoopObserverCreate(
            allocator: *const c_void,
            activities: usize,
            repeats: u8,
            order: isize,
            callback: extern "C" fn(*mut c_void, usize, *mut c_void),
            context: *mut ObserverContext,
        ) -> *mut c_void;
        fn CFRunLoopAddObserver(run_loop: *mut c_void, observer: *mut c_void, mode: *const c_void);
        fn CFRunLoopRemoveObserver(
            run_loop: *mut c_void,
            observer: *mut c_void,
            mode: *const c_void,
        );
        fn CFRelease(object: *const c_void);
        fn CFRunLoopStop(run_loop: *mut c_void);
    }

    // The worker publishes its borrowed CFRunLoopRef while it owns the thread.
    // The lock pins that lifetime across calls to CFRunLoopStop on other threads.
    #[derive(Default)]
    pub(super) struct RunLoop(Mutex<Option<usize>>);

    impl RunLoop {
        #[cfg(test)]
        pub(super) fn is_running(&self) -> bool {
            self.0.lock().unwrap().is_some()
        }

        pub(super) fn stop(&self) {
            let run_loop = self.0.lock().unwrap();
            if let Some(address) = *run_loop {
                // SAFETY: the worker clears the reference under this lock before exiting.
                // CFRunLoopStop can be called from another thread.
                unsafe { CFRunLoopStop(address as *mut c_void) };
            }
        }
    }

    #[repr(C)]
    struct ObserverContext {
        version: isize,
        info: *mut c_void,
        retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<extern "C" fn(*const c_void)>,
        copy_description: Option<extern "C" fn(*const c_void) -> *const c_void>,
    }

    struct LoopEntry<'a> {
        published: &'a RunLoop,
        stop: &'a AtomicBool,
    }

    extern "C" fn on_loop_entry(_: *mut c_void, _: usize, info: *mut c_void) {
        // SAFETY: the non-repeating observer runs synchronously on the worker
        // while its stack context is live.
        unsafe {
            let entry = &*info.cast::<LoopEntry<'_>>();
            let run_loop = CFRunLoopGetCurrent();
            let mut published = entry.published.0.lock().unwrap();
            if entry.stop.load(Ordering::Acquire) {
                CFRunLoopStop(run_loop);
            } else {
                *published = Some(run_loop as usize);
            }
        }
    }

    struct CallbackState {
        connection: Cell<u32>,
        sink: Arc<dyn NetworkEventSink>,
        wake_detector: Arc<Mutex<ClockJumpWakeDetector>>,
    }

    extern "C" fn callback(context: *mut c_void, _: u32, message: u32, argument: *mut c_void) {
        // SAFETY: the worker owns this state until it removes the source and
        // deregisters. Only that worker's run loop dispatches the callback.
        let state = unsafe { &*context.cast::<CallbackState>() };
        match message {
            CAN_SYSTEM_SLEEP | SYSTEM_WILL_SLEEP => {
                // SAFETY: IOKit supplies the notification ID in argument and
                // the registration's connection is open for the callback.
                unsafe { IOAllowPowerChange(state.connection.get(), argument as isize) };
            }
            SYSTEM_HAS_POWERED_ON => {
                // Advance the polling baseline so it does not rediscover a wake
                // already delivered by IOKit.
                state
                    .wake_detector
                    .lock()
                    .unwrap()
                    .check(SystemTime::now(), Instant::now());
                state.sink.on_event(NetworkEvent::Wake);
            }
            _ => {}
        }
    }

    pub(super) fn attach(
        mut handle: MonitorHandle,
        sink: Arc<dyn NetworkEventSink>,
        wake_detector: Arc<Mutex<ClockJumpWakeDetector>>,
    ) -> Result<MonitorHandle, PlatformError> {
        let run_loop = Arc::new(RunLoop::default());
        let worker_run_loop = Arc::clone(&run_loop);
        let stop = Arc::clone(&handle.stop);
        let thread = std::thread::Builder::new()
            .name("znet-power".into())
            .spawn(move || listen(&worker_run_loop, &stop, sink, wake_detector))
            .map_err(|err| PlatformError::Unsupported(format!("spawn power monitor: {err}")))?;
        handle.power_run_loop = Some(run_loop);
        handle.threads.push(thread);
        Ok(handle)
    }

    fn listen(
        published: &RunLoop,
        stop: &AtomicBool,
        sink: Arc<dyn NetworkEventSink>,
        wake_detector: Arc<Mutex<ClockJumpWakeDetector>>,
    ) {
        let state = CallbackState {
            connection: Cell::new(0),
            sink,
            wake_detector,
        };
        let mut port = ptr::null_mut();
        let mut notifier = 0;
        // SAFETY: all arguments point to live storage. The callback cannot run
        // before the source is scheduled, after connection has been assigned.
        let connection = unsafe {
            IORegisterForSystemPower(
                ptr::from_ref(&state).cast_mut().cast(),
                &mut port,
                callback,
                &mut notifier,
            )
        };
        if connection == 0 {
            // Polling still detects clock jumps when registration is unavailable.
            return;
        }

        state.connection.set(connection);

        // SAFETY: port and notifier belong to the successful registration.
        // The run loop and its default mode remain valid on this thread.
        unsafe {
            let run_loop = CFRunLoopGetCurrent();
            let source = IONotificationPortGetRunLoopSource(port);
            let mode = kCFRunLoopDefaultMode;
            if !source.is_null() {
                CFRunLoopAddSource(run_loop, source, mode);
                // A stop before CFRunLoopRun enters can be lost. Publish from
                // the entry observer so every stop targets an active run loop.
                let entry = LoopEntry { published, stop };
                let mut context = ObserverContext {
                    version: 0,
                    info: ptr::from_ref(&entry).cast_mut().cast(),
                    retain: None,
                    release: None,
                    copy_description: None,
                };
                const RUN_LOOP_ENTRY: usize = 1;
                let observer = CFRunLoopObserverCreate(
                    ptr::null(),
                    RUN_LOOP_ENTRY,
                    0,
                    0,
                    on_loop_entry,
                    &mut context,
                );
                if !observer.is_null() {
                    CFRunLoopAddObserver(run_loop, observer, mode);
                    CFRunLoopRun();
                    *published.0.lock().unwrap() = None;
                    CFRunLoopRemoveObserver(run_loop, observer, mode);
                    CFRelease(observer);
                }
                CFRunLoopRemoveSource(run_loop, source, mode);
            }
            IODeregisterForSystemPower(&mut notifier);
            IOServiceClose(connection);
            IONotificationPortDestroy(port);
        }
    }
}

/// 解析 `route -n get default` 的 `interface:` 行。
///
/// ```text
///    route to: default
/// destination: default
///        mask: default
///     gateway: 192.168.1.1
///   interface: en0
///       flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
/// ```
pub fn parse_default_route_interface(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// 解析 `ifconfig <if>` 输出里的 IPv4 地址。
///
/// ```text
/// en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
///     inet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
/// ```
pub fn parse_ifconfig_inet(output: &str) -> Option<IpAddr> {
    output.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix("inet ")?;
        rest.split_whitespace().next()?.parse::<IpAddr>().ok()
    })
}

/// 解析 `networksetup -listallhardwareports`，返回 `(Hardware Port, Device)` 对。
///
/// ```text
/// Hardware Port: Wi-Fi
/// Device: en0
/// Ethernet Address: aa:bb:cc:dd:ee:ff
///
/// Hardware Port: Ethernet
/// Device: en5
/// ```
pub fn parse_hardware_ports(output: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut pending_port: Option<String> = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            pending_port = Some(port.trim().to_owned());
            continue;
        }
        if let Some(device) = line.strip_prefix("Device:") {
            if let Some(port) = pending_port.take() {
                pairs.push((port, device.trim().to_owned()));
            }
        }
    }
    pairs
}

/// 由硬件端口标签推断接口类型。
pub fn kind_for_port_label(label: &str) -> InterfaceKind {
    let label = label.to_ascii_lowercase();
    if label.contains("wi-fi") || label.contains("wifi") || label.contains("airport") {
        InterfaceKind::Wifi
    } else if label.contains("iphone")
        || label.contains("ipad")
        || label.contains("cellular")
        || label.contains("modem")
        || label.contains("wwan")
    {
        InterfaceKind::Cellular
    } else if label.contains("ethernet")
        || label.contains("lan")
        || label.contains("thunderbolt")
        || label.contains("usb")
    {
        InterfaceKind::Wired
    } else {
        InterfaceKind::Other
    }
}

/// 硬件端口表里查某个 device 的类型。
pub fn hardware_port_kind(output: &str, device: &str) -> InterfaceKind {
    parse_hardware_ports(output)
        .into_iter()
        .find(|(_, dev)| dev == device)
        .map(|(label, _)| kind_for_port_label(&label))
        .unwrap_or(InterfaceKind::Other)
}

/// 解析 `networksetup -listnetworkserviceorder`，由 BSD 设备名（如 `en8`）反查网络服务名（如 `USB 10/100/1000 LAN`）。
///
/// 跳过带 `(*)` 标记的已禁用服务。
pub fn parse_network_service_for_device(output: &str, device: &str) -> Option<String> {
    let mut current_service: Option<String> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            current_service = None;
            continue;
        }
        if line.starts_with("(*)") {
            current_service = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix('(') {
            if let Some((prefix, tail)) = rest.split_once(')') {
                if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_digit()) {
                    let name = tail.trim();
                    if !name.is_empty() {
                        current_service = Some(name.to_owned());
                    }
                    continue;
                }
            }
        }
        if let Some(service) = &current_service {
            if let Some(after_device) = line.split("Device:").nth(1) {
                let dev = after_device.trim().trim_end_matches(')').trim();
                if dev == device {
                    return Some(service.clone());
                }
            }
        }
    }
    None
}

/// 无硬件端口表时按接口名猜：`en0` 在 Mac 笔记本上默认是 Wi-Fi。
fn kind_from_interface_name(name: &str) -> InterfaceKind {
    match name {
        "en0" => InterfaceKind::Wifi,
        other if other.starts_with("en") => InterfaceKind::Wired,
        other if other.starts_with("pdp") || other.starts_with("wwan") => InterfaceKind::Cellular,
        _ => InterfaceKind::Other,
    }
}

/// 按 IPv4 地址反查本机网卡索引（macOS 用 `ifconfig` + `if_nametoindex`，Windows 用 `GetIpAddrTable`）。
///
/// 供 `OverlayOsTransport` 定位 EasyTier 原生 TUN 接口索引以强制绑定、防止 EasyTier 断线时
/// 代理拨号回落到默认路由形成环路。
pub fn find_interface_index_by_ipv4(target: std::net::Ipv4Addr) -> Option<std::num::NonZeroU32> {
    #[cfg(target_os = "windows")]
    {
        crate::windows::find_interface_index_by_ipv4(target)
    }
    #[cfg(target_os = "macos")]
    {
        let mut matches = active_ipv4_interfaces()
            .into_iter()
            .filter(|(_, _, ip)| *ip == target);
        let (_, idx, _) = matches.next()?;
        matches.next().is_none().then_some(idx)
    }
    #[cfg(target_os = "linux")]
    {
        let text =
            crate::macos::route::run_network_command("ip", &["-o", "-4", "addr", "show"]).ok()?;
        let name = parse_ip_addr_ipv4(&text, target)?;
        std::num::NonZeroU32::new(interface_index(&name))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = target;
        None
    }
}

#[cfg(any(target_os = "linux", test))]
pub fn parse_ip_addr_ipv4(output: &str, target: std::net::Ipv4Addr) -> Option<String> {
    let target_str = target.to_string();
    for line in output.lines() {
        // Format: "2: eth0    inet 10.0.0.5/24 brd ... scope global eth0\ ..."
        let mut fields = line.split_whitespace();
        let _idx = fields.next()?;
        let iface = fields.next()?;
        while let Some(tok) = fields.next() {
            if tok == "inet" {
                if let Some(cidr) = fields.next() {
                    let ip = cidr.split('/').next().unwrap_or(cidr);
                    if ip == target_str {
                        return Some(iface.trim_end_matches(':').to_owned());
                    }
                }
            }
        }
    }
    None
}

/// Active interfaces with an assigned IPv4 address. No subprocess or route
/// lookup is needed to check whether a just-started tunnel owns its VIP.
#[cfg(target_os = "macos")]
pub fn active_ipv4_interfaces() -> Vec<(String, std::num::NonZeroU32, std::net::Ipv4Addr)> {
    let mut out = Vec::new();
    let mut head = std::ptr::null_mut();
    // SAFETY: getifaddrs owns a list of valid records up to freeifaddrs.
    // Only read complete AF_INET records and copy all data before freeing it.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut next = head;
        while let Some(row) = next.as_ref() {
            next = row.ifa_next;
            if row.ifa_name.is_null()
                || row.ifa_addr.is_null()
                || row.ifa_flags & libc::IFF_UP as u32 == 0
                || row.ifa_flags & libc::IFF_RUNNING as u32 == 0
                || (*row.ifa_addr).sa_family as i32 != libc::AF_INET
                || usize::from((*row.ifa_addr).sa_len) < std::mem::size_of::<libc::sockaddr_in>()
            {
                continue;
            }
            let ip = (*row.ifa_addr.cast::<libc::sockaddr_in>())
                .sin_addr
                .s_addr
                .to_ne_bytes()
                .into();
            if let Some(idx) = std::num::NonZeroU32::new(libc::if_nametoindex(row.ifa_name)) {
                out.push((
                    std::ffi::CStr::from_ptr(row.ifa_name)
                        .to_string_lossy()
                        .into_owned(),
                    idx,
                    ip,
                ));
            }
        }
        if !head.is_null() {
            libc::freeifaddrs(head);
        }
    }
    out
}

/// 解析 Linux `/proc/net/route` 中的默认 IPv4 路由，返回 `(interface_name, gateway_ipv4)`。
///
/// 按 Metric 从小到大选取第一条 Destination 为 `00000000` 且处于 UP 状态的路由。
pub fn parse_proc_net_route_default(content: &str) -> Option<(String, Option<std::net::Ipv4Addr>)> {
    const RTF_UP: u32 = 0x1;
    let mut best: Option<(u32, String, Option<std::net::Ipv4Addr>)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[7] != "00000000" {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        if dest != "00000000" || (flags & RTF_UP) == 0 {
            continue;
        }
        let gw = u32::from_str_radix(gw_hex, 16)
            .ok()
            .filter(|&v| v != 0)
            .map(|raw| {
                // Linux /proc/net/route stores IPv4 in host-endian hex of network-order u32.
                let bytes = raw.to_ne_bytes();
                std::net::Ipv4Addr::from(bytes)
            });
        let replace = best
            .as_ref()
            .is_none_or(|(best_metric, _, _)| metric < *best_metric);
        if replace {
            best = Some((metric, iface.to_owned(), gw));
        }
    }
    best.map(|(_, iface, gw)| (iface, gw))
}

/// 解析 Linux `/etc/resolv.conf` 中的 `nameserver` 列表。
pub fn parse_resolv_conf_nameservers(content: &str) -> Vec<std::net::SocketAddr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = trimmed.strip_prefix("nameserver") else {
            continue;
        };
        let Some(ip_str) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
            let addr = std::net::SocketAddr::new(ip, 53);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// 探测 Linux 当前默认物理网卡 `(name, index, gateway)`。
pub fn probe_linux_default_interface() -> Option<(String, Option<std::num::NonZeroU32>, Option<std::net::Ipv4Addr>)> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let (name, gateway) = parse_proc_net_route_default(&content)?;
    let idx = std::num::NonZeroU32::new(interface_index(&name));
    Some((name, idx, gateway))
}

/// 探测 Linux `/etc/resolv.conf` 上游 DNS 列表。
pub fn probe_linux_dns_upstreams() -> Vec<std::net::SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|content| parse_resolv_conf_nameservers(&content))
        .unwrap_or_default()
}

/// 接口名 → 接口索引。
///
/// 失败时返回 0，调用方据此退化为「由系统选路」。
fn interface_index(name: &str) -> u32 {
    #[cfg(target_os = "macos")]
    {
        let Ok(c_name) = std::ffi::CString::new(name) else {
            return 0;
        };
        // SAFETY: `if_nametoindex` 只读取以 NUL 结尾的接口名，不保留指针；
        // `c_name` 在整个调用期间存活。
        unsafe { libc::if_nametoindex(c_name.as_ptr()) }
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = name;
        0
    }
}

/// 重探回调。
pub trait RecoverySink: Send + Sync {
    /// 物理接口（或索引）已变化，需要重绑 `OsTransport` / EasyTier。
    fn on_interface_refresh(&self, interface: Option<&PhysicalInterface>);

    /// 需要重探对端 / 重建会话。`reason` 是 `wake` / `interface-changed`。
    fn on_reprobe(&self, reason: &str);
}

/// 当前恢复状态快照（诊断 / `status` 用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySnapshot {
    pub interface: Option<PhysicalInterface>,
    /// 每次有效变化 +1。
    pub epoch: u64,
    /// 触发接口刷新的次数。
    pub refreshes: u64,
    /// 触发重探的次数。
    pub reprobes: u64,
}

struct RecoveryState {
    interface: Option<PhysicalInterface>,
    epoch: u64,
    refreshes: u64,
    reprobes: u64,
}

/// 切网 / 唤醒恢复协调器。
///
/// 所有入口都收敛到 [`Self::handle_event`]：重复事件被去重，
/// 只有真正变化（或 `Wake`）才回调，避免轮询抖动导致反复重连。
pub struct RecoverySupervisor {
    monitor: Arc<dyn NetworkMonitor>,
    sink: Arc<dyn RecoverySink>,
    state: Mutex<RecoveryState>,
}

impl RecoverySupervisor {
    /// 构造并做一次初始探测。
    pub fn new(monitor: Arc<dyn NetworkMonitor>, sink: Arc<dyn RecoverySink>) -> Self {
        let interface = monitor.probe().ok().flatten();
        Self {
            monitor,
            sink,
            state: Mutex::new(RecoveryState {
                interface,
                epoch: 0,
                refreshes: 0,
                reprobes: 0,
            }),
        }
    }

    /// 当前状态。
    pub fn snapshot(&self) -> RecoverySnapshot {
        let state = self.state.lock().unwrap();
        RecoverySnapshot {
            interface: state.interface.clone(),
            epoch: state.epoch,
            refreshes: state.refreshes,
            reprobes: state.reprobes,
        }
    }

    /// 主动重新探测（CLI / 定时任务也可以直接调）。
    ///
    /// 接口变化时回调刷新 + 重探，返回 `true`。
    pub fn refresh(&self) -> Result<bool, PlatformError> {
        let current = self.monitor.probe()?;
        Ok(self.apply(NetworkEvent::InterfaceChanged {
            previous: self.snapshot().interface,
            current,
        }))
    }

    /// 处理一条系统事件，返回是否触发了回调。
    ///
    /// - `Wake`：无论接口是否变化都刷新 + 重探（睡眠期间接口可能悄悄换过）；
    /// - `InterfaceChanged`：以事件携带的 `current` 为准，重复事件被忽略。
    pub fn handle_event(&self, event: NetworkEvent) -> bool {
        self.apply(event)
    }

    /// 订阅系统事件：监听线程把事件转给本协调器。
    pub fn start(self: &Arc<Self>, interval: Duration) -> Result<MonitorHandle, PlatformError> {
        let sink: Arc<dyn NetworkEventSink> = Arc::new(SupervisorSink {
            supervisor: Arc::clone(self),
        });
        self.monitor.watch(sink, interval)
    }

    fn apply(&self, event: NetworkEvent) -> bool {
        let mut state = self.state.lock().unwrap();
        match event {
            NetworkEvent::Wake => {
                state.reprobes += 1;
                state.refreshes += 1;
                state.epoch += 1;
                let interface = state.interface.clone();
                drop(state);
                self.sink.on_interface_refresh(interface.as_ref());
                self.sink.on_reprobe("wake");
                true
            }
            NetworkEvent::InterfaceChanged { previous, current } => {
                let previous = previous.or_else(|| state.interface.clone());
                if previous == current {
                    return false;
                }
                state.interface = current.clone();
                state.refreshes += 1;
                state.reprobes += 1;
                state.epoch += 1;
                drop(state);
                self.sink.on_interface_refresh(current.as_ref());
                self.sink.on_reprobe("interface-changed");
                true
            }
        }
    }
}

struct SupervisorSink {
    supervisor: Arc<RecoverySupervisor>,
}

impl NetworkEventSink for SupervisorSink {
    fn on_event(&self, event: NetworkEvent) {
        self.supervisor.handle_event(event);
    }
}

/// 记录型回调，便于单测与诊断。
#[derive(Debug, Default)]
pub struct RecoveryLog {
    refreshes: Mutex<Vec<Option<PhysicalInterface>>>,
    reprobes: Mutex<Vec<String>>,
}

impl RecoveryLog {
    /// 空日志。
    pub fn new() -> Self {
        Self::default()
    }

    /// 已记录的刷新事件。
    pub fn refreshes(&self) -> Vec<Option<PhysicalInterface>> {
        self.refreshes.lock().unwrap().clone()
    }

    /// 已记录的重探原因。
    pub fn reprobes(&self) -> Vec<String> {
        self.reprobes.lock().unwrap().clone()
    }
}

impl RecoverySink for RecoveryLog {
    fn on_interface_refresh(&self, interface: Option<&PhysicalInterface>) {
        self.refreshes.lock().unwrap().push(interface.cloned());
    }

    fn on_reprobe(&self, reason: &str) {
        self.reprobes.lock().unwrap().push(reason.to_owned());
    }
}

/// 可编排的模拟监听器：单测里模拟 Wi-Fi ↔ 5G 与唤醒。
#[derive(Default)]
pub struct MockNetworkMonitor {
    current: Mutex<Option<PhysicalInterface>>,
    subscriptions: Mutex<Vec<Weak<MockSubscription>>>,
    probes: AtomicU64,
}

struct MockSubscription {
    sink: Arc<dyn NetworkEventSink>,
    stop: Arc<AtomicBool>,
}

impl MockNetworkMonitor {
    /// 从指定接口开始。
    pub fn new(interface: Option<PhysicalInterface>) -> Self {
        Self {
            current: Mutex::new(interface),
            subscriptions: Mutex::new(Vec::new()),
            probes: AtomicU64::new(0),
        }
    }

    /// 设置当前接口（模拟物理切网）。
    pub fn set_current(&self, interface: Option<PhysicalInterface>) {
        *self.current.lock().unwrap() = interface;
    }

    /// 主动广播一条事件给所有订阅者。
    pub fn emit(&self, event: NetworkEvent) -> usize {
        let subscriptions = self.active_subscriptions();
        for subscription in &subscriptions {
            subscription.sink.on_event(event.clone());
        }
        subscriptions.len()
    }

    /// 探测次数（断言「唤醒即使接口不变也会重探」）。
    pub fn probe_count(&self) -> u64 {
        self.probes.load(Ordering::SeqCst)
    }

    /// 订阅者数量。
    pub fn subscribers(&self) -> usize {
        self.active_subscriptions().len()
    }

    fn active_subscriptions(&self) -> Vec<Arc<MockSubscription>> {
        let mut active = Vec::new();
        self.subscriptions.lock().unwrap().retain(|subscription| {
            if let Some(subscription) = subscription.upgrade() {
                if !subscription.stop.load(Ordering::SeqCst) {
                    active.push(subscription);
                    return true;
                }
            }
            false
        });
        active
    }
}

impl NetworkMonitor for MockNetworkMonitor {
    fn probe(&self) -> Result<Option<PhysicalInterface>, PlatformError> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        Ok(self.current.lock().unwrap().clone())
    }

    fn watch(
        &self,
        sink: Arc<dyn NetworkEventSink>,
        _interval: Duration,
    ) -> Result<MonitorHandle, PlatformError> {
        let mut handle = MonitorHandle::inert();
        let subscription = Arc::new(MockSubscription {
            sink,
            stop: Arc::clone(&handle.stop),
        });
        self.subscriptions
            .lock()
            .unwrap()
            .push(Arc::downgrade(&subscription));
        handle.mock_subscription = Some(subscription);
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn clock_jump_requires_wall_time_to_exceed_monotonic_time_by_more_than_threshold() {
        let wall = SystemTime::UNIX_EPOCH;
        let mono = Instant::now();
        let mut detector = ClockJumpWakeDetector::default();
        assert!(!detector.check(wall, mono));
        assert!(!detector.check(wall + Duration::from_secs(1), mono + Duration::from_secs(1)));
        assert!(!detector.check(wall + Duration::from_secs(6), mono + Duration::from_secs(1)));
        assert!(detector.check(
            wall + Duration::from_secs(12),
            mono + Duration::from_secs(1)
        ));
        assert!(!detector.check(
            wall + Duration::from_secs(13),
            mono + Duration::from_secs(2)
        ));
    }

    #[test]
    fn clock_jump_does_not_report_rollback_and_updates_baseline() {
        let wall = SystemTime::UNIX_EPOCH;
        let mono = Instant::now();
        let mut detector = ClockJumpWakeDetector::default();
        assert!(!detector.check(wall + Duration::from_secs(60), mono));
        assert!(!detector.check(wall, mono + Duration::from_secs(1)));
        assert!(detector.check(wall + Duration::from_secs(6), mono + Duration::from_secs(1)));
    }

    use super::*;

    const ROUTE_DEFAULT: &str = "   route to: default\n\
                                 destination: default\n\
                                        mask: default\n\
                                     gateway: 192.168.1.1\n\
                                   interface: en0\n\
                                       flags: <UP,GATEWAY,DONE,STATIC>\n";

    const ROUTE_CELLULAR: &str = "   route to: default\n\
                                      gateway: 10.64.64.64\n\
                                   interface: pdp_ip0\n";

    const IFCONFIG_EN0: &str =
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                                \tether aa:bb:cc:dd:ee:ff\n\
                                \tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255\n\
                                \tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x4\n";

    const HARDWARE_PORTS: &str = "Hardware Port: Wi-Fi\n\
                                  Device: en0\n\
                                  Ethernet Address: aa:bb:cc:dd:ee:ff\n\
                                  \n\
                                  Hardware Port: Ethernet\n\
                                  Device: en5\n\
                                  Ethernet Address: 11:22:33:44:55:66\n";

    fn wifi() -> PhysicalInterface {
        PhysicalInterface::new(
            "en0",
            4,
            InterfaceKind::Wifi,
            Some("192.168.1.5".parse().unwrap()),
        )
    }

    fn cellular() -> PhysicalInterface {
        PhysicalInterface::new(
            "pdp_ip0",
            9,
            InterfaceKind::Cellular,
            Some("10.64.64.10".parse().unwrap()),
        )
    }

    #[test]
    fn parses_default_route_interface() {
        assert_eq!(
            parse_default_route_interface(ROUTE_DEFAULT).as_deref(),
            Some("en0")
        );
        assert_eq!(
            parse_default_route_interface(ROUTE_CELLULAR).as_deref(),
            Some("pdp_ip0")
        );
        assert_eq!(parse_default_route_interface("no route"), None);
        assert_eq!(parse_default_route_interface("  interface:   \n"), None);
    }

    #[test]
    fn parses_ifconfig_ipv4_only() {
        assert_eq!(
            parse_ifconfig_inet(IFCONFIG_EN0),
            Some("192.168.1.5".parse().unwrap())
        );
        assert_eq!(
            parse_ifconfig_inet("en0: flags=1\n\tinet6 fe80::1%en0\n"),
            None
        );
    }

    #[test]
    fn parses_hardware_ports_and_kind() {
        let pairs = parse_hardware_ports(HARDWARE_PORTS);
        assert_eq!(
            pairs,
            vec![
                ("Wi-Fi".to_owned(), "en0".to_owned()),
                ("Ethernet".to_owned(), "en5".to_owned())
            ]
        );
        assert_eq!(
            hardware_port_kind(HARDWARE_PORTS, "en0"),
            InterfaceKind::Wifi
        );
        assert_eq!(
            hardware_port_kind(HARDWARE_PORTS, "en5"),
            InterfaceKind::Wired
        );
        assert_eq!(
            hardware_port_kind(HARDWARE_PORTS, "en9"),
            InterfaceKind::Other
        );
    }

    #[test]
    fn port_labels_map_to_kinds() {
        assert_eq!(kind_for_port_label("Wi-Fi"), InterfaceKind::Wifi);
        assert_eq!(kind_for_port_label("iPhone USB"), InterfaceKind::Cellular);
        assert_eq!(
            kind_for_port_label("Thunderbolt Ethernet"),
            InterfaceKind::Wired
        );
        assert_eq!(kind_for_port_label("Bridge"), InterfaceKind::Other);
        assert!(InterfaceKind::Wifi.is_physical());
        assert!(!InterfaceKind::Other.is_physical());
    }

    #[test]
    fn probe_uses_route_and_ifconfig_output() {
        let exec = Arc::new(ScriptedExecutor::new(vec![
            Ok(ROUTE_DEFAULT.to_owned()),
            Ok(IFCONFIG_EN0.to_owned()),
            Ok(HARDWARE_PORTS.to_owned()),
        ]));
        let monitor = MacNetworkMonitor::with_executor(exec);
        let interface = monitor.probe().unwrap().unwrap();
        assert_eq!(interface.name, "en0");
        assert_eq!(interface.kind, InterfaceKind::Wifi);
        assert_eq!(interface.address, Some("192.168.1.5".parse().unwrap()));
        assert_eq!(interface.display(), "en0 (wifi 192.168.1.5)");
        if cfg!(target_os = "macos") {
            // 真实 if_nametoindex(en0) 在无 en0 的机器上也可能为 0，这里只要求不 panic。
            let _ = interface.index;
        }
    }

    #[test]
    fn ifconfig_failure_does_not_publish_an_interface_change() {
        let exec = Arc::new(ScriptedExecutor::new(vec![
            Ok(ROUTE_DEFAULT.to_owned()),
            Ok(IFCONFIG_EN0.to_owned()),
            Ok(HARDWARE_PORTS.to_owned()),
            Ok(ROUTE_DEFAULT.to_owned()),
            Err(PlatformError::Unsupported("ifconfig failed".into())),
        ]));
        let log = Arc::new(RecoveryLog::new());
        let supervisor = RecoverySupervisor::new(
            Arc::new(MacNetworkMonitor::with_executor(exec)),
            log.clone(),
        );
        let before = supervisor.snapshot().interface.unwrap();
        assert!(supervisor.refresh().is_err());
        assert_eq!(supervisor.snapshot().interface, Some(before));
        assert!(log.reprobes().is_empty());
    }

    #[test]
    fn probe_reports_no_interface_without_default_route() {
        let exec = Arc::new(ScriptedExecutor::new(vec![Ok("no route\n".to_owned())]));
        let monitor = MacNetworkMonitor::with_executor(exec);
        assert_eq!(monitor.probe().unwrap(), None);
    }

    #[test]
    fn wifi_to_cellular_refreshes_index_and_reprobes() {
        let monitor = Arc::new(MockNetworkMonitor::new(Some(wifi())));
        let log = Arc::new(RecoveryLog::new());
        let supervisor = RecoverySupervisor::new(monitor.clone(), log.clone());
        assert_eq!(supervisor.snapshot().interface, Some(wifi()));

        // 物理切网：探测结果变成 5G，事件由监听线程送达。
        monitor.set_current(Some(cellular()));
        assert!(supervisor.refresh().unwrap());
        let snapshot = supervisor.snapshot();
        assert_eq!(snapshot.interface, Some(cellular()));
        assert_eq!(snapshot.epoch, 1);
        assert_eq!(snapshot.refreshes, 1);
        assert_eq!(snapshot.reprobes, 1);
        assert_eq!(log.refreshes(), vec![Some(cellular())]);
        assert_eq!(log.reprobes(), vec!["interface-changed".to_owned()]);

        // 重复事件不重复回调，避免抖动引发重连风暴。
        assert!(!supervisor.refresh().unwrap());
        assert_eq!(supervisor.snapshot().epoch, 1);
    }

    #[test]
    fn wake_forces_refresh_even_when_interface_is_unchanged() {
        let monitor = Arc::new(MockNetworkMonitor::new(Some(wifi())));
        let log = Arc::new(RecoveryLog::new());
        let supervisor = RecoverySupervisor::new(monitor, log.clone());

        let probes_before = supervisor.snapshot().epoch;
        assert!(supervisor.handle_event(NetworkEvent::Wake));
        assert_eq!(supervisor.snapshot().epoch, probes_before + 1);
        assert_eq!(log.refreshes(), vec![Some(wifi())]);
        assert_eq!(log.reprobes(), vec!["wake".to_owned()]);
    }

    #[test]
    fn dropping_handle_wakes_and_joins_monitor_thread() {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (ready, started) = std::sync::mpsc::channel();
        let (finished, exited) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            ready.send(()).unwrap();
            while !thread_stop.load(Ordering::SeqCst) {
                std::thread::park();
            }
            finished.send(()).unwrap();
        });
        let handle = MonitorHandle::with_thread(stop, thread);

        started.recv().unwrap();
        drop(handle);
        assert_eq!(exited.try_recv(), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn system_probe_times_out_a_sleeping_command() {
        let started = std::time::Instant::now();
        let err = crate::process::SystemExecutor
            .run_cancellable(
                "sleep",
                &["10".into()],
                Duration::from_millis(50),
                &AtomicBool::new(false),
            )
            .unwrap_err();
        assert!(matches!(err, PlatformError::Command { message, .. } if message == "timed out"));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_reaps_the_child() {
        use crate::process::CommandExecutor;
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let executor = crate::process::SystemExecutor;
        let err = executor.run_cancellable(
            "/bin/sh",
            &[
                "-c".into(),
                r#"printf '%s' "$$" > "$1"; exec /bin/sleep 10"#.into(),
                "test".into(),
                pid_file.to_str().unwrap().into(),
            ],
            Duration::from_millis(500),
            &AtomicBool::new(false),
        ).unwrap_err();
        assert!(matches!(err, PlatformError::Command { message, .. } if message == "timed out"));
        let pid = std::fs::read_to_string(pid_file).unwrap();
        assert!(pid.parse::<u32>().unwrap() > 1);
        assert!(matches!(
            executor.run("/bin/sh", &["-c".into(), r#"kill -0 "$1""#.into(), "test".into(), pid]),
            Err(PlatformError::Command { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dropping_mac_monitor_cancels_and_joins_an_in_flight_probe() {
        struct SleepingProbe {
            ready: std::path::PathBuf,
            cancelled: std::sync::mpsc::Sender<bool>,
        }
        impl CommandExecutor for SleepingProbe {
            fn run(&self, _: &str, _: &[String]) -> Result<String, PlatformError> {
                panic!("monitor must use cancellable execution");
            }

            fn run_cancellable(
                &self,
                program: &str,
                _: &[String],
                timeout: Duration,
                stop: &AtomicBool,
            ) -> Result<String, PlatformError> {
                assert_eq!(program, "route");
                let result = crate::process::SystemExecutor.run_cancellable(
                    "/bin/sh",
                    &[
                        "-c".into(),
                        r#"echo $$ > "$1"; exec sleep 10"#.into(),
                        "netmon-test".into(),
                        self.ready.to_str().unwrap().into(),
                    ],
                    timeout,
                    stop,
                );
                let cancelled = matches!(
                    &result,
                    Err(PlatformError::Command { message, .. }) if message == "cancelled"
                );
                self.cancelled.send(cancelled).unwrap();
                result
            }
        }

        struct NoEvents;
        impl NetworkEventSink for NoEvents {
            fn on_event(&self, event: NetworkEvent) {
                panic!("unexpected network event: {event:?}");
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("probe-pid");
        let (cancelled, result) = std::sync::mpsc::channel();
        let monitor = MacNetworkMonitor::with_executor(Arc::new(SleepingProbe {
            ready: ready.clone(),
            cancelled,
        }));
        let handle = monitor
            .watch(Arc::new(NoEvents), DEFAULT_POLL_INTERVAL)
            .unwrap();
        let started = std::time::Instant::now();
        let pid = loop {
            if let Ok(pid) = std::fs::read_to_string(&ready) {
                if let Ok(pid) = pid.trim().parse::<u32>() {
                    break pid;
                }
            }
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "probe did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        };

        let started = std::time::Instant::now();
        drop(handle);
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(result.try_recv(), Ok(true));
        let status = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"kill -0 "$1" 2>/dev/null"#,
                "netmon-test",
                &pid.to_string(),
            ])
            .status()
            .unwrap();
        assert!(!status.success(), "probe process is still present");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_power_run_loop_starts_and_stops_with_watch_handle() {
        struct IgnoreEvents;
        impl NetworkEventSink for IgnoreEvents {
            fn on_event(&self, _: NetworkEvent) {}
        }

        let monitor = MacNetworkMonitor::with_executor(Arc::new(ScriptedExecutor::new(vec![])));
        let handle = monitor
            .watch(Arc::new(IgnoreEvents), Duration::from_secs(60))
            .unwrap();
        let run_loop = Arc::clone(handle.power_run_loop.as_ref().unwrap());
        let start = Instant::now();
        while !run_loop.is_running() {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "IOKit listener did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let stop = Instant::now();
        drop(handle);
        assert!(stop.elapsed() < Duration::from_secs(1));
        assert!(!run_loop.is_running());
    }

    #[test]
    fn watch_delivers_events_to_supervisor() {
        let monitor = Arc::new(MockNetworkMonitor::new(Some(wifi())));
        let log = Arc::new(RecoveryLog::new());
        let supervisor = Arc::new(RecoverySupervisor::new(monitor.clone(), log.clone()));
        let handle = supervisor.start(Duration::from_millis(10)).unwrap();
        assert_eq!(monitor.subscribers(), 1);

        monitor.set_current(Some(cellular()));
        monitor.emit(NetworkEvent::InterfaceChanged {
            previous: Some(wifi()),
            current: Some(cellular()),
        });
        assert_eq!(supervisor.snapshot().interface, Some(cellular()));

        monitor.emit(NetworkEvent::Wake);
        assert_eq!(
            log.reprobes(),
            vec!["interface-changed".to_owned(), "wake".to_owned()]
        );

        handle.stop();
        assert!(handle.is_stopped());
        drop(handle);
    }

    #[test]
    fn event_reasons_are_stable() {
        assert_eq!(NetworkEvent::Wake.reason(), "wake");
        assert_eq!(
            NetworkEvent::InterfaceChanged {
                previous: None,
                current: None
            }
            .reason(),
            "interface-changed"
        );
        assert_eq!(InterfaceKind::Wifi.as_str(), "wifi");
    }

    /// 按顺序返回预设 stdout 的执行器。
    struct ScriptedExecutor {
        results: Mutex<Vec<Result<String, PlatformError>>>,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl ScriptedExecutor {
        fn new(results: Vec<Result<String, PlatformError>>) -> Self {
            Self {
                results: Mutex::new(results),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandExecutor for ScriptedExecutor {
        fn run(&self, program: &str, args: &[String]) -> Result<String, PlatformError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.to_vec()));
            let mut results = self.results.lock().unwrap();
            if results.is_empty() {
                return Err(PlatformError::Unsupported("no scripted result".into()));
            }
            results.remove(0)
        }
    }

    #[test]
    fn parse_network_service_for_device_maps_active_and_skips_disabled() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
(*) Disabled LAN
(Hardware Port: Disabled LAN, Device: en8)

(1) AX88179A
(Hardware Port: AX88179A, Device: en7)

(2) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en8)

(3) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
";
        assert_eq!(
            parse_network_service_for_device(sample, "en8").as_deref(),
            Some("USB 10/100/1000 LAN")
        );
        assert_eq!(
            parse_network_service_for_device(sample, "en0").as_deref(),
            Some("Wi-Fi")
        );
        assert_eq!(parse_network_service_for_device(sample, "en99"), None);
    }

    #[test]
    fn parse_ip_addr_ipv4_finds_matching_linux_interface() {
        let sample = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever preferred_lft forever
3: et0    inet 10.144.0.1/24 scope global et0\\       valid_lft forever preferred_lft forever
";
        assert_eq!(
            parse_ip_addr_ipv4(sample, std::net::Ipv4Addr::new(10, 144, 0, 1)).as_deref(),
            Some("et0")
        );
        assert_eq!(
            parse_ip_addr_ipv4(sample, std::net::Ipv4Addr::new(192, 168, 1, 20)).as_deref(),
            Some("eth0")
        );
        assert_eq!(
            parse_ip_addr_ipv4(sample, std::net::Ipv4Addr::new(10, 144, 0, 99)),
            None
        );
    }

    #[test]
    fn parse_proc_net_route_default_picks_lowest_metric_up_route() {
        // 0101A8C0 in little-endian = 192.168.1.1; 0100000A = 10.0.0.1
        let gw1 = u32::from_ne_bytes([192, 168, 1, 1]);
        let gw2 = u32::from_ne_bytes([10, 0, 0, 1]);
        let sample = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
             tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\n\
             tun1\t00000000\t00000000\t0001\t0\t0\t0\n\
             eth1\t00000000\t{gw2:08X}\t0003\t0\t0\t200\t00000000\n\
             eth0\t00000000\t{gw1:08X}\t0003\t0\t0\t100\t00000000\n\
             et0\t0000900A\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
        );
        assert_eq!(
            parse_proc_net_route_default(&sample),
            Some(("eth0".to_owned(), Some(std::net::Ipv4Addr::new(192, 168, 1, 1))))
        );
    }

    #[test]
    fn parse_resolv_conf_nameservers_parses_and_deduplicates() {
        let sample = "\
# Generated by systemd-resolved
search example.local
nameserver 1.1.1.1 # primary
nameserver 8.8.8.8
nameserver 1.1.1.1
nameserver not-an-ip
";
        let addrs = parse_resolv_conf_nameservers(sample);
        assert_eq!(
            addrs,
            vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ]
        );
    }
}
