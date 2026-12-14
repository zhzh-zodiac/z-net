//! 守护进程诊断日志开关与环形缓冲。
//!
//! 职责：
//! 1. 通过全局 `AtomicBool` 实时开关详细诊断日志（无需重启 `znetd`）；
//! 2. 维护内存环形缓冲（默认 600 条），供控制面 `logs` API 与 UI 直接查看；
//! 3. 异步写入操作审计、告警生命周期以及已启用的诊断日志，文件按 5MB 轮转。

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_BUFFER_ENTRIES: usize = 600;
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_TAIL_LIMIT: usize = 200;
const QUEUE_LIMIT: usize = 1024;
const AUDIT_RESERVE: usize = 128;

enum WriteCommand {
    Append(PathBuf, String),
    Clear(PathBuf),
    Flush(mpsc::Sender<()>),
}

struct LogState {
    path: Option<PathBuf>,
    entries: VecDeque<String>,
}

struct DiagnosticLogger {
    enabled: AtomicBool,
    state: Mutex<LogState>,
    writer: mpsc::SyncSender<WriteCommand>,
    pending_appends: Arc<AtomicUsize>,
    dropped: AtomicU64,
}

static WRITE_FAILURES: AtomicU64 = AtomicU64::new(0);

impl DiagnosticLogger {
    fn new() -> Self {
        let (writer, receiver) = mpsc::sync_channel(QUEUE_LIMIT);
        let pending_appends = Arc::new(AtomicUsize::new(0));
        let pending = pending_appends.clone();
        std::thread::Builder::new()
            .name("znet-log-writer".into())
            .spawn(move || {
                for command in receiver {
                    let result = match command {
                        WriteCommand::Append(path, line) => {
                            pending.fetch_sub(1, Ordering::Relaxed);
                            append_line(&path, &line)
                        }
                        WriteCommand::Clear(path) => clear_files(&path),
                        WriteCommand::Flush(done) => {
                            let _ = done.send(());
                            continue;
                        }
                    };
                    if result.is_err() {
                        WRITE_FAILURES.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
            .expect("start log writer");
        Self {
            enabled: AtomicBool::new(false),
            state: Mutex::new(LogState {
                path: None,
                entries: VecDeque::with_capacity(MAX_BUFFER_ENTRIES),
            }),
            writer,
            pending_appends,
            dropped: AtomicU64::new(0),
        }
    }

    // LogState serializes appends with clear commands and reserves room for audit traffic.
    fn enqueue_append(&self, path: PathBuf, line: String, always_on: bool) {
        if !always_on && self.pending_appends.load(Ordering::Relaxed) >= QUEUE_LIMIT - AUDIT_RESERVE
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.pending_appends.fetch_add(1, Ordering::Relaxed);
        if !self.enqueue(WriteCommand::Append(path, line)) {
            self.pending_appends.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn enqueue(&self, command: WriteCommand) -> bool {
        if self.writer.try_send(command).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

fn logger() -> &'static DiagnosticLogger {
    static LOGGER: OnceLock<DiagnosticLogger> = OnceLock::new();
    LOGGER.get_or_init(DiagnosticLogger::new)
}

pub fn write_counters() -> (u64, u64) {
    (
        logger().dropped.load(Ordering::Relaxed),
        WRITE_FAILURES.load(Ordering::Relaxed),
    )
}

/// Wait for previously accepted commands, with a deadline even if the writer stalls.
pub fn flush(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let (done, completion) = mpsc::channel();
    let mut command = WriteCommand::Flush(done);
    loop {
        match logger().writer.try_send(command) {
            Ok(()) => {
                return completion
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .is_ok()
            }
            Err(mpsc::TrySendError::Full(pending)) if Instant::now() < deadline => {
                command = pending;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return false,
        }
    }
}

/// 初始化诊断日志开关与落盘路径。
pub fn init(enabled: bool, path: Option<PathBuf>) {
    let inst = logger();
    inst.enabled.store(enabled, Ordering::Relaxed);
    inst.state.lock().unwrap().path = path;
    if enabled {
        record("INFO", "logging", "diagnostic logging enabled at startup");
    }
}

/// 实时切换诊断日志开关。
pub fn set_enabled(enabled: bool) {
    let inst = logger();
    let prev = inst.enabled.swap(enabled, Ordering::Relaxed);
    if enabled {
        record("INFO", "logging", "diagnostic logging turned ON");
    } else if prev {
        // 留下一条关闭记录后停止记录详细日志。
        push_entry("INFO", "logging", "diagnostic logging turned OFF", true);
    }
}

/// 当前诊断日志是否已开启。
pub fn is_enabled() -> bool {
    logger().enabled.load(Ordering::Relaxed)
}

/// 当前诊断日志文件路径（如已配置）。
pub fn log_path() -> Option<PathBuf> {
    logger().state.lock().unwrap().path.clone()
}

/// 读取最近 `limit` 条日志。
pub fn recent(limit: Option<usize>) -> Vec<String> {
    let max = limit
        .unwrap_or(DEFAULT_TAIL_LIMIT)
        .clamp(1, MAX_BUFFER_ENTRIES);
    let Ok(guard) = logger().state.lock() else {
        return Vec::new();
    };
    let start = guard.entries.len().saturating_sub(max);
    guard.entries.iter().skip(start).cloned().collect()
}

/// Queue a clear in the same order as appends.
pub fn clear() -> bool {
    let inst = logger();
    let mut state = inst.state.lock().unwrap();
    if let Some(path) = &state.path {
        if !inst.enqueue(WriteCommand::Clear(path.clone())) {
            return false;
        }
    }
    state.entries.clear();
    true
}

/// Record an always-on event. Callers construct messages from allowlisted fields.
pub fn audit(tag: &str, message: impl AsRef<str>) {
    let (level, tag) = match tag {
        "diag" => ("diag", "lifecycle"),
        _ => ("audit", "control"),
    };
    let message = message.as_ref();
    let mut escaped = String::with_capacity(message.len().min(2048));
    for ch in message.chars().take(2048) {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            escaped.extend(ch.escape_unicode());
        } else {
            escaped.push(ch);
        }
    }
    push_entry(level, tag, &escaped, true);
}

/// 仅在诊断日志开启时记录 `DEBUG` 级信息（热路径低开销）。
pub fn debug(tag: &str, message: impl AsRef<str>) {
    if is_enabled() {
        push_entry("DEBUG", tag, message.as_ref(), true);
    }
}

/// 仅在诊断日志开启时记录 `INFO` 级信息。
pub fn info(tag: &str, message: impl AsRef<str>) {
    if is_enabled() {
        push_entry("INFO", tag, message.as_ref(), true);
    }
}

/// 始终记录 `WARN`（写入内存缓冲，开启诊断日志时异步落盘）。
pub fn warn(tag: &str, message: impl AsRef<str>) {
    push_entry("WARN", tag, message.as_ref(), is_enabled());
}

/// 始终记录 `ERROR`（写入内存缓冲，开启诊断日志时异步落盘）。
pub fn error(tag: &str, message: impl AsRef<str>) {
    push_entry("ERROR", tag, message.as_ref(), is_enabled());
}

/// 无论开关状态都记录并按开关决定是否落盘。
fn record(level: &str, tag: &str, message: &str) {
    push_entry(level, tag, message, true);
}

fn push_entry(level: &str, tag: &str, message: &str, write_to_file: bool) {
    let line = format!("{} [{}] [{}] {}", format_timestamp(), level, tag, message);
    let inst = logger();
    let mut state = inst.state.lock().unwrap();
    if state.entries.len() >= MAX_BUFFER_ENTRIES {
        state.entries.pop_front();
    }
    state.entries.push_back(line.clone());
    if write_to_file {
        if let Some(path) = &state.path {
            inst.enqueue_append(path.clone(), line, matches!(level, "audit" | "diag"));
        }
    }
}

fn clear_files(path: &Path) -> std::io::Result<()> {
    match OpenOptions::new().write(true).truncate(true).open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match fs::remove_file(path.with_extension("log.old")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(path)
        .is_ok_and(|meta| meta.len() > 0 && meta.len() + line.len() as u64 + 1 > MAX_LOG_FILE_BYTES)
    {
        fs::rename(path, path.with_extension("log.old"))?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    writeln!(options.open(path)?, "{line}")
}

fn format_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    // 转为 UTC 日期时间（YYYY-MM-DD HH:MM:SS.mmmZ），零外部依赖。
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant 算法：Unix 纪元天数转公历 (year, month, day)。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
pub(crate) static TEST_LOG_STATE: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_and_ring_buffer_work() {
        let _guard = TEST_LOG_STATE.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("znet-log-test-{}", std::process::id()));
        let file = dir.join("znetd.log");
        init(false, Some(file.clone()));
        clear();
        debug("test", "should-not-appear");
        // 其他测试会并行写入全局缓冲（warn/error 无条件入队），这里只断言自己的日志行。
        assert!(!recent(Some(600)).iter().any(|l| l.contains("should-not-appear")));

        set_enabled(true);
        assert!(is_enabled());
        debug("test", "visible-line");
        let lines = recent(None);
        assert!(lines.iter().any(|l| l.contains("visible-line")));
        assert!(flush(Duration::from_secs(2)));
        assert!(fs::read_to_string(&file)
            .unwrap_or_default()
            .contains("visible-line"));

        clear();
        assert!(!recent(Some(600)).iter().any(|l| l.contains("visible-line")));
        set_enabled(false);
        audit("audit", "always-on\ninjected");
        assert!(flush(Duration::from_secs(2)));
        let contents = fs::read_to_string(&file).unwrap();
        assert!(contents.contains("[audit] [control] always-on\\u{a}injected"));
        OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(MAX_LOG_FILE_BYTES)
            .unwrap();
        audit("diag", "rotate-event");
        assert!(flush(Duration::from_secs(2)));
        assert_eq!(
            fs::metadata(file.with_extension("log.old")).unwrap().len(),
            MAX_LOG_FILE_BYTES
        );
        assert!(fs::read_to_string(&file)
            .unwrap()
            .contains("[diag] [lifecycle] rotate-event"));
        assert!(clear());
        audit("audit", "after-clear");
        assert!(flush(Duration::from_secs(2)));
        let contents = fs::read_to_string(&file).unwrap();
        assert!(contents.contains("after-clear"));
        assert!(!contents.contains("rotate-event"));
        assert!(!file.with_extension("log.old").exists());
        init(false, None);
        let _ = fs::remove_dir_all(&dir);
    }
}
