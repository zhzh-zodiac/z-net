//! 守护进程诊断日志开关与环形缓冲。
//!
//! 职责：
//! 1. 通过全局 `AtomicBool` 实时开关详细诊断日志（无需重启 `znetd`）；
//! 2. 维护内存环形缓冲（默认 600 条），供控制面 `logs` API 与 UI 直接查看；
//! 3. 开启诊断日志时同步追加写入日志文件（超过 5MB 自动轮转），便于离线排查。

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BUFFER_ENTRIES: usize = 600;
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_TAIL_LIMIT: usize = 200;

struct DiagnosticLogger {
    enabled: AtomicBool,
    log_path: RwLock<Option<PathBuf>>,
    entries: Mutex<VecDeque<String>>,
    file_lock: Mutex<()>,
}

impl DiagnosticLogger {
    fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            log_path: RwLock::new(None),
            entries: Mutex::new(VecDeque::with_capacity(MAX_BUFFER_ENTRIES)),
            file_lock: Mutex::new(()),
        }
    }
}

fn logger() -> &'static DiagnosticLogger {
    static LOGGER: OnceLock<DiagnosticLogger> = OnceLock::new();
    LOGGER.get_or_init(DiagnosticLogger::new)
}

/// 初始化诊断日志开关与落盘路径。
pub fn init(enabled: bool, path: Option<PathBuf>) {
    let inst = logger();
    inst.enabled.store(enabled, Ordering::Relaxed);
    if let Ok(mut guard) = inst.log_path.write() {
        *guard = path;
    }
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
    logger().log_path.read().ok().and_then(|g| g.clone())
}

/// 读取最近 `limit` 条日志。
pub fn recent(limit: Option<usize>) -> Vec<String> {
    let max = limit.unwrap_or(DEFAULT_TAIL_LIMIT).clamp(1, MAX_BUFFER_ENTRIES);
    let Ok(guard) = logger().entries.lock() else {
        return Vec::new();
    };
    let start = guard.len().saturating_sub(max);
    guard.iter().skip(start).cloned().collect()
}

/// 清空内存日志缓冲；若已配置日志文件则同步清空。
pub fn clear() {
    let inst = logger();
    if let Ok(mut guard) = inst.entries.lock() {
        guard.clear();
    }
    if let Some(path) = log_path() {
        if let Ok(_lock) = inst.file_lock.lock() {
            let _ = OpenOptions::new().write(true).truncate(true).open(&path);
        }
    }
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

/// 始终记录 `WARN`（写入内存缓冲，开启诊断日志时同步落盘）。
pub fn warn(tag: &str, message: impl AsRef<str>) {
    push_entry("WARN", tag, message.as_ref(), is_enabled());
}

/// 始终记录 `ERROR`（写入内存缓冲，开启诊断日志时同步落盘）。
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
    if let Ok(mut guard) = inst.entries.lock() {
        if guard.len() >= MAX_BUFFER_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(line.clone());
    }
    if write_to_file {
        if let Some(path) = log_path() {
            append_line(&inst.file_lock, &path, &line);
        } else {
            eprintln!("{line}");
        }
    }
}

fn append_line(lock: &Mutex<()>, path: &Path, line: &str) {
    let Ok(_guard) = lock.lock() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= MAX_LOG_FILE_BYTES {
            let rotated = path.with_extension("log.old");
            let _ = fs::rename(path, rotated);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{line}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }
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
mod tests {
    use super::*;

    #[test]
    fn toggle_and_ring_buffer_work() {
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
        let lines = recent(Some(10));
        assert!(lines.iter().any(|l| l.contains("visible-line")));
        assert!(fs::read_to_string(&file)
            .unwrap_or_default()
            .contains("visible-line"));

        clear();
        assert!(!recent(Some(600)).iter().any(|l| l.contains("visible-line")));
        set_enabled(false);
        let _ = fs::remove_dir_all(&dir);
    }
}
