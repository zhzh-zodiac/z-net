//! SQLite WAL 持久化存储：分钟/小时/天三级分桶、批量刷盘、TTL 清理与磁盘配额保护。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use super::{
    HistoryPoint, MetricDimension, MetricsConfig, ResetTarget, TimeRange, TrafficOrigin,
    OTHER_BUCKET_KEY,
};

impl TimeRange {
    pub(crate) fn since(self, now_ts: u64) -> u64 {
        match self {
            TimeRange::Today => align_day(now_ts),
            TimeRange::Hour1 => now_ts.saturating_sub(3600),
            TimeRange::Hours24 => now_ts.saturating_sub(86400),
            TimeRange::Days7 => now_ts.saturating_sub(7 * 86400),
            TimeRange::Days30 => now_ts.saturating_sub(30 * 86400),
            TimeRange::Session => now_ts,
        }
    }
}

const SCHEMA_VERSION: &str = "1";

/// 单条分钟级增量记录。
#[derive(Debug, Clone)]
pub struct MinutelyDelta {
    pub bucket_ts: u64,
    pub scope_type: String,
    pub scope_key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub peak_up_bps: u64,
    pub peak_down_bps: u64,
    pub conn_count: u64,
}

/// 单条小时级维度增量记录。
#[derive(Debug, Clone)]
pub struct HourlyDelta {
    pub bucket_ts: u64,
    pub dim_type: MetricDimension,
    pub dim_key: String,
    pub outbound: String,
    pub origin: TrafficOrigin,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub fail_count: u64,
}

/// 单条线路计费增量。
#[derive(Debug, Clone)]
pub struct OutboundBillingDelta {
    pub outbound: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// 一次批量刷盘的载荷。
#[derive(Debug, Default)]
pub struct FlushBatch {
    pub now_ts: u64,
    pub minutely: Vec<MinutelyDelta>,
    pub hourly: Vec<HourlyDelta>,
    pub billing: Vec<OutboundBillingDelta>,
}

impl FlushBatch {
    pub fn is_empty(&self) -> bool {
        self.minutely.is_empty() && self.hourly.is_empty() && self.billing.is_empty()
    }
}

/// 数据库查询出的维度聚合行。
#[derive(Debug, Clone, Default)]
pub struct StoredBreakdownRow {
    pub key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub fail_count: u64,
    pub primary_outbound: Option<String>,
}

/// 线路计费累计快照。
#[derive(Debug, Clone, Copy, Default)]
pub struct OutboundBillingCounter {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub reset_at: u64,
}

/// SQLite WAL 存储封装。
pub struct MetricsStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl MetricsStore {
    /// 打开或新建 SQLite 数据库，开启 WAL 与增量 Vacuum。
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(&path)?;
        Self::init_connection(&conn)?;
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    /// 打开内存数据库（单测用）。
    #[cfg(test)]
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(&conn)?;
        Ok(Self {
            path: PathBuf::new(),
            conn: Mutex::new(conn),
        })
    }

    fn init_connection(conn: &Connection) -> rusqlite::Result<()> {
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 3000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS traffic_minutely (
                bucket_ts     INTEGER NOT NULL,
                scope_type    TEXT    NOT NULL,
                scope_key     TEXT    NOT NULL,
                bytes_up      INTEGER NOT NULL DEFAULT 0,
                bytes_down    INTEGER NOT NULL DEFAULT 0,
                peak_up_bps   INTEGER NOT NULL DEFAULT 0,
                peak_down_bps INTEGER NOT NULL DEFAULT 0,
                conn_count    INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_ts, scope_type, scope_key)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS traffic_hourly (
                bucket_ts  INTEGER NOT NULL,
                dim_type   TEXT    NOT NULL,
                dim_key    TEXT    NOT NULL,
                outbound   TEXT    NOT NULL DEFAULT '',
                origin     TEXT    NOT NULL DEFAULT 'local',
                bytes_up   INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_ts, dim_type, dim_key, outbound, origin)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS traffic_daily (
                day_ts     INTEGER NOT NULL,
                dim_type   TEXT    NOT NULL,
                dim_key    TEXT    NOT NULL,
                origin     TEXT    NOT NULL DEFAULT 'local',
                bytes_up   INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day_ts, dim_type, dim_key, origin)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS outbound_billing_counters (
                outbound   TEXT    PRIMARY KEY,
                bytes_up   INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                reset_at   INTEGER NOT NULL
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            ) WITHOUT ROWID;
            ",
        )?;

        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SCHEMA_VERSION],
        )?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub(crate) fn test_connection(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    /// 单事务批量刷盘。
    pub fn flush_batch(&self, batch: &FlushBatch) -> rusqlite::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        if !batch.minutely.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO traffic_minutely
                    (bucket_ts, scope_type, scope_key, bytes_up, bytes_down, peak_up_bps, peak_down_bps, conn_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(bucket_ts, scope_type, scope_key) DO UPDATE SET
                    bytes_up      = bytes_up + excluded.bytes_up,
                    bytes_down    = bytes_down + excluded.bytes_down,
                    peak_up_bps   = MAX(peak_up_bps, excluded.peak_up_bps),
                    peak_down_bps = MAX(peak_down_bps, excluded.peak_down_bps),
                    conn_count    = conn_count + excluded.conn_count",
            )?;
            for row in &batch.minutely {
                stmt.execute(params![
                    row.bucket_ts as i64,
                    row.scope_type,
                    row.scope_key,
                    row.bytes_up as i64,
                    row.bytes_down as i64,
                    row.peak_up_bps as i64,
                    row.peak_down_bps as i64,
                    row.conn_count as i64,
                ])?;
            }
        }

        if !batch.hourly.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO traffic_hourly
                    (bucket_ts, dim_type, dim_key, outbound, origin, bytes_up, bytes_down, conn_count, fail_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(bucket_ts, dim_type, dim_key, outbound, origin) DO UPDATE SET
                    bytes_up   = bytes_up + excluded.bytes_up,
                    bytes_down = bytes_down + excluded.bytes_down,
                    conn_count = conn_count + excluded.conn_count,
                    fail_count = fail_count + excluded.fail_count",
            )?;
            for row in &batch.hourly {
                stmt.execute(params![
                    row.bucket_ts as i64,
                    row.dim_type.as_str(),
                    row.dim_key,
                    row.outbound,
                    row.origin.as_str(),
                    row.bytes_up as i64,
                    row.bytes_down as i64,
                    row.conn_count as i64,
                    row.fail_count as i64,
                ])?;
            }
        }

        if !batch.billing.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO outbound_billing_counters (outbound, bytes_up, bytes_down, reset_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(outbound) DO UPDATE SET
                    bytes_up   = bytes_up + excluded.bytes_up,
                    bytes_down = bytes_down + excluded.bytes_down",
            )?;
            for row in &batch.billing {
                stmt.execute(params![
                    row.outbound,
                    row.bytes_up as i64,
                    row.bytes_down as i64,
                    batch.now_ts as i64,
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// 定时维护：小时表归档到天表（仅补齐未归档的完整天）+ TTL 过期删除 + 磁盘配额保护 + 增量 Vacuum。
    pub fn rollup_and_prune(&self, now_ts: u64, cfg: &MetricsConfig) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        // Existing days may be backed by only a partial set of hours from an older
        // rolling cutoff. Never replace those days, even at the deletion boundary.
        let rollup_cutoff = align_day(now_ts);
        tx.execute(
            "INSERT INTO traffic_daily (day_ts, dim_type, dim_key, origin, bytes_up, bytes_down, conn_count, fail_count)
             SELECT (bucket_ts - (bucket_ts % 86400)) AS day_ts,
                    dim_type,
                    dim_key,
                    origin,
                    SUM(bytes_up),
                    SUM(bytes_down),
                    SUM(conn_count),
                    SUM(fail_count)
             FROM traffic_hourly h
             WHERE bucket_ts < ?1 AND NOT EXISTS (
                 SELECT 1 FROM traffic_daily d WHERE d.day_ts = h.bucket_ts - h.bucket_ts % 86400
             )
             GROUP BY day_ts, dim_type, dim_key, origin",
            params![rollup_cutoff as i64],
        )?;

        // 2. 分层 TTL 清理。
        let minutely_cutoff =
            now_ts.saturating_sub(cfg.minutely_retention_hours.saturating_mul(3600));
        let hourly_cutoff =
            align_day(now_ts.saturating_sub(cfg.hourly_retention_days.saturating_mul(86400)));
        let daily_cutoff =
            align_day(now_ts.saturating_sub(cfg.daily_retention_days.saturating_mul(86400)));

        tx.execute(
            "DELETE FROM traffic_minutely WHERE bucket_ts < ?1",
            params![minutely_cutoff as i64],
        )?;
        tx.execute(
            "DELETE FROM traffic_hourly WHERE bucket_ts < ?1",
            params![hourly_cutoff as i64],
        )?;
        tx.execute(
            "DELETE FROM traffic_daily WHERE day_ts < ?1",
            params![daily_cutoff as i64],
        )?;

        tx.commit()?;

        // 3. 轻量增量空间回收 + WAL 截断。
        let _ =
            conn.execute_batch("PRAGMA incremental_vacuum(200); PRAGMA wal_checkpoint(TRUNCATE);");
        drop(conn);

        // 4. 磁盘体积硬配额保护（Quota Guard）。
        self.enforce_quota(now_ts, cfg)?;
        Ok(())
    }

    /// 磁盘硬配额保护：超过 `max_db_size_mb` 的 90% 时按优先级渐进裁剪。
    pub fn enforce_quota(&self, now_ts: u64, cfg: &MetricsConfig) -> rusqlite::Result<()> {
        if self.path.as_os_str().is_empty() || cfg.max_db_size_mb == 0 {
            return Ok(());
        }
        let max_bytes = cfg.max_db_size_mb.saturating_mul(1024 * 1024);
        let high_water = max_bytes * 9 / 10;
        if self.db_size_bytes() <= high_water {
            return Ok(());
        }

        let conn = self.conn.lock().unwrap();
        let _ =
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum(500);");
        drop(conn);
        if self.db_size_bytes() <= high_water {
            return Ok(());
        }

        // 降级 1：缩短分钟表到 6 小时。
        {
            let conn = self.conn.lock().unwrap();
            let cutoff = now_ts.saturating_sub(6 * 3600);
            conn.execute(
                "DELETE FROM traffic_minutely WHERE bucket_ts < ?1",
                params![cutoff as i64],
            )?;
            let _ = conn
                .execute_batch("PRAGMA incremental_vacuum(500); PRAGMA wal_checkpoint(TRUNCATE);");
        }
        if self.db_size_bytes() <= high_water {
            return Ok(());
        }

        // 降级 2：将 7 天前的小时表 domain/root_domain/ip 长尾全部压缩为 `_other`。
        {
            let mut conn = self.conn.lock().unwrap();
            let cutoff = now_ts.saturating_sub(7 * 86400);
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO traffic_hourly (bucket_ts, dim_type, dim_key, outbound, origin, bytes_up, bytes_down, conn_count, fail_count)
                 SELECT bucket_ts, dim_type, ?2, '', origin, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count)
                 FROM traffic_hourly
                 WHERE bucket_ts < ?1 AND dim_type IN ('domain', 'root_domain', 'ip') AND dim_key != ?2
                 GROUP BY bucket_ts, dim_type, origin
                 ON CONFLICT(bucket_ts, dim_type, dim_key, outbound, origin) DO UPDATE SET
                    bytes_up = bytes_up + excluded.bytes_up,
                    bytes_down = bytes_down + excluded.bytes_down,
                    conn_count = conn_count + excluded.conn_count,
                    fail_count = fail_count + excluded.fail_count",
                params![cutoff as i64, OTHER_BUCKET_KEY],
            )?;
            tx.execute(
                "DELETE FROM traffic_hourly
                 WHERE bucket_ts < ?1 AND dim_type IN ('domain', 'root_domain', 'ip') AND dim_key != ?2",
                params![cutoff as i64, OTHER_BUCKET_KEY],
            )?;
            tx.commit()?;
            let _ = conn
                .execute_batch("PRAGMA incremental_vacuum(1000); PRAGMA wal_checkpoint(TRUNCATE);");
        }
        if self.db_size_bytes() <= high_water {
            return Ok(());
        }

        // 降级 3：从最老日期开始逐批删除天表记录，直到落回 75% 水位以下。
        let low_water = max_bytes * 3 / 4;
        for _ in 0..16 {
            if self.db_size_bytes() <= low_water {
                break;
            }
            let conn = self.conn.lock().unwrap();
            let oldest: Option<i64> = conn
                .query_row("SELECT MIN(day_ts) FROM traffic_daily", [], |r| r.get(0))
                .optional()?
                .flatten();
            let Some(oldest_day) = oldest else {
                break;
            };
            conn.execute(
                "DELETE FROM traffic_daily WHERE day_ts <= ?1",
                params![oldest_day + 7 * 86400],
            )?;
            let _ = conn
                .execute_batch("PRAGMA incremental_vacuum(1000); PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }

    /// 返回当前数据库文件（含 `-wal` 和 `-shm`）的总磁盘占用字节数。
    pub fn db_size_bytes(&self) -> u64 {
        if self.path.as_os_str().is_empty() {
            return 0;
        }
        let main_len = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let mut wal_os = self.path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_len = std::fs::metadata(PathBuf::from(wal_os))
            .map(|m| m.len())
            .unwrap_or(0);
        main_len.saturating_add(wal_len)
    }

    /// 查询维度聚合排行（用于 `today` / `7d` / `30d`）。
    pub fn query_breakdown(
        &self,
        dim: MetricDimension,
        range: TimeRange,
        origin: Option<TrafficOrigin>,
        outbound: Option<&str>,
        now_ts: u64,
    ) -> rusqlite::Result<Vec<StoredBreakdownRow>> {
        let conn = self.conn.lock().unwrap();
        let since_ts = range.since(now_ts);

        // 30 天以内直接查 traffic_hourly（含今天最新数据），兼顾实时性与完整度。
        let sql = match (origin, outbound) {
            (Some(_), Some(_)) => {
                if dim == MetricDimension::Outbound {
                    "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 AND origin = ?3 AND dim_key = ?4 GROUP BY dim_key"
                } else {
                    "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 AND origin = ?3 AND outbound = ?4 GROUP BY dim_key"
                }
            }
            (None, Some(_)) => {
                if dim == MetricDimension::Outbound {
                    "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 AND dim_key = ?3 GROUP BY dim_key"
                } else {
                    "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 AND outbound = ?3 GROUP BY dim_key"
                }
            }
            (Some(_), None) => "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 AND origin = ?3 GROUP BY dim_key",
            (None, None) => "SELECT dim_key, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(fail_count), MAX(CASE WHEN outbound != '' THEN outbound ELSE NULL END) FROM traffic_hourly WHERE bucket_ts >= ?1 AND dim_type = ?2 GROUP BY dim_key",
        };

        let mut rows_out = Vec::new();
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<StoredBreakdownRow> {
            Ok(StoredBreakdownRow {
                key: r.get(0)?,
                bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                conn_count: r.get::<_, i64>(3)?.max(0) as u64,
                fail_count: r.get::<_, i64>(4)?.max(0) as u64,
                primary_outbound: r.get(5)?,
            })
        };

        if let (Some(orig), Some(ob)) = (origin, outbound) {
            let iter = stmt.query_map(
                params![since_ts as i64, dim.as_str(), orig.as_str(), ob],
                map_row,
            )?;
            for item in iter {
                rows_out.push(item?);
            }
        } else if let Some(ob) = outbound {
            let iter = stmt.query_map(params![since_ts as i64, dim.as_str(), ob], map_row)?;
            for item in iter {
                rows_out.push(item?);
            }
        } else if let Some(orig) = origin {
            let iter = stmt.query_map(
                params![since_ts as i64, dim.as_str(), orig.as_str()],
                map_row,
            )?;
            for item in iter {
                rows_out.push(item?);
            }
        } else {
            let iter = stmt.query_map(params![since_ts as i64, dim.as_str()], map_row)?;
            for item in iter {
                rows_out.push(item?);
            }
        }
        Ok(rows_out)
    }

    /// 查询历史时间序列。
    pub fn query_history(
        &self,
        scope_type: &str,
        scope_key: &str,
        range: TimeRange,
        now_ts: u64,
    ) -> rusqlite::Result<(u64, Vec<HistoryPoint>)> {
        let conn = self.conn.lock().unwrap();
        match range {
            TimeRange::Hour1 | TimeRange::Hours24 | TimeRange::Session => {
                let span = if matches!(range, TimeRange::Hour1) {
                    3600
                } else {
                    86400
                };
                let since = now_ts.saturating_sub(span);
                let mut stmt = conn.prepare(
                    "SELECT bucket_ts, bytes_up, bytes_down, peak_up_bps, peak_down_bps, conn_count
                     FROM traffic_minutely
                     WHERE bucket_ts >= ?1 AND scope_type = ?2 AND scope_key = ?3
                     ORDER BY bucket_ts ASC",
                )?;
                let mut pts = Vec::new();
                let iter = stmt.query_map(params![since as i64, scope_type, scope_key], |r| {
                    Ok(HistoryPoint {
                        bucket_ts: r.get::<_, i64>(0)?.max(0) as u64,
                        bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                        bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                        peak_up_bps: r.get::<_, i64>(3)?.max(0) as u64,
                        peak_down_bps: r.get::<_, i64>(4)?.max(0) as u64,
                        conn_count: r.get::<_, i64>(5)?.max(0) as u64,
                    })
                })?;
                for p in iter {
                    pts.push(p?);
                }
                Ok((60, pts))
            }
            TimeRange::Today | TimeRange::Days7 => {
                let since = if matches!(range, TimeRange::Today) {
                    align_day(now_ts)
                } else {
                    now_ts.saturating_sub(7 * 86400)
                };
                // 分钟表可按小时聚合以支持 host_phys / proxy_total / easytier，维度则查 hourly。
                if matches!(scope_type, "host_phys" | "proxy_total" | "easytier") {
                    let mut stmt = conn.prepare(
                        "SELECT (bucket_ts - (bucket_ts % 3600)) AS hr,
                                SUM(bytes_up), SUM(bytes_down), MAX(peak_up_bps), MAX(peak_down_bps), SUM(conn_count)
                         FROM traffic_minutely
                         WHERE bucket_ts >= ?1 AND scope_type = ?2 AND scope_key = ?3
                         GROUP BY hr ORDER BY hr ASC",
                    )?;
                    let mut pts = Vec::new();
                    let iter =
                        stmt.query_map(params![since as i64, scope_type, scope_key], |r| {
                            Ok(HistoryPoint {
                                bucket_ts: r.get::<_, i64>(0)?.max(0) as u64,
                                bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                                bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                                peak_up_bps: r.get::<_, i64>(3)?.max(0) as u64,
                                peak_down_bps: r.get::<_, i64>(4)?.max(0) as u64,
                                conn_count: r.get::<_, i64>(5)?.max(0) as u64,
                            })
                        })?;
                    for p in iter {
                        pts.push(p?);
                    }
                    Ok((3600, pts))
                } else {
                    let mut stmt = conn.prepare(
                        "SELECT bucket_ts, SUM(bytes_up), SUM(bytes_down), 0, 0, SUM(conn_count)
                         FROM traffic_hourly
                         WHERE bucket_ts >= ?1 AND dim_type = ?2 AND dim_key = ?3
                         GROUP BY bucket_ts ORDER BY bucket_ts ASC",
                    )?;
                    let mut pts = Vec::new();
                    let iter =
                        stmt.query_map(params![since as i64, scope_type, scope_key], |r| {
                            Ok(HistoryPoint {
                                bucket_ts: r.get::<_, i64>(0)?.max(0) as u64,
                                bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                                bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                                peak_up_bps: 0,
                                peak_down_bps: 0,
                                conn_count: r.get::<_, i64>(5)?.max(0) as u64,
                            })
                        })?;
                    for p in iter {
                        pts.push(p?);
                    }
                    Ok((3600, pts))
                }
            }
            TimeRange::Days30 => {
                let since = now_ts.saturating_sub(30 * 86400);
                let mut stmt = conn.prepare(
                    "SELECT (bucket_ts - (bucket_ts % 86400)) AS day_ts,
                            SUM(bytes_up), SUM(bytes_down), SUM(conn_count)
                     FROM traffic_hourly
                     WHERE bucket_ts >= ?1 AND dim_type = ?2 AND dim_key = ?3
                     GROUP BY day_ts ORDER BY day_ts ASC",
                )?;
                let mut pts = Vec::new();
                let iter = stmt.query_map(params![since as i64, scope_type, scope_key], |r| {
                    Ok(HistoryPoint {
                        bucket_ts: r.get::<_, i64>(0)?.max(0) as u64,
                        bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                        bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                        peak_up_bps: 0,
                        peak_down_bps: 0,
                        conn_count: r.get::<_, i64>(3)?.max(0) as u64,
                    })
                })?;
                for p in iter {
                    pts.push(p?);
                }
                Ok((86400, pts))
            }
        }
    }

    /// 读取全部线路可重置计费计数器。
    pub fn load_billing_counters(
        &self,
    ) -> rusqlite::Result<HashMap<String, OutboundBillingCounter>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT outbound, bytes_up, bytes_down, reset_at FROM outbound_billing_counters",
        )?;
        let mut map = HashMap::new();
        let iter = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                OutboundBillingCounter {
                    bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                    bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                    reset_at: r.get::<_, i64>(3)?.max(0) as u64,
                },
            ))
        })?;
        for item in iter {
            let (k, v) = item?;
            map.insert(k, v);
        }
        Ok(map)
    }

    /// 执行手动重置或清空。
    pub fn reset(
        &self,
        target: ResetTarget,
        key: Option<&str>,
        now_ts: u64,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().unwrap();
        match target {
            ResetTarget::ClosedConns => {}
            ResetTarget::OutboundCounter => {
                if let Some(outbound) = key.filter(|k| !k.trim().is_empty()) {
                    conn.execute(
                        "INSERT INTO outbound_billing_counters (outbound, bytes_up, bytes_down, reset_at)
                         VALUES (?1, 0, 0, ?2)
                         ON CONFLICT(outbound) DO UPDATE SET bytes_up = 0, bytes_down = 0, reset_at = excluded.reset_at",
                        params![outbound, now_ts as i64],
                    )?;
                }
            }
            ResetTarget::History => {
                conn.execute_batch(
                    "DELETE FROM traffic_minutely;
                     DELETE FROM traffic_hourly;
                     DELETE FROM traffic_daily;
                     PRAGMA wal_checkpoint(TRUNCATE);
                     VACUUM;",
                )?;
            }
            ResetTarget::All => {
                conn.execute_batch(
                    "DELETE FROM traffic_minutely;
                     DELETE FROM traffic_hourly;
                     DELETE FROM traffic_daily;
                     DELETE FROM outbound_billing_counters;
                     PRAGMA wal_checkpoint(TRUNCATE);
                     VACUUM;",
                )?;
            }
        }
        Ok(())
    }
}

#[inline]
pub fn align_minute(ts: u64) -> u64 {
    ts - (ts % 60)
}

#[inline]
pub fn align_hour(ts: u64) -> u64 {
    ts - (ts % 3600)
}

#[inline]
pub fn align_day(ts: u64) -> u64 {
    ts - (ts % 86400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_days_survive_rolling_hourly_retention_and_legacy_partial_hours() {
        let store = MetricsStore::open_in_memory().unwrap();
        let day = align_day(1_700_000_000);
        let cfg = MetricsConfig {
            hourly_retention_days: 2,
            ..Default::default()
        };
        let batch = FlushBatch {
            now_ts: day,
            hourly: (0..24)
                .map(|h| HourlyDelta {
                    bucket_ts: day + h * 3600,
                    dim_type: MetricDimension::Domain,
                    dim_key: "day.test".into(),
                    outbound: "line".into(),
                    origin: TrafficOrigin::Local,
                    bytes_up: 1,
                    bytes_down: 1,
                    conn_count: 1,
                    fail_count: 1,
                })
                .collect(),
            ..Default::default()
        };
        store.flush_batch(&batch).unwrap();
        for hours in [24, 48, 55, 70, 71, 72, 75] {
            store.rollup_and_prune(day + hours * 3600, &cfg).unwrap();
            let conn = store.test_connection();
            let total: i64 = conn
                .query_row(
                    "SELECT bytes_up FROM traffic_daily WHERE day_ts = ?1",
                    [day],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(total, 24, "maintenance hour {hours}");
            let remaining: i64 = conn
                .query_row("SELECT COUNT(*) FROM traffic_hourly", [], |r| r.get(0))
                .unwrap();
            if hours <= 70 {
                assert_eq!(remaining, 24);
            }
            if hours >= 72 {
                assert_eq!(remaining, 0);
            }
            if hours == 70 {
                conn.execute(
                    "DELETE FROM traffic_hourly WHERE bucket_ts < ?1",
                    [day + 12 * 3600],
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn flush_query_rollup_and_reset_roundtrip() {
        let store = MetricsStore::open_in_memory().unwrap();
        let day1_hr = 1_700_000_000u64 - (1_700_000_000u64 % 86400) + 3600;
        let now = day1_hr + 86400 + 7200; // next day

        let batch = FlushBatch {
            now_ts: day1_hr,
            minutely: vec![MinutelyDelta {
                bucket_ts: align_minute(now - 120),
                scope_type: "proxy_total".into(),
                scope_key: "all".into(),
                bytes_up: 1000,
                bytes_down: 5000,
                peak_up_bps: 500,
                peak_down_bps: 2500,
                conn_count: 3,
            }],
            hourly: vec![
                HourlyDelta {
                    bucket_ts: day1_hr,
                    dim_type: MetricDimension::Domain,
                    dim_key: "openai.com".into(),
                    outbound: "OpenClash".into(),
                    origin: TrafficOrigin::Local,
                    bytes_up: 2048,
                    bytes_down: 8192,
                    conn_count: 4,
                    fail_count: 0,
                },
                HourlyDelta {
                    bucket_ts: align_hour(now),
                    dim_type: MetricDimension::Domain,
                    dim_key: "openai.com".into(),
                    outbound: "OpenClash".into(),
                    origin: TrafficOrigin::Local,
                    bytes_up: 1024,
                    bytes_down: 4096,
                    conn_count: 2,
                    fail_count: 1,
                },
            ],
            billing: vec![OutboundBillingDelta {
                outbound: "OpenClash".into(),
                bytes_up: 3072,
                bytes_down: 12288,
            }],
        };

        store.flush_batch(&batch).unwrap();

        let rows = store
            .query_breakdown(MetricDimension::Domain, TimeRange::Days7, None, None, now)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "openai.com");
        assert_eq!(rows[0].bytes_up, 3072);
        assert_eq!(rows[0].bytes_down, 12288);
        assert_eq!(rows[0].fail_count, 1);

        assert_eq!(
            store
                .query_breakdown(
                    MetricDimension::Domain,
                    TimeRange::Days7,
                    Some(TrafficOrigin::Local),
                    Some("OpenClash"),
                    now
                )
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .query_breakdown(
                MetricDimension::Domain,
                TimeRange::Days7,
                Some(TrafficOrigin::Local),
                Some("other"),
                now
            )
            .unwrap()
            .is_empty());

        let billing = store.load_billing_counters().unwrap();
        assert_eq!(billing["OpenClash"].bytes_down, 12288);

        // Rollup past day into traffic_daily & prune expired minutely/hourly.
        let cfg = MetricsConfig::default();
        store.rollup_and_prune(now, &cfg).unwrap();

        // Reset single outbound billing counter leaves history intact.
        store
            .reset(ResetTarget::OutboundCounter, Some("OpenClash"), now)
            .unwrap();
        let billing2 = store.load_billing_counters().unwrap();
        assert_eq!(billing2["OpenClash"].bytes_up, 0);
        assert_eq!(billing2["OpenClash"].bytes_down, 0);
        let rows_after = store
            .query_breakdown(MetricDimension::Domain, TimeRange::Days7, None, None, now)
            .unwrap();
        assert_eq!(rows_after[0].bytes_down, 12288);

        // Reset history clears tables.
        store.reset(ResetTarget::History, None, now).unwrap();
        let rows_empty = store
            .query_breakdown(MetricDimension::Domain, TimeRange::Days7, None, None, now)
            .unwrap();
        assert!(rows_empty.is_empty());
    }
}
