use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{Duration, Local, NaiveDate, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::domain::error::{GuardError, GuardResult};
use crate::domain::models::{
    AppPreferences, BatteryHealthPoint, DailyTrafficDay, RiskLevel, RollbackRecord, RollbackStatus,
    SentinelEvent, WeeklyAppTraffic, WeeklyNetworkStats,
};
use crate::domain::service::{ServiceActionLogEntry, ServiceTimerEntry};

pub struct GuardDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl GuardDb {
    pub fn open(path: PathBuf) -> GuardResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let db = Self {
            path,
            conn: Mutex::new(conn),
        };
        db.run_additive_migrations()?;
        Ok(db)
    }

    fn lock_conn(&self) -> GuardResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| GuardError::LockPoisoned("SQLite 连接锁已损坏".to_string()))
    }

    /// Strictly additive SQLite migrations (never drop or rewrite existing user data).
    fn run_additive_migrations(&self) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS startup_snapshots (
                item_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                source_path TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sentinel_events (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                target_id TEXT,
                created_at TEXT NOT NULL,
                dismissed INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS action_rollback_journal (
                id TEXT PRIMARY KEY,
                action_type TEXT NOT NULL,
                target_label TEXT NOT NULL,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT,
                size_bytes INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS network_daily_stats (
                day TEXT NOT NULL,
                app_key TEXT NOT NULL,
                bytes_in INTEGER NOT NULL DEFAULT 0,
                bytes_out INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (day, app_key)
            );

            CREATE TABLE IF NOT EXISTS app_prefs (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS battery_health_daily (
                day TEXT PRIMARY KEY,
                health_percent REAL NOT NULL,
                max_capacity_mah INTEGER NOT NULL,
                design_capacity_mah INTEGER NOT NULL,
                cycle_count INTEGER NOT NULL,
                recorded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS service_action_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                service_id TEXT NOT NULL,
                label TEXT NOT NULL,
                action TEXT NOT NULL,
                ok INTEGER NOT NULL,
                message TEXT NOT NULL DEFAULT '',
                elevated INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_service_action_log_ts ON service_action_log(ts);

            CREATE TABLE IF NOT EXISTS service_timers (
                service_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                deadline_ts TEXT NOT NULL
            );",
        )?;
        // One-time legacy quarantine path migration gated by an app_prefs flag so we never rewrite rows on every boot
        let migrated: Option<String> = conn
            .query_row(
                "SELECT value_json FROM app_prefs WHERE key = 'migr_markguard_path_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if migrated.is_none() {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "UPDATE action_rollback_journal
                 SET quarantine_path = REPLACE(quarantine_path, '/.mavltguard/', '/.markguard/')
                 WHERE quarantine_path LIKE '%/.mavltguard/%'",
                [],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO app_prefs (key, value_json, updated_at)
                 VALUES ('migr_markguard_path_v1', 'true', ?1)",
                params![now],
            )?;
        }
        Ok(())
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    pub fn db_size_bytes(&self) -> u64 {
        fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    pub fn quick_check(&self) -> bool {
        let Ok(conn) = self.lock_conn() else {
            return false;
        };
        conn.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .map(|res| res.eq_ignore_ascii_case("ok"))
            .unwrap_or(false)
    }

    pub fn load_startup_baseline(&self) -> GuardResult<HashMap<String, String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT item_id, content_hash FROM startup_snapshots")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for row in rows {
            let (id, hash) = row?;
            map.insert(id, hash);
        }
        Ok(map)
    }

    pub fn upsert_startup_snapshot(
        &self,
        item_id: &str,
        label: &str,
        source_path: &str,
        content_hash: &str,
    ) -> GuardResult<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO startup_snapshots (item_id, label, source_path, content_hash, first_seen_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(item_id) DO UPDATE SET
               label = excluded.label,
               source_path = excluded.source_path,
               content_hash = excluded.content_hash,
               last_seen_at = excluded.last_seen_at",
            params![item_id, label, source_path, content_hash, now],
        )?;
        Ok(())
    }

    pub fn insert_sentinel_event(&self, event: &SentinelEvent) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO sentinel_events (id, event_type, severity, title, detail, target_id, created_at, dismissed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.id,
                event.event_type,
                risk_to_str(event.severity),
                event.title,
                event.detail,
                event.target_id,
                event.created_at,
                i32::from(event.dismissed),
            ],
        )?;
        Ok(())
    }

    pub fn list_sentinel_events(&self, limit: usize) -> GuardResult<Vec<SentinelEvent>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, event_type, severity, title, detail, target_id, created_at, dismissed
             FROM sentinel_events
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(SentinelEvent {
                id: r.get(0)?,
                event_type: r.get(1)?,
                severity: str_to_risk(&r.get::<_, String>(2)?),
                title: r.get(3)?,
                detail: r.get(4)?,
                target_id: r.get(5)?,
                created_at: r.get(6)?,
                dismissed: r.get::<_, i32>(7)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn unread_alert_count(&self) -> usize {
        let Ok(conn) = self.lock_conn() else {
            return 0;
        };
        conn.query_row(
            "SELECT COUNT(*) FROM sentinel_events WHERE dismissed = 0",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| usize::try_from(c).unwrap_or(0))
        .unwrap_or(0)
    }

    pub fn dismiss_sentinel_event(&self, event_id: &str) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE sentinel_events SET dismissed = 1 WHERE id = ?1",
            params![event_id],
        )?;
        Ok(())
    }

    pub fn insert_rollback_record(&self, record: &RollbackRecord) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO action_rollback_journal
             (id, action_type, target_label, original_path, quarantine_path, sha256, size_bytes, metadata_json, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.id,
                record.action_type,
                record.target_label,
                record.original_path,
                record.quarantine_path,
                record.sha256,
                record.size_bytes as i64,
                record.metadata_json,
                rollback_status_to_str(record.status),
                record.created_at,
                record.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_rollback_record(&self, id: &str) -> GuardResult<Option<RollbackRecord>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, action_type, target_label, original_path, quarantine_path, sha256, size_bytes, metadata_json, status, created_at, updated_at
             FROM action_rollback_journal WHERE id = ?1",
            params![id],
            map_rollback_row,
        )
        .optional()
        .map_err(GuardError::from)
    }

    pub fn list_rollback_records(&self, limit: usize) -> GuardResult<Vec<RollbackRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, action_type, target_label, original_path, quarantine_path, sha256, size_bytes, metadata_json, status, created_at, updated_at
             FROM action_rollback_journal
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], map_rollback_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_all_quarantined_records(&self) -> GuardResult<Vec<RollbackRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, action_type, target_label, original_path, quarantine_path, sha256, size_bytes, metadata_json, status, created_at, updated_at
             FROM action_rollback_journal
             WHERE status = 'quarantined'
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], map_rollback_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn update_rollback_status(&self, id: &str, status: RollbackStatus) -> GuardResult<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE action_rollback_journal SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![rollback_status_to_str(status), now, id],
        )?;
        Ok(())
    }

    pub fn insert_service_action_log(
        &self,
        service_id: &str,
        label: &str,
        action: &str,
        ok: bool,
        message: &str,
        elevated: bool,
    ) -> GuardResult<i64> {
        let ts = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO service_action_log (ts, service_id, label, action, ok, message, elevated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ts,
                service_id,
                label,
                action,
                i32::from(ok),
                message,
                i32::from(elevated),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_service_action_log(
        &self,
        service_id: Option<&str>,
        limit: usize,
    ) -> GuardResult<Vec<ServiceActionLogEntry>> {
        let conn = self.lock_conn()?;
        let cap = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        if let Some(sid) = service_id {
            let mut stmt = conn.prepare(
                "SELECT id, ts, service_id, label, action, ok, message, elevated
                 FROM service_action_log
                 WHERE service_id = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![sid, cap], map_service_action_log_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, ts, service_id, label, action, ok, message, elevated
                 FROM service_action_log
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], map_service_action_log_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn has_recent_service_action(&self, service_id: &str, within_secs: i64) -> bool {
        let cutoff = (Utc::now() - Duration::seconds(within_secs)).to_rfc3339();
        let Ok(conn) = self.lock_conn() else {
            return false;
        };
        conn.query_row(
            "SELECT COUNT(*) FROM service_action_log WHERE service_id = ?1 AND ts >= ?2",
            params![service_id, cutoff],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
    }

    pub fn upsert_service_timer(
        &self,
        service_id: &str,
        label: &str,
        deadline_ts: &str,
    ) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO service_timers (service_id, label, deadline_ts)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(service_id) DO UPDATE SET
               label = excluded.label,
               deadline_ts = excluded.deadline_ts",
            params![service_id, label, deadline_ts],
        )?;
        Ok(())
    }

    pub fn delete_service_timer(&self, service_id: &str) -> GuardResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM service_timers WHERE service_id = ?1",
            params![service_id],
        )?;
        Ok(())
    }

    pub fn list_service_timers(&self) -> GuardResult<Vec<ServiceTimerEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT service_id, label, deadline_ts FROM service_timers ORDER BY deadline_ts ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ServiceTimerEntry {
                service_id: r.get(0)?,
                label: r.get(1)?,
                deadline_ts: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn add_daily_network_deltas_batch(
        &self,
        day: &str,
        deltas: &[(String, u64, u64)],
    ) -> GuardResult<HashMap<String, (u64, u64)>> {
        if deltas.is_empty() {
            return Ok(HashMap::new());
        }
        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let mut totals = HashMap::with_capacity(deltas.len());
        {
            let mut upsert = tx.prepare(
                "INSERT INTO network_daily_stats (day, app_key, bytes_in, bytes_out, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(day, app_key) DO UPDATE SET
                   bytes_in = bytes_in + excluded.bytes_in,
                   bytes_out = bytes_out + excluded.bytes_out,
                   updated_at = excluded.updated_at",
            )?;
            let mut select = tx.prepare(
                "SELECT bytes_in, bytes_out FROM network_daily_stats WHERE day = ?1 AND app_key = ?2",
            )?;
            for (app_key, delta_in, delta_out) in deltas {
                upsert.execute(params![
                    day,
                    app_key,
                    *delta_in as i64,
                    *delta_out as i64,
                    now
                ])?;
                let (tot_in, tot_out) = select.query_row(params![day, app_key], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })?;
                totals.insert(
                    app_key.clone(),
                    (
                        u64::try_from(tot_in).unwrap_or(0),
                        u64::try_from(tot_out).unwrap_or(0),
                    ),
                );
            }
        }
        tx.commit()?;
        Ok(totals)
    }

    /// Periodic bounded retention cleanup so local SQLite stays compact over years of use.
    pub fn prune_old_records(&self) -> GuardResult<()> {
        let now = Utc::now();
        let sentinel_cutoff = (now - Duration::days(90)).to_rfc3339();
        let net_cutoff = (Local::now().date_naive() - Duration::days(400))
            .format("%Y-%m-%d")
            .to_string();
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM sentinel_events
             WHERE created_at < ?1
                OR id NOT IN (SELECT id FROM sentinel_events ORDER BY created_at DESC LIMIT 5000)",
            params![sentinel_cutoff],
        )?;
        conn.execute(
            "DELETE FROM service_action_log
             WHERE id NOT IN (SELECT id FROM service_action_log ORDER BY id DESC LIMIT 2000)",
            [],
        )?;
        conn.execute(
            "DELETE FROM network_daily_stats WHERE day < ?1",
            params![net_cutoff],
        )?;
        Ok(())
    }

    pub fn add_daily_network_delta(
        &self,
        day: &str,
        app_key: &str,
        delta_in: u64,
        delta_out: u64,
    ) -> GuardResult<(u64, u64)> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO network_daily_stats (day, app_key, bytes_in, bytes_out, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(day, app_key) DO UPDATE SET
               bytes_in = bytes_in + excluded.bytes_in,
               bytes_out = bytes_out + excluded.bytes_out,
               updated_at = excluded.updated_at",
            params![day, app_key, delta_in as i64, delta_out as i64, now],
        )?;
        let (tot_in, tot_out) = conn.query_row(
            "SELECT bytes_in, bytes_out FROM network_daily_stats WHERE day = ?1 AND app_key = ?2",
            params![day, app_key],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )?;
        Ok((
            u64::try_from(tot_in).unwrap_or(0),
            u64::try_from(tot_out).unwrap_or(0),
        ))
    }

    pub fn query_weekly_network_stats(&self, days: usize) -> GuardResult<WeeklyNetworkStats> {
        self.query_weekly_network_stats_as_of(days, Local::now().date_naive())
    }

    pub fn query_weekly_network_stats_as_of(
        &self,
        days: usize,
        today_local: NaiveDate,
    ) -> GuardResult<WeeklyNetworkStats> {
        let span = days.clamp(1, 30) as i64;
        let cutoff = (today_local - Duration::days(span - 1))
            .format("%Y-%m-%d")
            .to_string();
        let conn = self.lock_conn()?;

        let mut day_stmt = conn.prepare(
            "SELECT day, SUM(bytes_in), SUM(bytes_out)
             FROM network_daily_stats
             WHERE day >= ?1
             GROUP BY day
             ORDER BY day ASC",
        )?;
        let day_rows = day_stmt.query_map(params![cutoff], |r| {
            Ok(DailyTrafficDay {
                day: r.get(0)?,
                bytes_in: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                bytes_out: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
            })
        })?;
        let mut day_list = Vec::new();
        let mut total_in_bytes = 0u64;
        let mut total_out_bytes = 0u64;
        for row in day_rows {
            let item = row?;
            total_in_bytes = total_in_bytes.saturating_add(item.bytes_in);
            total_out_bytes = total_out_bytes.saturating_add(item.bytes_out);
            day_list.push(item);
        }

        let mut app_stmt = conn.prepare(
            "SELECT app_key, SUM(bytes_in), SUM(bytes_out)
             FROM network_daily_stats
             WHERE day >= ?1
             GROUP BY app_key
             ORDER BY (SUM(bytes_in) + SUM(bytes_out)) DESC
             LIMIT 15",
        )?;
        let app_rows = app_stmt.query_map(params![cutoff], |r| {
            let app_key: String = r.get(0)?;
            let bytes_in = u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
            let bytes_out = u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0);
            let display_name = app_key.strip_prefix("app:").unwrap_or(&app_key).to_string();
            Ok(WeeklyAppTraffic {
                app_key,
                display_name,
                bytes_in,
                bytes_out,
                total_bytes: bytes_in.saturating_add(bytes_out),
            })
        })?;
        let mut top_apps = Vec::new();
        for row in app_rows {
            top_apps.push(row?);
        }

        Ok(WeeklyNetworkStats {
            days: day_list,
            top_apps,
            total_in_bytes,
            total_out_bytes,
        })
    }

    pub fn upsert_battery_health_daily(
        &self,
        day: &str,
        health_percent: f32,
        max_capacity_mah: u32,
        design_capacity_mah: u32,
        cycle_count: u32,
    ) -> GuardResult<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO battery_health_daily (day, health_percent, max_capacity_mah, design_capacity_mah, cycle_count, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(day) DO UPDATE SET
               health_percent = excluded.health_percent,
               max_capacity_mah = excluded.max_capacity_mah,
               design_capacity_mah = excluded.design_capacity_mah,
               cycle_count = excluded.cycle_count,
               recorded_at = excluded.recorded_at",
            params![
                day,
                f64::from(health_percent),
                i64::from(max_capacity_mah),
                i64::from(design_capacity_mah),
                i64::from(cycle_count),
                now
            ],
        )?;
        Ok(())
    }

    pub fn list_battery_health_history(
        &self,
        limit: usize,
    ) -> GuardResult<Vec<BatteryHealthPoint>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT day, health_percent, max_capacity_mah, design_capacity_mah, cycle_count
             FROM battery_health_daily
             ORDER BY day DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(BatteryHealthPoint {
                day: r.get(0)?,
                health_percent: r.get::<_, f64>(1)? as f32,
                max_capacity_mah: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                design_capacity_mah: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                cycle_count: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn load_preferences(&self) -> GuardResult<AppPreferences> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT value_json FROM app_prefs WHERE key = 'app_preferences'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match json {
            Some(raw) => match serde_json::from_str::<AppPreferences>(&raw) {
                Ok(prefs) => Ok(prefs),
                Err(err) => {
                    tracing::warn!("偏好设置 JSON 解析失败，已备份原数据并回落默认配置: {err}");
                    let now = Utc::now();
                    let backup_key = format!("app_prefs_corrupt_{}", now.timestamp());
                    let _ = conn.execute(
                        "INSERT OR REPLACE INTO app_prefs (key, value_json, updated_at) VALUES (?1, ?2, ?3)",
                        params![backup_key, raw, now.to_rfc3339()],
                    );
                    Ok(AppPreferences::default())
                }
            },
            None => Ok(AppPreferences::default()),
        }
    }

    pub fn save_preferences(&self, prefs: &AppPreferences) -> GuardResult<()> {
        let now = Utc::now().to_rfc3339();
        let raw = serde_json::to_string(prefs)
            .map_err(|e| GuardError::InvalidInput(format!("偏好设置序列化失败: {e}")))?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO app_prefs (key, value_json, updated_at)
             VALUES ('app_preferences', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET
               value_json = excluded.value_json,
               updated_at = excluded.updated_at",
            params![raw, now],
        )?;
        Ok(())
    }
}

fn map_service_action_log_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ServiceActionLogEntry> {
    Ok(ServiceActionLogEntry {
        id: r.get(0)?,
        ts: r.get(1)?,
        service_id: r.get(2)?,
        label: r.get(3)?,
        action: r.get(4)?,
        ok: r.get::<_, i32>(5)? != 0,
        message: r.get(6)?,
        elevated: r.get::<_, i32>(7)? != 0,
    })
}

fn map_rollback_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RollbackRecord> {
    let size_i64: i64 = r.get(6)?;
    let status_str: String = r.get(8)?;
    Ok(RollbackRecord {
        id: r.get(0)?,
        action_type: r.get(1)?,
        target_label: r.get(2)?,
        original_path: r.get(3)?,
        quarantine_path: r.get(4)?,
        sha256: r.get(5)?,
        size_bytes: u64::try_from(size_i64).unwrap_or(0),
        metadata_json: r.get(7)?,
        status: str_to_rollback_status(&status_str),
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn risk_to_str(r: RiskLevel) -> &'static str {
    match r {
        RiskLevel::Safe => "safe",
        RiskLevel::Info => "info",
        RiskLevel::Warn => "warn",
        RiskLevel::Danger => "danger",
    }
}

fn str_to_risk(s: &str) -> RiskLevel {
    match s {
        "safe" => RiskLevel::Safe,
        "warn" => RiskLevel::Warn,
        "danger" => RiskLevel::Danger,
        _ => RiskLevel::Info,
    }
}

fn rollback_status_to_str(s: RollbackStatus) -> &'static str {
    match s {
        RollbackStatus::Quarantined => "quarantined",
        RollbackStatus::Restored => "restored",
        RollbackStatus::Purged => "purged",
        RollbackStatus::Unknown => "unknown",
    }
}

fn str_to_rollback_status(s: &str) -> RollbackStatus {
    match s {
        "quarantined" => RollbackStatus::Quarantined,
        "restored" => RollbackStatus::Restored,
        "purged" => RollbackStatus::Purged,
        _ => RollbackStatus::Unknown,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn sqlite_wal_migrations_and_roundtrip_work() {
        let dir = TempDir::new().unwrap();
        let db = GuardDb::open(dir.path().join("guard.db")).unwrap();
        assert!(db.quick_check());

        let prefs = AppPreferences {
            theme: "dark".into(),
            poll_interval_sec: 5,
            sentinel_enabled: true,
            upload_alert_mb_per_min: 20,
            trusted_labels: vec!["com.example.trusted".into()],
            show_menubar_metrics: true,
            power_mode: "eco".into(),
            health_alerts_enabled: true,
            low_disk_alert_gb: 15,
            desktop_notifications_enabled: true,
            menubar_style: "network".into(),
            quarantine_remind_days: 30,
            global_hotkey: "opt_shift_g".into(),
            clash_controller_url: "http://127.0.0.1:9090".into(),
            clash_controller_secret: String::new(),
            pinned_service_ids: vec!["UserAgent:local.redis-server".into()],
            service_groups: Vec::new(),
        };
        db.save_preferences(&prefs).unwrap();
        let loaded = db.load_preferences().unwrap();
        assert_eq!(loaded.theme, "dark");
        assert_eq!(loaded.poll_interval_sec, 5);
        assert_eq!(loaded.menubar_style, "network");
        assert_eq!(loaded.pinned_service_ids.len(), 1);

        let today_date = Local::now().date_naive();
        let today = today_date.format("%Y-%m-%d").to_string();
        let (tin, tout) = db
            .add_daily_network_delta(&today, "app:demo", 100, 250)
            .unwrap();
        assert_eq!((tin, tout), (100, 250));
        let (tin2, tout2) = db
            .add_daily_network_delta(&today, "app:demo", 50, 50)
            .unwrap();
        assert_eq!((tin2, tout2), (150, 300));

        let weekly = db.query_weekly_network_stats_as_of(7, today_date).unwrap();
        assert_eq!(weekly.total_in_bytes, 150);
        assert_eq!(weekly.total_out_bytes, 300);
        assert_eq!(weekly.top_apps.len(), 1);
        assert_eq!(weekly.top_apps[0].display_name, "demo");

        db.insert_service_action_log(
            "UserAgent:local.redis-server",
            "local.redis-server",
            "restart",
            true,
            "已重启",
            false,
        )
        .unwrap();
        let logs = db
            .list_service_action_log(Some("UserAgent:local.redis-server"), 10)
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, "restart");
        assert!(db.has_recent_service_action("UserAgent:local.redis-server", 60));

        db.upsert_service_timer(
            "UserAgent:local.redis-server",
            "Redis",
            "2099-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(db.list_service_timers().unwrap().len(), 1);
        db.delete_service_timer("UserAgent:local.redis-server")
            .unwrap();
        assert!(db.list_service_timers().unwrap().is_empty());

        assert_eq!(
            str_to_rollback_status("corrupt_val"),
            RollbackStatus::Unknown
        );

        db.upsert_battery_health_daily(&today, 86.5, 4325, 5000, 210)
            .unwrap();
        let hist = db.list_battery_health_history(10).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].cycle_count, 210);
    }
}
