//! The status snapshot and retention.

use watchdog_core::status::{
    ErrorCount, HeartbeatView, OutboxCount, RunView, StateView, StatusSnapshot, VendorView,
};

use crate::model::StoreError;
use crate::sql;

use super::SqliteStore;

impl SqliteStore {
    pub fn prune(&self, now: i64) -> Result<(), StoreError> {
        let conn = self.lock()?;
        for (statement, binds) in sql::prune_plan(now) {
            conn.execute(statement, rusqlite::params_from_iter(binds))?;
        }
        Ok(())
    }

    pub fn snapshot(&self) -> Result<StatusSnapshot, StoreError> {
        let conn = self.lock()?;
        let mut states = Vec::new();
        let mut stmt = conn.prepare(sql::status::MONITOR_STATES)?;
        for row in stmt.query_map([], |row| {
            Ok(StateView {
                monitor_id: row.get(0)?,
                status: row.get(1)?,
                last_check_at: row.get(2)?,
            })
        })? {
            states.push(row?);
        }
        drop(stmt);
        let mut open_incident_monitor_ids = Vec::new();
        let mut stmt = conn.prepare(sql::incident::OPEN_MONITORS)?;
        for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
            open_incident_monitor_ids.push(row?);
        }
        drop(stmt);
        let mut outbox_by_monitor = Vec::new();
        let mut stmt = conn.prepare(sql::status::OUTBOX)?;
        for row in stmt.query_map([], |row| {
            Ok(OutboxCount {
                monitor_id: row.get(0)?,
                state: row.get(1)?,
                count: row.get(2)?,
                transport_project: row.get(3)?,
                oldest_critical_pending_at: row.get(4)?,
            })
        })? {
            outbox_by_monitor.push(row?);
        }
        drop(stmt);
        let mut errors_by_monitor = Vec::new();
        let mut stmt = conn.prepare(sql::status::DELIVERY_ERRORS)?;
        for row in stmt.query_map([], |row| {
            Ok(ErrorCount {
                monitor_id: row.get(0)?,
                error: row.get(1)?,
                count: row.get(2)?,
            })
        })? {
            errors_by_monitor.push(row?);
        }
        drop(stmt);
        let mut runs = Vec::new();
        let mut stmt = conn.prepare(sql::status::SCHEDULER_RUNS)?;
        for row in stmt.query_map([], |row| {
            Ok(RunView {
                name: row.get(0)?,
                started_at: row.get(1)?,
                finished_at: row.get(2)?,
                success_at: row.get(3)?,
                error: row.get(4)?,
            })
        })? {
            runs.push(row?);
        }
        drop(stmt);
        let mut heartbeats = Vec::new();
        let mut stmt = conn.prepare(sql::status::HEARTBEAT_TIMES)?;
        for row in stmt.query_map([], |row| {
            Ok(HeartbeatView {
                monitor_id: row.get(0)?,
                received_at: row.get(1)?,
            })
        })? {
            heartbeats.push(row?);
        }
        drop(stmt);
        let mut vendor_checks = Vec::new();
        let mut stmt = conn.prepare(sql::vendor::LIST_VENDORS)?;
        for row in stmt.query_map([], |row| {
            Ok(VendorView {
                monitor_id: row.get(0)?,
                vendor: row.get(1)?,
                attempted_at: row.get(2)?,
                succeeded_at: row.get(3)?,
                partial_succeeded_at: row.get(4)?,
                releases_checked_at: row.get(5)?,
                advisories_checked_at: row.get(6)?,
                releases_stale: row.get::<_, i64>(7)? == 1,
                advisories_stale: row.get::<_, i64>(8)? == 1,
                releases_state: row.get(9)?,
                advisories_state: row.get(10)?,
                coverage: row.get(11)?,
                error_code: row.get(12)?,
                consecutive_failures: row.get(13)?,
                releases_failures: row.get(14)?,
                advisories_failures: row.get(15)?,
                generation: row.get(16)?,
            })
        })? {
            vendor_checks.push(row?);
        }
        Ok(StatusSnapshot {
            states,
            heartbeats,
            runs,
            vendor_checks,
            outbox_by_monitor,
            open_incident_monitor_ids,
            errors_by_monitor,
            in_maintenance: Vec::new(),
        })
    }
}
