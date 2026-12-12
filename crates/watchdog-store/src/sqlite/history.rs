//! Check history, daily totals, the incident list and the metrics snapshot.

use rusqlite::{params, OptionalExtension, Row};
use watchdog_core::status::RunView;

use crate::model::{
    CheckSample, CheckTotals, DayTotals, IncidentRecord, LabelledCount, MetricsSnapshot,
    MonitorGauge, SchedulerReport, StoreError,
};
use crate::request::IncidentFilter;
use crate::sql;

use super::SqliteStore;

/// Reads the eight total columns that start at `offset`.
fn totals(row: &Row<'_>, offset: usize) -> rusqlite::Result<CheckTotals> {
    Ok(CheckTotals {
        checks: row.get(offset)?,
        healthy: row.get(offset + 1)?,
        degraded: row.get(offset + 2)?,
        down: row.get(offset + 3)?,
        inconclusive: row.get(offset + 4)?,
        latency_sum_ms: row.get(offset + 5)?,
        latency_count: row.get(offset + 6)?,
        latency_max_ms: row.get(offset + 7)?,
    })
}

fn labelled(row: &Row<'_>) -> rusqlite::Result<LabelledCount> {
    Ok(LabelledCount {
        first: row.get(0)?,
        second: row.get(1)?,
        count: row.get(2)?,
    })
}

fn gauges(conn: &rusqlite::Connection) -> Result<Vec<MonitorGauge>, StoreError> {
    let rows = conn
        .prepare(sql::status::MONITOR_GAUGES)?
        .query_map([], |row| {
            Ok(MonitorGauge {
                monitor_id: row.get(0)?,
                project_id: row.get(1)?,
                status: row.get(2)?,
                last_check_at: row.get(3)?,
                last_success_at: row.get(4)?,
                last_latency_ms: row.get(5)?,
                consecutive_failures: row.get(6)?,
                last_error_class: row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

impl SqliteStore {
    pub fn recent_checks(
        &self,
        monitor_id: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<CheckSample>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::history::RECENT_CHECKS)?;
        let rows = stmt.query_map(params![monitor_id, before, limit], |row| {
            Ok(CheckSample {
                checked_at: row.get(0)?,
                status: row.get(1)?,
                latency_ms: row.get(2)?,
                error_class: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn check_totals_since(
        &self,
        monitor_id: &str,
        since: i64,
    ) -> Result<CheckTotals, StoreError> {
        Ok(self.lock()?.query_row(
            sql::history::RECENT_TOTALS,
            params![monitor_id, since],
            |row| totals(row, 0),
        )?)
    }

    pub fn daily_totals(
        &self,
        monitor_id: &str,
        from_day: i64,
    ) -> Result<Vec<DayTotals>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::history::DAILY_TOTALS)?;
        let rows = stmt.query_map(params![monitor_id, from_day], |row| {
            Ok(DayTotals {
                day: row.get(0)?,
                totals: totals(row, 1)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn all_daily_totals(&self, from_day: i64) -> Result<Vec<(String, DayTotals)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::history::ALL_DAILY_TOTALS)?;
        let rows = stmt.query_map(params![from_day], |row| {
            Ok((
                row.get(0)?,
                DayTotals {
                    day: row.get(1)?,
                    totals: totals(row, 2)?,
                },
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn monitor_gauges(&self) -> Result<Vec<MonitorGauge>, StoreError> {
        gauges(&*self.lock()?)
    }

    pub fn scheduler_report(&self) -> Result<SchedulerReport, StoreError> {
        let conn = self.lock()?;
        let run = conn
            .query_row(sql::status::CHECK_SCHEDULER, [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let (success_at, error) = run.unwrap_or((None, None));
        let ran_revision = conn
            .query_row(sql::history::LATEST_REVISION, [], |row| row.get(0))
            .optional()?;
        Ok(SchedulerReport {
            success_at,
            error,
            ran_revision,
        })
    }

    pub fn list_incidents(
        &self,
        filter: &IncidentFilter<'_>,
    ) -> Result<Vec<IncidentRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(sql::incident::LIST)?;
        let rows = stmt.query_map(
            params![
                filter.status.unwrap_or(""),
                filter.monitor_id.unwrap_or(""),
                filter.limit
            ],
            |row| {
                Ok(IncidentRecord {
                    id: row.get(0)?,
                    monitor_id: row.get(1)?,
                    project_id: row.get(2)?,
                    status: row.get(3)?,
                    kind: row.get(4)?,
                    severity: row.get(5)?,
                    opened_at: row.get(6)?,
                    closed_at: row.get(7)?,
                    open_reason: row.get(8)?,
                    close_reason: row.get(9)?,
                    reminder_count: row.get(10)?,
                    acked_at: row.get(11)?,
                    silenced_until: row.get(12)?,
                    secondary_paged_at: row.get(13)?,
                    catalog_revision: row.get(14)?,
                    error_class: row.get(15)?,
                })
            },
        )?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn metrics(&self) -> Result<MetricsSnapshot, StoreError> {
        let conn = self.lock()?;
        let monitors = gauges(&conn)?;
        let open_incidents = conn
            .prepare(sql::incident::OPEN_COUNTS)?
            .query_map([], labelled)?
            .collect::<Result<Vec<_>, _>>()?;
        let outbox = conn
            .prepare(sql::status::OUTBOX_COUNTS)?
            .query_map([], labelled)?
            .collect::<Result<Vec<_>, _>>()?;
        let runs = conn
            .prepare(sql::status::SCHEDULER_RUNS)?
            .query_map([], |row| {
                Ok(RunView {
                    name: row.get(0)?,
                    started_at: row.get(1)?,
                    finished_at: row.get(2)?,
                    success_at: row.get(3)?,
                    error: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(MetricsSnapshot {
            monitors,
            open_incidents,
            outbox,
            runs,
        })
    }
}
