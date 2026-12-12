//! Check history, daily totals, the incident list and the metrics snapshot.

use serde_json::Value;
use watchdog_core::status::RunView;
use watchdog_store::sql;
use watchdog_store::{
    CheckSample, CheckTotals, DayTotals, IncidentFilter, IncidentRecord, LabelledCount,
    MetricsSnapshot, MonitorGauge, SchedulerReport, StoreError,
};

use super::{as_i64, as_opt_i64, as_text, number, text, D1Store};

fn totals(row: &Value) -> CheckTotals {
    CheckTotals {
        checks: as_i64(&row["checks"]),
        healthy: as_i64(&row["healthy"]),
        degraded: as_i64(&row["degraded"]),
        down: as_i64(&row["down"]),
        inconclusive: as_i64(&row["inconclusive"]),
        latency_sum_ms: as_i64(&row["latency_sum_ms"]),
        latency_count: as_i64(&row["latency_count"]),
        latency_max_ms: as_opt_i64(&row["latency_max_ms"]),
    }
}

fn labelled(row: &Value, first: &str, second: &str) -> LabelledCount {
    LabelledCount {
        first: as_text(&row[first]),
        second: as_text(&row[second]),
        count: as_i64(&row["count"]),
    }
}

fn optional_string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_string)
}

impl D1Store<'_> {
    pub(crate) async fn recent_checks(
        &self,
        monitor_id: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<CheckSample>, StoreError> {
        let rows = self
            .all(
                sql::history::RECENT_CHECKS,
                &[text(monitor_id), number(before), number(limit)],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| CheckSample {
                checked_at: as_i64(&row["checked_at"]),
                status: as_text(&row["status"]),
                latency_ms: as_opt_i64(&row["latency_ms"]),
                error_class: optional_string(&row["error_class"]),
            })
            .collect())
    }

    pub(crate) async fn check_totals_since(
        &self,
        monitor_id: &str,
        since: i64,
    ) -> Result<CheckTotals, StoreError> {
        let row = self
            .first(
                sql::history::RECENT_TOTALS,
                &[text(monitor_id), number(since)],
            )
            .await?;
        Ok(row.as_ref().map(totals).unwrap_or_default())
    }

    pub(crate) async fn daily_totals(
        &self,
        monitor_id: &str,
        from_day: i64,
    ) -> Result<Vec<DayTotals>, StoreError> {
        let rows = self
            .all(
                sql::history::DAILY_TOTALS,
                &[text(monitor_id), number(from_day)],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| DayTotals {
                day: as_i64(&row["day"]),
                totals: totals(row),
            })
            .collect())
    }

    pub(crate) async fn all_daily_totals(
        &self,
        from_day: i64,
    ) -> Result<Vec<(String, DayTotals)>, StoreError> {
        let rows = self
            .all(sql::history::ALL_DAILY_TOTALS, &[number(from_day)])
            .await?;
        Ok(rows
            .iter()
            .map(|row| {
                (
                    as_text(&row["monitor_id"]),
                    DayTotals {
                        day: as_i64(&row["day"]),
                        totals: totals(row),
                    },
                )
            })
            .collect())
    }

    pub(crate) async fn monitor_gauges(&self) -> Result<Vec<MonitorGauge>, StoreError> {
        Ok(self
            .all(sql::status::MONITOR_GAUGES, &[])
            .await?
            .iter()
            .map(|row| MonitorGauge {
                monitor_id: as_text(&row["monitor_id"]),
                project_id: as_text(&row["project_id"]),
                status: as_text(&row["status"]),
                last_check_at: as_opt_i64(&row["last_check_at"]),
                last_success_at: as_opt_i64(&row["last_success_at"]),
                last_latency_ms: as_opt_i64(&row["last_latency_ms"]),
                consecutive_failures: as_i64(&row["consecutive_failures"]),
                last_error_class: optional_string(&row["last_error_class"]),
            })
            .collect())
    }

    pub(crate) async fn list_incidents(
        &self,
        filter: &IncidentFilter<'_>,
    ) -> Result<Vec<IncidentRecord>, StoreError> {
        let rows = self
            .all(
                sql::incident::LIST,
                &[
                    text(filter.status.unwrap_or("")),
                    text(filter.monitor_id.unwrap_or("")),
                    number(filter.limit),
                ],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| IncidentRecord {
                id: as_text(&row["id"]),
                monitor_id: as_text(&row["monitor_id"]),
                project_id: as_text(&row["project_id"]),
                status: as_text(&row["status"]),
                kind: as_text(&row["kind"]),
                severity: as_text(&row["severity"]),
                opened_at: as_i64(&row["opened_at"]),
                closed_at: as_opt_i64(&row["closed_at"]),
                open_reason: as_text(&row["open_reason"]),
                close_reason: optional_string(&row["close_reason"]),
                reminder_count: as_i64(&row["reminder_count"]),
                acked_at: as_opt_i64(&row["acked_at"]),
                silenced_until: as_opt_i64(&row["silenced_until"]),
                secondary_paged_at: as_opt_i64(&row["secondary_paged_at"]),
                catalog_revision: as_opt_i64(&row["catalog_revision"]),
                error_class: optional_string(&row["error_class"]),
            })
            .collect())
    }

    pub(crate) async fn scheduler_report(&self) -> Result<SchedulerReport, StoreError> {
        let run = self.first(sql::status::CHECK_SCHEDULER, &[]).await?;
        let revision = self.first(sql::history::LATEST_REVISION, &[]).await?;
        Ok(SchedulerReport {
            success_at: run
                .as_ref()
                .and_then(|row| as_opt_i64(&row["last_success_at"])),
            error: run
                .as_ref()
                .and_then(|row| row["last_error"].as_str().map(str::to_string)),
            ran_revision: revision
                .as_ref()
                .and_then(|row| as_opt_i64(&row["catalog_revision"])),
        })
    }

    pub(crate) async fn metrics(&self) -> Result<MetricsSnapshot, StoreError> {
        let monitors = self.monitor_gauges().await?;
        let open_incidents = self
            .all(sql::incident::OPEN_COUNTS, &[])
            .await?
            .iter()
            .map(|row| labelled(row, "project_id", "severity"))
            .collect();
        let outbox = self
            .all(sql::status::OUTBOX_COUNTS, &[])
            .await?
            .iter()
            .map(|row| labelled(row, "destination", "state"))
            .collect();
        let runs = self
            .all(sql::status::SCHEDULER_RUNS, &[])
            .await?
            .into_iter()
            .map(|row| RunView {
                name: as_text(&row["job_name"]),
                started_at: as_opt_i64(&row["last_started_at"]),
                finished_at: as_opt_i64(&row["last_finished_at"]),
                success_at: as_opt_i64(&row["last_success_at"]),
                error: row["last_error"].as_str().map(str::to_string),
            })
            .collect();
        Ok(MetricsSnapshot {
            monitors,
            open_incidents,
            outbox,
            runs,
        })
    }
}
