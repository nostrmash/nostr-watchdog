//! The status snapshot and retention.

use wasm_bindgen::JsValue;
use watchdog_core::status::{
    ErrorCount, HeartbeatView, OutboxCount, RunView, StateView, StatusSnapshot,
};
use watchdog_store::sql;
use watchdog_store::StoreError;

use super::vendor::vendor_view;
use super::{as_i64, as_opt_i64, as_text, number, D1Store};

impl D1Store<'_> {
    pub(crate) async fn prune(&self, now: i64) -> Result<(), StoreError> {
        let mut statements = Vec::new();
        for (statement, binds) in sql::prune_plan(now) {
            let binds: Vec<JsValue> = binds.into_iter().map(number).collect();
            statements.push(self.prepare(statement, &binds)?);
        }
        self.db
            .batch(statements)
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        Ok(())
    }

    pub(crate) async fn snapshot(&self) -> Result<StatusSnapshot, StoreError> {
        let states = self
            .all(sql::status::MONITOR_STATES, &[])
            .await?
            .into_iter()
            .map(|row| StateView {
                monitor_id: as_text(&row["monitor_id"]),
                status: as_text(&row["status"]),
                last_check_at: as_opt_i64(&row["last_check_at"]),
            })
            .collect();
        let heartbeats = self
            .all(sql::status::HEARTBEAT_TIMES, &[])
            .await?
            .into_iter()
            .map(|row| HeartbeatView {
                monitor_id: as_text(&row["monitor_id"]),
                received_at: as_i64(&row["received_at"]),
            })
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
        let outbox_by_monitor = self
            .all(sql::status::OUTBOX, &[])
            .await?
            .into_iter()
            .map(|row| OutboxCount {
                monitor_id: as_text(&row["monitor_id"]),
                state: as_text(&row["state"]),
                count: as_i64(&row["count"]),
                transport_project: row["transport_project"].as_str().map(str::to_string),
                oldest_critical_pending_at: as_opt_i64(&row["oldest_critical_pending_at"]),
            })
            .collect();
        let open_incident_monitor_ids = self
            .all(sql::incident::OPEN_MONITORS, &[])
            .await?
            .into_iter()
            .map(|row| as_text(&row["monitor_id"]))
            .collect();
        Ok(StatusSnapshot {
            states,
            heartbeats,
            runs,
            vendor_checks: self
                .all(sql::vendor::LIST_VENDORS, &[])
                .await?
                .into_iter()
                .map(vendor_view)
                .collect(),
            outbox_by_monitor,
            open_incident_monitor_ids,
            errors_by_monitor: self
                .all(sql::status::DELIVERY_ERRORS, &[])
                .await?
                .into_iter()
                .map(|row| ErrorCount {
                    monitor_id: as_text(&row["monitor_id"]),
                    error: as_text(&row["last_error"]),
                    count: as_i64(&row["count"]),
                })
                .collect(),
            in_maintenance: Vec::new(),
        })
    }
}
