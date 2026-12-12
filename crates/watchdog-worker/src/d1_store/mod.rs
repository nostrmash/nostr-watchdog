//! D1 adapter for the shared operational store.
//!
//! Batches are the atomic boundary D1 actually provides. A generation mismatch
//! makes the state update match zero rows, and the incident and outbox
//! statements are conditional on that new generation, so a lost race writes
//! nothing.

use serde_json::Value;
use wasm_bindgen::JsValue;
use watchdog_core::domain::{AlertDraft, Destination};
use watchdog_core::status::{StatusSnapshot, VendorView};
use watchdog_store::{
    CatalogFence, CheckCommit, CommitOutcome, Completion, DeliveryFinish, FailedAlert,
    HeartbeatReport, HeartbeatStored, LoadedMemory, MarmotProjectRow, OperationalStore,
    OutboxClaim, OutboxRow, StoreError, UpstreamRow, VendorCommit, VersionRow,
};
use worker::{D1Database, D1PreparedStatement};

mod catalog;
mod heartbeat;
mod history;
mod incident;
mod lease;
mod maintenance;
mod marmot;
mod monitor;
mod outbox;
mod probe;
mod relay_cache;
mod schema;
mod status;
mod transport;
mod vendor;

pub use catalog::{
    catalog_snapshot, commit_book, load_book, publish_self_hosted, rollback_self_hosted,
    stale_publisher_drill, CatalogSnapshot, LoadedBook,
};
pub use probe::probe_completion_fence;
pub use schema::schema_ready;

pub struct D1Store<'a> {
    db: &'a D1Database,
}

impl<'a> D1Store<'a> {
    pub fn new(db: &'a D1Database) -> Self {
        Self { db }
    }

    fn prepare(&self, sql: &str, binds: &[JsValue]) -> Result<D1PreparedStatement, StoreError> {
        self.db
            .prepare(sql)
            .bind(binds)
            .map_err(|error| StoreError::Database(error.to_string()))
    }

    async fn run(&self, sql: &str, binds: &[JsValue]) -> Result<usize, StoreError> {
        let result = self
            .prepare(sql, binds)?
            .run()
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        Ok(result
            .meta()
            .ok()
            .flatten()
            .and_then(|meta| meta.changes)
            .unwrap_or(0))
    }

    async fn first(&self, sql: &str, binds: &[JsValue]) -> Result<Option<Value>, StoreError> {
        self.prepare(sql, binds)?
            .first(None)
            .await
            .map_err(|error| StoreError::Database(error.to_string()))
    }

    async fn all(&self, sql: &str, binds: &[JsValue]) -> Result<Vec<Value>, StoreError> {
        let result = self
            .prepare(sql, binds)?
            .all()
            .await
            .map_err(|error| StoreError::Database(error.to_string()))?;
        result
            .results()
            .map_err(|error| StoreError::Database(error.to_string()))
    }
}

fn parse_json(value: &Value) -> Value {
    value
        .as_str()
        .and_then(|value| serde_json::from_str(value).ok())
        .unwrap_or_default()
}

fn finish_statement_error(error: worker::Error) -> Result<bool, StoreError> {
    let message = error.to_string();
    if ["NULL", "constraint", "Constraint", "UNIQUE"]
        .iter()
        .any(|part| message.contains(part))
    {
        return Ok(false);
    }
    Err(StoreError::Database(message))
}

fn text(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn number(value: i64) -> JsValue {
    JsValue::from_f64(value as f64)
}

fn optional_text(value: Option<&str>) -> JsValue {
    value.map(JsValue::from_str).unwrap_or(JsValue::NULL)
}

fn optional_number(value: Option<i64>) -> JsValue {
    value.map(number).unwrap_or(JsValue::NULL)
}

fn as_i64(value: &Value) -> i64 {
    value.as_f64().unwrap_or(0.0) as i64
}

fn as_opt_i64(value: &Value) -> Option<i64> {
    value.as_f64().map(|number| number as i64)
}

fn as_text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

impl OperationalStore for D1Store<'_> {
    async fn load_memory(&self, monitor_id: &str) -> Result<LoadedMemory, StoreError> {
        D1Store::load_memory(self, monitor_id).await
    }

    async fn commit_check(&self, commit: &CheckCommit<'_>) -> Result<CommitOutcome, StoreError> {
        D1Store::commit_check(self, commit).await
    }

    async fn catalog_fence(&self) -> Result<CatalogFence, StoreError> {
        let row = self
            .first(
                "SELECT COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0) AS generation,
                        COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0) AS revision_id",
                &[],
            )
            .await?;
        let Some(row) = row else {
            return Ok(CatalogFence::NONE);
        };
        Ok(CatalogFence {
            generation: as_i64(&row["generation"]),
            revision_id: as_i64(&row["revision_id"]),
        })
    }

    async fn acquire_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        D1Store::acquire_lease(self, name, owner, until, now).await
    }

    async fn release_lease(&self, name: &str, owner: &str, now: i64) -> Result<(), StoreError> {
        D1Store::release_lease(self, name, owner, now).await
    }

    async fn renew_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        D1Store::renew_lease(self, name, owner, until, now).await
    }

    async fn mark_run(
        &self,
        name: &str,
        owner: &str,
        started_at: Option<i64>,
        finished_at: Option<i64>,
        error: Option<&str>,
        success_at: Option<i64>,
    ) -> Result<bool, StoreError> {
        D1Store::mark_run(
            self,
            name,
            owner,
            started_at,
            finished_at,
            error,
            success_at,
        )
        .await
    }

    async fn last_check_success(&self) -> Result<Option<i64>, StoreError> {
        D1Store::last_check_success(self).await
    }

    async fn last_checks(&self) -> Result<Vec<(String, Option<i64>)>, StoreError> {
        D1Store::last_checks(self).await
    }

    async fn read_heartbeat(
        &self,
        monitor_id: &str,
    ) -> Result<Option<HeartbeatStored>, StoreError> {
        D1Store::read_heartbeat(self, monitor_id).await
    }

    async fn store_heartbeat(
        &self,
        report: &HeartbeatReport<'_>,
    ) -> Result<watchdog_store::HeartbeatWrite, StoreError> {
        D1Store::store_heartbeat(self, report).await
    }

    async fn insert_alert(&self, alert: &AlertDraft, now: i64) -> Result<(), StoreError> {
        D1Store::insert_alert(self, alert, now).await
    }

    async fn insert_alert_if_allowed(
        &self,
        alert: &AlertDraft,
        now: i64,
        prefix: &str,
        since: i64,
        limit: i64,
    ) -> Result<bool, StoreError> {
        D1Store::insert_alert_if_allowed(self, alert, now, prefix, since, limit).await
    }

    async fn count_recent(&self, prefix: &str, since: i64) -> Result<i64, StoreError> {
        D1Store::count_recent(self, prefix, since).await
    }

    async fn claim_outbox(&self, claim: &OutboxClaim<'_>) -> Result<Vec<OutboxRow>, StoreError> {
        D1Store::claim_outbox(self, claim).await
    }

    async fn extend_claim(
        &self,
        id: &str,
        token: &str,
        claim_until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        D1Store::extend_claim(self, id, token, claim_until, now).await
    }

    async fn outbox_state(&self, id: &str) -> Result<Option<String>, StoreError> {
        D1Store::outbox_state(self, id).await
    }

    async fn save_envelope(
        &self,
        id: &str,
        token: &str,
        envelope: &str,
        now: i64,
    ) -> Result<&'static str, StoreError> {
        D1Store::save_envelope(self, id, token, envelope, now).await
    }

    async fn read_envelope(&self, id: &str) -> Result<Option<String>, StoreError> {
        D1Store::read_envelope(self, id).await
    }

    async fn finish_delivery(&self, finish: &DeliveryFinish<'_>) -> Result<bool, StoreError> {
        D1Store::finish_delivery(self, finish).await
    }

    async fn retry_dead_letter(
        &self,
        id: &str,
        now: i64,
    ) -> Result<watchdog_store::RetryMode, StoreError> {
        D1Store::retry_dead_letter(self, id, now).await
    }

    async fn ack_incident(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        D1Store::ack_incident(self, id, now).await
    }

    async fn silence_incident(&self, id: &str, until: i64, now: i64) -> Result<bool, StoreError> {
        D1Store::silence_incident(self, id, until, now).await
    }

    async fn open_incident_control(
        &self,
        id: &str,
        silence_until: Option<i64>,
    ) -> Result<Option<(String, bool)>, StoreError> {
        D1Store::open_incident_control(self, id, silence_until).await
    }

    async fn list_failed(&self) -> Result<Vec<FailedAlert>, StoreError> {
        D1Store::list_failed(self).await
    }

    async fn list_delivery_evidence(
        &self,
    ) -> Result<Vec<watchdog_store::DeliveryEvidence>, StoreError> {
        D1Store::list_delivery_evidence(self).await
    }

    async fn scheduler_report(&self) -> Result<watchdog_store::SchedulerReport, StoreError> {
        D1Store::scheduler_report(self).await
    }

    async fn latest_outbox_state(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        D1Store::latest_outbox_state(self, destination).await
    }
    async fn latest_destination_at(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        D1Store::latest_destination_at(self, destination).await
    }
    async fn latest_project_delivery(
        &self,
        destination: &str,
        project_id: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        D1Store::latest_project_delivery(self, destination, project_id).await
    }

    async fn export_dead_letters(
        &self,
    ) -> Result<Vec<watchdog_store::DeadLetterExport>, StoreError> {
        D1Store::export_dead_letters(self).await
    }

    async fn save_relay_cache(
        &self,
        pubkey: &str,
        relays_json: &str,
        negative: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        D1Store::save_relay_cache(self, pubkey, relays_json, negative, fetched_at, expires_at).await
    }

    async fn relay_cache(
        &self,
        pubkey: &str,
        now: i64,
    ) -> Result<Option<(String, bool)>, StoreError> {
        D1Store::relay_cache(self, pubkey, now).await
    }

    async fn remembered_inbox(&self, pubkey: &str) -> Result<Vec<String>, StoreError> {
        D1Store::remembered_inbox(self, pubkey).await
    }

    async fn prune(&self, now: i64) -> Result<(), StoreError> {
        D1Store::prune(self, now).await
    }

    async fn snapshot(&self) -> Result<StatusSnapshot, StoreError> {
        D1Store::snapshot(self).await
    }

    async fn upsert_marmot_project(
        &self,
        row: &MarmotProjectRow,
        now: i64,
    ) -> Result<(), StoreError> {
        D1Store::upsert_marmot_project(self, row, now).await
    }

    async fn marmot_project(
        &self,
        project_id: &str,
    ) -> Result<Option<MarmotProjectRow>, StoreError> {
        D1Store::marmot_project(self, project_id).await
    }

    async fn installed_version(&self, monitor_id: &str) -> Result<Option<String>, StoreError> {
        D1Store::installed_version(self, monitor_id).await
    }

    async fn read_version(&self, monitor_id: &str) -> Result<Option<VersionRow>, StoreError> {
        D1Store::read_version(self, monitor_id).await
    }

    async fn write_version(
        &self,
        monitor_id: &str,
        row: &VersionRow,
        now: i64,
    ) -> Result<(), StoreError> {
        D1Store::write_version(self, monitor_id, row, now).await
    }

    async fn read_upstream(&self, key: &str) -> Result<Option<UpstreamRow>, StoreError> {
        D1Store::read_upstream(self, key).await
    }

    async fn write_upstream(&self, key: &str, row: &UpstreamRow) -> Result<(), StoreError> {
        D1Store::write_upstream(self, key, row).await
    }

    async fn read_vendor(&self, monitor_id: &str) -> Result<Option<VendorView>, StoreError> {
        D1Store::read_vendor(self, monitor_id).await
    }

    async fn write_vendor(&self, row: &VendorView, now: i64) -> Result<(), StoreError> {
        D1Store::write_vendor(self, row, now).await
    }

    async fn claim_ownership(
        &self,
        id: &str,
        token: &str,
        now: i64,
    ) -> Result<watchdog_store::ClaimOwnership, StoreError> {
        D1Store::claim_ownership(self, id, token, now).await
    }

    async fn finish_with_fallback(
        &self,
        finish: &DeliveryFinish<'_>,
        completion: &Completion<'_>,
    ) -> Result<bool, StoreError> {
        D1Store::finish_with_fallback(self, finish, completion).await
    }

    async fn commit_vendor_cycle(
        &self,
        commit: &VendorCommit<'_>,
    ) -> Result<CommitOutcome, StoreError> {
        D1Store::commit_vendor_cycle(self, commit).await
    }

    async fn read_alert(&self, id: &str) -> Result<Option<OutboxRow>, StoreError> {
        D1Store::read_alert(self, id).await
    }

    async fn acknowledge_alert(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        D1Store::acknowledge_alert(self, id, now).await
    }

    async fn release_open_claims(&self, runtime_id: &str, now: i64) -> Result<usize, StoreError> {
        D1Store::release_open_claims(self, runtime_id, now).await
    }

    async fn settle_expired(&self, now: i64) -> Result<usize, StoreError> {
        D1Store::settle_expired(self, now).await
    }

    async fn settlement_ids(&self, now: i64) -> Result<Vec<String>, StoreError> {
        D1Store::settlement_ids(self, now).await
    }

    async fn settle_one(
        &self,
        id: &str,
        now: i64,
        fallback: Option<&AlertDraft>,
    ) -> Result<bool, StoreError> {
        D1Store::settle_one(self, id, now, fallback).await
    }

    async fn expedite_destination(
        &self,
        destination: Destination,
        now: i64,
    ) -> Result<usize, StoreError> {
        D1Store::expedite_destination(self, destination, now).await
    }

    async fn record_onboarding(
        &self,
        project_id: &str,
        operation_id: &str,
        replace: bool,
        now: i64,
    ) -> Result<Option<watchdog_store::OnboardReceipt>, StoreError> {
        D1Store::record_onboarding(self, project_id, operation_id, replace, now).await
    }

    async fn count_delivery_pressure(&self, now: i64) -> Result<(i64, i64), StoreError> {
        D1Store::count_delivery_pressure(self, now).await
    }

    async fn recent_checks(
        &self,
        monitor_id: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<watchdog_store::CheckSample>, StoreError> {
        D1Store::recent_checks(self, monitor_id, before, limit).await
    }

    async fn check_totals_since(
        &self,
        monitor_id: &str,
        since: i64,
    ) -> Result<watchdog_store::CheckTotals, StoreError> {
        D1Store::check_totals_since(self, monitor_id, since).await
    }

    async fn daily_totals(
        &self,
        monitor_id: &str,
        from_day: i64,
    ) -> Result<Vec<watchdog_store::DayTotals>, StoreError> {
        D1Store::daily_totals(self, monitor_id, from_day).await
    }

    async fn all_daily_totals(
        &self,
        from_day: i64,
    ) -> Result<Vec<(String, watchdog_store::DayTotals)>, StoreError> {
        D1Store::all_daily_totals(self, from_day).await
    }

    async fn monitor_gauges(&self) -> Result<Vec<watchdog_store::MonitorGauge>, StoreError> {
        D1Store::monitor_gauges(self).await
    }

    async fn list_incidents(
        &self,
        filter: &watchdog_store::IncidentFilter<'_>,
    ) -> Result<Vec<watchdog_store::IncidentRecord>, StoreError> {
        D1Store::list_incidents(self, filter).await
    }

    async fn metrics(&self) -> Result<watchdog_store::MetricsSnapshot, StoreError> {
        D1Store::metrics(self).await
    }

    async fn create_maintenance(
        &self,
        window: &watchdog_store::MaintenanceWindow,
        limit: i64,
    ) -> Result<bool, StoreError> {
        D1Store::create_maintenance(self, window, limit).await
    }

    async fn list_maintenance(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<watchdog_store::MaintenanceWindow>, StoreError> {
        D1Store::list_maintenance(self, now, limit).await
    }

    async fn end_maintenance(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        D1Store::end_maintenance(self, id, now).await
    }

    async fn monitors_in_maintenance(&self, now: i64) -> Result<Vec<String>, StoreError> {
        D1Store::monitors_in_maintenance(self, now).await
    }
}
