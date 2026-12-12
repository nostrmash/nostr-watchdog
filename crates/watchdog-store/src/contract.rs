//! Domain persistence operations. Adapters implement this for SQLite and D1.
//!
//! Methods are not `Send`. The Worker runtime is single-threaded, and forcing
//! `Send` would reject D1 futures. The native process runs these calls on a
//! current-thread local task.

use watchdog_core::domain::{AlertDraft, Destination};
use watchdog_core::status::{StatusSnapshot, VendorView};

use crate::model::{
    CheckSample, CheckTotals, ClaimOwnership, CommitOutcome, DayTotals, DeliveryEvidence,
    FailedAlert, HeartbeatStored, HeartbeatWrite, IncidentRecord, LoadedMemory, MaintenanceWindow,
    MarmotProjectRow, MetricsSnapshot, MonitorGauge, OnboardReceipt, OutboxRow, RetryMode,
    SchedulerReport, StoreError, UpstreamRow, VersionRow,
};
use crate::request::{
    CheckCommit, Completion, DeliveryFinish, HeartbeatReport, IncidentFilter, OutboxClaim,
    VendorCommit,
};

// The trait is deliberately not `Send`: D1 futures are single-threaded, and
// every implementation is a concrete type chosen by the runtime.
#[allow(async_fn_in_trait)]
pub trait OperationalStore {
    async fn load_memory(&self, monitor_id: &str) -> Result<LoadedMemory, StoreError>;
    async fn commit_check(&self, commit: &CheckCommit<'_>) -> Result<CommitOutcome, StoreError>;
    /// The stored catalog head. Generation and revision are 0 when unpublished.
    async fn catalog_fence(&self) -> Result<crate::request::CatalogFence, StoreError>;
    async fn acquire_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError>;
    async fn release_lease(&self, name: &str, owner: &str, now: i64) -> Result<(), StoreError>;
    async fn renew_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError>;
    async fn mark_run(
        &self,
        name: &str,
        owner: &str,
        started_at: Option<i64>,
        finished_at: Option<i64>,
        error: Option<&str>,
        success_at: Option<i64>,
    ) -> Result<bool, StoreError>;
    async fn last_check_success(&self) -> Result<Option<i64>, StoreError>;
    async fn last_checks(&self) -> Result<Vec<(String, Option<i64>)>, StoreError>;
    async fn read_heartbeat(&self, monitor_id: &str)
        -> Result<Option<HeartbeatStored>, StoreError>;
    async fn store_heartbeat(
        &self,
        report: &HeartbeatReport<'_>,
    ) -> Result<HeartbeatWrite, StoreError>;
    async fn insert_alert(&self, alert: &AlertDraft, now: i64) -> Result<(), StoreError>;
    async fn insert_alert_if_allowed(
        &self,
        alert: &AlertDraft,
        now: i64,
        prefix: &str,
        since: i64,
        limit: i64,
    ) -> Result<bool, StoreError>;
    async fn count_recent(&self, prefix: &str, since: i64) -> Result<i64, StoreError>;
    async fn claim_outbox(&self, claim: &OutboxClaim<'_>) -> Result<Vec<OutboxRow>, StoreError>;
    async fn extend_claim(
        &self,
        id: &str,
        token: &str,
        claim_until: i64,
        now: i64,
    ) -> Result<bool, StoreError>;
    async fn claim_ownership(
        &self,
        id: &str,
        token: &str,
        now: i64,
    ) -> Result<ClaimOwnership, StoreError>;
    async fn outbox_state(&self, id: &str) -> Result<Option<String>, StoreError>;
    async fn save_envelope(
        &self,
        id: &str,
        token: &str,
        envelope: &str,
        now: i64,
    ) -> Result<&'static str, StoreError>;
    async fn read_envelope(&self, id: &str) -> Result<Option<String>, StoreError>;
    async fn finish_delivery(&self, finish: &DeliveryFinish<'_>) -> Result<bool, StoreError>;
    async fn finish_with_fallback(
        &self,
        finish: &DeliveryFinish<'_>,
        completion: &Completion<'_>,
    ) -> Result<bool, StoreError>;
    async fn retry_dead_letter(&self, id: &str, now: i64) -> Result<RetryMode, StoreError>;
    async fn ack_incident(&self, id: &str, now: i64) -> Result<bool, StoreError>;
    async fn silence_incident(&self, id: &str, until: i64, now: i64) -> Result<bool, StoreError>;
    async fn open_incident_control(
        &self,
        id: &str,
        silence_until: Option<i64>,
    ) -> Result<Option<(String, bool)>, StoreError>;
    async fn list_failed(&self) -> Result<Vec<FailedAlert>, StoreError>;
    /// Recent outbox rows, newest first, without payload text.
    async fn list_delivery_evidence(&self) -> Result<Vec<DeliveryEvidence>, StoreError>;
    /// The check scheduler's last success and the catalog revision on the newest check.
    async fn scheduler_report(&self) -> Result<SchedulerReport, StoreError>;
    async fn latest_outbox_state(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError>;
    /// Newest row for one destination, with `updated_at`.
    async fn latest_destination_at(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError>;
    /// Newest row for one destination and one project. Health is not shared
    /// across projects.
    async fn latest_project_delivery(
        &self,
        destination: &str,
        project_id: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError>;
    async fn export_dead_letters(&self) -> Result<Vec<crate::model::DeadLetterExport>, StoreError>;
    async fn save_relay_cache(
        &self,
        pubkey: &str,
        relays_json: &str,
        negative: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError>;
    async fn relay_cache(
        &self,
        pubkey: &str,
        now: i64,
    ) -> Result<Option<(String, bool)>, StoreError>;
    async fn remembered_inbox(&self, pubkey: &str) -> Result<Vec<String>, StoreError>;
    async fn prune(&self, now: i64) -> Result<(), StoreError>;
    async fn snapshot(&self) -> Result<StatusSnapshot, StoreError>;
    async fn upsert_marmot_project(
        &self,
        row: &MarmotProjectRow,
        now: i64,
    ) -> Result<(), StoreError>;
    async fn marmot_project(
        &self,
        project_id: &str,
    ) -> Result<Option<MarmotProjectRow>, StoreError>;
    async fn installed_version(&self, monitor_id: &str) -> Result<Option<String>, StoreError>;
    async fn read_version(&self, monitor_id: &str) -> Result<Option<VersionRow>, StoreError>;
    async fn write_version(
        &self,
        monitor_id: &str,
        row: &VersionRow,
        now: i64,
    ) -> Result<(), StoreError>;
    async fn read_upstream(&self, key: &str) -> Result<Option<UpstreamRow>, StoreError>;
    async fn write_upstream(&self, key: &str, row: &UpstreamRow) -> Result<(), StoreError>;
    async fn read_vendor(&self, monitor_id: &str) -> Result<Option<VendorView>, StoreError>;
    async fn write_vendor(&self, row: &VendorView, now: i64) -> Result<(), StoreError>;
    async fn commit_vendor_cycle(
        &self,
        commit: &VendorCommit<'_>,
    ) -> Result<CommitOutcome, StoreError>;
    async fn read_alert(&self, id: &str) -> Result<Option<OutboxRow>, StoreError>;
    async fn acknowledge_alert(&self, id: &str, now: i64) -> Result<bool, StoreError>;
    async fn release_open_claims(&self, runtime_id: &str, now: i64) -> Result<usize, StoreError>;
    async fn settle_expired(&self, now: i64) -> Result<usize, StoreError>;
    async fn settlement_ids(&self, now: i64) -> Result<Vec<String>, StoreError>;
    async fn settle_one(
        &self,
        id: &str,
        now: i64,
        fallback: Option<&AlertDraft>,
    ) -> Result<bool, StoreError>;
    async fn expedite_destination(
        &self,
        destination: Destination,
        now: i64,
    ) -> Result<usize, StoreError>;
    async fn record_onboarding(
        &self,
        project_id: &str,
        operation_id: &str,
        replace: bool,
        now: i64,
    ) -> Result<Option<OnboardReceipt>, StoreError>;
    async fn count_delivery_pressure(&self, now: i64) -> Result<(i64, i64), StoreError>;
    /// The checks of one monitor before `before`, newest first.
    async fn recent_checks(
        &self,
        monitor_id: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<CheckSample>, StoreError>;
    /// Totals over the individual checks of one monitor since `since`.
    async fn check_totals_since(
        &self,
        monitor_id: &str,
        since: i64,
    ) -> Result<CheckTotals, StoreError>;
    /// The daily totals of one monitor from the UTC day `from_day`, oldest first.
    async fn daily_totals(
        &self,
        monitor_id: &str,
        from_day: i64,
    ) -> Result<Vec<DayTotals>, StoreError>;
    /// The daily totals of every monitor from the UTC day `from_day`, grouped
    /// by monitor and oldest first within each.
    async fn all_daily_totals(&self, from_day: i64)
        -> Result<Vec<(String, DayTotals)>, StoreError>;
    /// The stored state of every monitor that has been checked.
    async fn monitor_gauges(&self) -> Result<Vec<MonitorGauge>, StoreError>;
    async fn list_incidents(
        &self,
        filter: &IncidentFilter<'_>,
    ) -> Result<Vec<IncidentRecord>, StoreError>;
    async fn metrics(&self) -> Result<MetricsSnapshot, StoreError>;
    /// Stores a maintenance window. `false` when `limit` windows that have not
    /// ended exist already.
    async fn create_maintenance(
        &self,
        window: &MaintenanceWindow,
        limit: i64,
    ) -> Result<bool, StoreError>;
    /// Windows that have not ended at `now`, the earliest first.
    async fn list_maintenance(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<MaintenanceWindow>, StoreError>;
    /// Ends a window now. `false` when it had ended or does not exist.
    async fn end_maintenance(&self, id: &str, now: i64) -> Result<bool, StoreError>;
    /// The monitors inside a maintenance window at `now`.
    async fn monitors_in_maintenance(&self, now: i64) -> Result<Vec<String>, StoreError>;
}
