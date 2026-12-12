//! The native storage adapter, on SQLite.
//!
//! Each table group has its own module. The methods are synchronous and hold
//! the one connection for the length of a call. `OperationalStore` is
//! implemented below by calling them.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use watchdog_core::domain::Destination;

use crate::model::{
    CheckSample, CheckTotals, ClaimOwnership, CommitOutcome, DayTotals, DeadLetterExport,
    DeliveryEvidence, FailedAlert, HeartbeatStored, HeartbeatWrite, IncidentRecord, LoadedMemory,
    MaintenanceWindow, MarmotProjectRow, MetricsSnapshot, MonitorGauge, OnboardReceipt, OutboxRow,
    RetryMode, SchedulerReport, StoreError, UpstreamRow, VersionRow,
};
use crate::request::{
    CatalogFence, CheckCommit, Completion, DeliveryFinish, HeartbeatReport, IncidentFilter,
    OutboxClaim, VendorCommit,
};
use crate::{sql, OperationalStore};

mod catalog;
pub use catalog::{CatalogSession, SealedCredentialRow};
mod heartbeat;
mod history;
mod incident;
mod lease;
mod maintenance;
mod marmot;
mod monitor;
mod outbox;
mod relay_cache;
mod status;
mod vendor;

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        StoreError::Database(value.to_string())
    }
}

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| StoreError::Database(error.to_string()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|error| StoreError::Database(error.to_string()))?;
                }
            }
        }
        if !path.exists() {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(path)
                .map_err(|error| StoreError::Database(error.to_string()))?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.migrate()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| StoreError::Database(error.to_string()))?;
        }
        Ok(store)
    }

    /// The catalog head this connection would accept a check against.
    pub fn catalog_fence(&self) -> Result<CatalogFence, StoreError> {
        let conn = self.lock()?;
        let (generation, revision_id) = conn.query_row(
            "SELECT COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0),
                    COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(CatalogFence {
            generation,
            revision_id,
        })
    }

    /// The head and the document it names, from one statement.
    pub fn catalog_snapshot(&self) -> Result<(CatalogFence, Option<String>), StoreError> {
        let conn = self.lock()?;
        let (generation, revision_id, document): (i64, i64, Option<String>) = conn.query_row(
            "SELECT COALESCE((SELECT generation FROM catalog_head WHERE singleton = 1), 0),
                    COALESCE((SELECT revision_id FROM catalog_head WHERE singleton = 1), 0),
                    (SELECT document FROM catalog_revisions WHERE id = (
                        SELECT revision_id FROM catalog_head WHERE singleton = 1
                    ))",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if revision_id != 0 && document.as_deref().unwrap_or("").is_empty() {
            return Err(StoreError::Database(
                "catalog head names a missing revision".into(),
            ));
        }
        Ok((
            CatalogFence {
                generation,
                revision_id,
            },
            document.filter(|_| revision_id != 0),
        ))
    }

    pub fn memory() -> Result<Self, StoreError> {
        let store = Self {
            conn: Arc::new(Mutex::new(Connection::open_in_memory()?)),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let ledger_exists: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if ledger_exists {
            let applied = applied_ids(&conn)?;
            // An unknown id stops startup before this open writes SQL.
            crate::schema::startup_plan(&applied)
                .map_err(|error| StoreError::Database(error.to_string()))?;
        }
        conn.execute_batch(sql::migration::CREATE_LEDGER)?;
        // Only required migrations. Forward-compatible ids are known and are
        // not in MIGRATIONS, so startup does not apply them.
        let applied = applied_ids(&conn)?;
        for (id, sql) in crate::schema::MIGRATIONS {
            if !crate::schema::apply_on_open(crate::schema::MigrationRole::Required, id, &applied) {
                continue;
            }
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, ?2)",
                params![id, 0],
            )?;
            tx.commit()?;
        }
        validate_open_schema(&conn)?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::Poison)
    }
}

impl OperationalStore for SqliteStore {
    async fn load_memory(&self, monitor_id: &str) -> Result<LoadedMemory, StoreError> {
        SqliteStore::load_memory(self, monitor_id)
    }
    async fn commit_check(&self, commit: &CheckCommit<'_>) -> Result<CommitOutcome, StoreError> {
        SqliteStore::commit_check(self, commit)
    }
    async fn catalog_fence(&self) -> Result<CatalogFence, StoreError> {
        SqliteStore::catalog_fence(self)
    }
    async fn acquire_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        SqliteStore::acquire_lease(self, name, owner, until, now)
    }
    async fn release_lease(&self, name: &str, owner: &str, now: i64) -> Result<(), StoreError> {
        SqliteStore::release_lease(self, name, owner, now)
    }
    async fn renew_lease(
        &self,
        name: &str,
        owner: &str,
        until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        SqliteStore::renew_lease(self, name, owner, until, now)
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
        SqliteStore::mark_run(
            self,
            name,
            owner,
            started_at,
            finished_at,
            error,
            success_at,
        )
    }
    async fn last_check_success(&self) -> Result<Option<i64>, StoreError> {
        Ok(self
            .lock()?
            .query_row(sql::status::CHECK_SUCCESS, [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten())
    }
    async fn last_checks(&self) -> Result<Vec<(String, Option<i64>)>, StoreError> {
        SqliteStore::last_checks(self)
    }
    async fn read_heartbeat(
        &self,
        monitor_id: &str,
    ) -> Result<Option<HeartbeatStored>, StoreError> {
        SqliteStore::read_heartbeat(self, monitor_id)
    }
    async fn store_heartbeat(
        &self,
        report: &HeartbeatReport<'_>,
    ) -> Result<HeartbeatWrite, StoreError> {
        SqliteStore::store_heartbeat(self, report)
    }
    async fn insert_alert(
        &self,
        alert: &watchdog_core::domain::AlertDraft,
        now: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::insert_alert(self, alert, now)
    }
    async fn insert_alert_if_allowed(
        &self,
        alert: &watchdog_core::domain::AlertDraft,
        now: i64,
        prefix: &str,
        since: i64,
        limit: i64,
    ) -> Result<bool, StoreError> {
        SqliteStore::insert_alert_if_allowed(self, alert, now, prefix, since, limit)
    }
    async fn count_recent(&self, prefix: &str, since: i64) -> Result<i64, StoreError> {
        SqliteStore::count_recent(self, prefix, since)
    }
    async fn claim_outbox(&self, claim: &OutboxClaim<'_>) -> Result<Vec<OutboxRow>, StoreError> {
        SqliteStore::claim_outbox(self, claim)
    }
    async fn claim_ownership(
        &self,
        id: &str,
        token: &str,
        now: i64,
    ) -> Result<ClaimOwnership, StoreError> {
        SqliteStore::claim_ownership(self, id, token, now)
    }
    async fn extend_claim(
        &self,
        id: &str,
        token: &str,
        claim_until: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        SqliteStore::extend_claim(self, id, token, claim_until, now)
    }
    async fn outbox_state(&self, id: &str) -> Result<Option<String>, StoreError> {
        SqliteStore::outbox_state(self, id)
    }
    async fn save_envelope(
        &self,
        id: &str,
        token: &str,
        envelope: &str,
        now: i64,
    ) -> Result<&'static str, StoreError> {
        SqliteStore::save_envelope(self, id, token, envelope, now)
    }
    async fn read_envelope(&self, id: &str) -> Result<Option<String>, StoreError> {
        SqliteStore::read_envelope(self, id)
    }
    async fn finish_delivery(&self, finish: &DeliveryFinish<'_>) -> Result<bool, StoreError> {
        SqliteStore::finish_delivery(self, finish)
    }
    async fn finish_with_fallback(
        &self,
        finish: &DeliveryFinish<'_>,
        completion: &Completion<'_>,
    ) -> Result<bool, StoreError> {
        SqliteStore::finish_with_fallback(self, finish, completion)
    }
    async fn retry_dead_letter(&self, id: &str, now: i64) -> Result<RetryMode, StoreError> {
        SqliteStore::retry_dead_letter(self, id, now)
    }
    async fn ack_incident(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        SqliteStore::ack_incident(self, id, now)
    }
    async fn silence_incident(&self, id: &str, until: i64, now: i64) -> Result<bool, StoreError> {
        SqliteStore::silence_incident(self, id, until, now)
    }
    async fn open_incident_control(
        &self,
        id: &str,
        silence_until: Option<i64>,
    ) -> Result<Option<(String, bool)>, StoreError> {
        SqliteStore::open_incident_control(self, id, silence_until)
    }
    async fn list_failed(&self) -> Result<Vec<FailedAlert>, StoreError> {
        SqliteStore::list_failed(self)
    }
    async fn list_delivery_evidence(&self) -> Result<Vec<DeliveryEvidence>, StoreError> {
        SqliteStore::list_delivery_evidence(self)
    }
    async fn scheduler_report(&self) -> Result<SchedulerReport, StoreError> {
        SqliteStore::scheduler_report(self)
    }
    async fn latest_outbox_state(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        SqliteStore::latest_outbox_state(self, destination)
    }
    async fn latest_destination_at(
        &self,
        destination: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        SqliteStore::latest_destination_at(self, destination)
    }
    async fn latest_project_delivery(
        &self,
        destination: &str,
        project_id: &str,
    ) -> Result<Option<(String, Option<String>, i64)>, StoreError> {
        SqliteStore::latest_project_delivery(self, destination, project_id)
    }
    async fn export_dead_letters(&self) -> Result<Vec<DeadLetterExport>, StoreError> {
        SqliteStore::export_dead_letters(self)
    }
    async fn save_relay_cache(
        &self,
        pubkey: &str,
        relays_json: &str,
        negative: bool,
        fetched_at: i64,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::save_relay_cache(self, pubkey, relays_json, negative, fetched_at, expires_at)
    }
    async fn relay_cache(
        &self,
        pubkey: &str,
        now: i64,
    ) -> Result<Option<(String, bool)>, StoreError> {
        SqliteStore::relay_cache(self, pubkey, now)
    }
    async fn remembered_inbox(&self, pubkey: &str) -> Result<Vec<String>, StoreError> {
        SqliteStore::remembered_inbox(self, pubkey)
    }
    async fn prune(&self, now: i64) -> Result<(), StoreError> {
        SqliteStore::prune(self, now)
    }
    async fn snapshot(&self) -> Result<watchdog_core::status::StatusSnapshot, StoreError> {
        SqliteStore::snapshot(self)
    }
    async fn upsert_marmot_project(
        &self,
        row: &MarmotProjectRow,
        now: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::upsert_marmot_project(self, row, now)
    }
    async fn marmot_project(
        &self,
        project_id: &str,
    ) -> Result<Option<MarmotProjectRow>, StoreError> {
        SqliteStore::marmot_project(self, project_id)
    }
    async fn installed_version(&self, monitor_id: &str) -> Result<Option<String>, StoreError> {
        SqliteStore::installed_version(self, monitor_id)
    }
    async fn read_version(&self, monitor_id: &str) -> Result<Option<VersionRow>, StoreError> {
        SqliteStore::read_version(self, monitor_id)
    }
    async fn write_version(
        &self,
        monitor_id: &str,
        row: &VersionRow,
        now: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::write_version(self, monitor_id, row, now)
    }
    async fn read_upstream(&self, key: &str) -> Result<Option<UpstreamRow>, StoreError> {
        SqliteStore::read_upstream(self, key)
    }
    async fn write_upstream(&self, key: &str, row: &UpstreamRow) -> Result<(), StoreError> {
        SqliteStore::write_upstream(self, key, row)
    }
    async fn read_vendor(
        &self,
        monitor_id: &str,
    ) -> Result<Option<watchdog_core::status::VendorView>, StoreError> {
        SqliteStore::read_vendor(self, monitor_id)
    }
    async fn write_vendor(
        &self,
        row: &watchdog_core::status::VendorView,
        now: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::write_vendor(self, row, now)
    }
    async fn commit_vendor_cycle(
        &self,
        commit: &VendorCommit<'_>,
    ) -> Result<CommitOutcome, StoreError> {
        SqliteStore::commit_vendor_cycle(self, commit)
    }
    async fn read_alert(&self, id: &str) -> Result<Option<OutboxRow>, StoreError> {
        SqliteStore::read_outbox_row(self, id)
    }
    async fn acknowledge_alert(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        SqliteStore::acknowledge_alert(self, id, now)
    }
    async fn release_open_claims(&self, runtime_id: &str, now: i64) -> Result<usize, StoreError> {
        SqliteStore::release_open_claims(self, runtime_id, now)
    }
    async fn settle_expired(&self, now: i64) -> Result<usize, StoreError> {
        SqliteStore::settle_expired(self, now)
    }
    async fn settlement_ids(&self, now: i64) -> Result<Vec<String>, StoreError> {
        SqliteStore::settlement_ids(self, now)
    }
    async fn settle_one(
        &self,
        id: &str,
        now: i64,
        fallback: Option<&watchdog_core::domain::AlertDraft>,
    ) -> Result<bool, StoreError> {
        SqliteStore::settle_one(self, id, now, fallback)
    }
    async fn expedite_destination(
        &self,
        destination: Destination,
        now: i64,
    ) -> Result<usize, StoreError> {
        SqliteStore::expedite_destination(self, destination, now)
    }
    async fn record_onboarding(
        &self,
        project_id: &str,
        operation_id: &str,
        replace: bool,
        now: i64,
    ) -> Result<Option<OnboardReceipt>, StoreError> {
        SqliteStore::record_onboarding(self, project_id, operation_id, replace, now)
    }
    async fn count_delivery_pressure(&self, now: i64) -> Result<(i64, i64), StoreError> {
        SqliteStore::count_delivery_pressure(self, now)
    }
    async fn recent_checks(
        &self,
        monitor_id: &str,
        before: i64,
        limit: i64,
    ) -> Result<Vec<CheckSample>, StoreError> {
        SqliteStore::recent_checks(self, monitor_id, before, limit)
    }
    async fn check_totals_since(
        &self,
        monitor_id: &str,
        since: i64,
    ) -> Result<CheckTotals, StoreError> {
        SqliteStore::check_totals_since(self, monitor_id, since)
    }
    async fn daily_totals(
        &self,
        monitor_id: &str,
        from_day: i64,
    ) -> Result<Vec<DayTotals>, StoreError> {
        SqliteStore::daily_totals(self, monitor_id, from_day)
    }
    async fn all_daily_totals(
        &self,
        from_day: i64,
    ) -> Result<Vec<(String, DayTotals)>, StoreError> {
        SqliteStore::all_daily_totals(self, from_day)
    }
    async fn monitor_gauges(&self) -> Result<Vec<MonitorGauge>, StoreError> {
        SqliteStore::monitor_gauges(self)
    }
    async fn list_incidents(
        &self,
        filter: &IncidentFilter<'_>,
    ) -> Result<Vec<IncidentRecord>, StoreError> {
        SqliteStore::list_incidents(self, filter)
    }
    async fn metrics(&self) -> Result<MetricsSnapshot, StoreError> {
        SqliteStore::metrics(self)
    }
    async fn create_maintenance(
        &self,
        window: &MaintenanceWindow,
        limit: i64,
    ) -> Result<bool, StoreError> {
        SqliteStore::create_maintenance(self, window, limit)
    }
    async fn list_maintenance(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<MaintenanceWindow>, StoreError> {
        SqliteStore::list_maintenance(self, now, limit)
    }
    async fn end_maintenance(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        SqliteStore::end_maintenance(self, id, now)
    }
    async fn monitors_in_maintenance(&self, now: i64) -> Result<Vec<String>, StoreError> {
        SqliteStore::monitors_in_maintenance(self, now)
    }
}

fn logical_notification_id(dedupe_key: &str) -> String {
    watchdog_core::settings::logical_notification_key(dedupe_key).to_string()
}

fn applied_ids(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare("SELECT id FROM schema_migrations")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn validate_open_schema(conn: &Connection) -> Result<(), StoreError> {
    let mut missing = Vec::new();
    for table in crate::schema::REQUIRED_TABLES {
        let present: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![table],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !present {
            missing.push((*table).to_string());
        }
    }
    for (table, column) in crate::schema::REQUIRED_COLUMNS {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !names.iter().any(|name| name == column) {
            missing.push(format!("{table}.{column}"));
        }
    }
    for index in crate::schema::REQUIRED_INDEXES {
        let present: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1",
                params![index],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !present {
            missing.push(format!("index:{index}"));
        }
    }
    let mut stmt = conn.prepare(sql::migration::APPLIED)?;
    let applied = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    crate::schema::schema_status(&applied, &missing)
        .map_err(|error| StoreError::Database(error.to_string()))
}

fn is_constraint(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

#[cfg(test)]
mod history_tests;
#[cfg(test)]
mod maintenance_tests;
#[cfg(test)]
mod tests;
