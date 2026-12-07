//! One migration list for native SQLite and Cloudflare D1.
//!
//! Runtime code validates this list. It does not apply it. Deployment applies
//! the files under `migrations/` with the Wrangler D1 migrator, or the native
//! process applies them inside a transaction when it opens a database.

pub const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_init",
        include_str!("../../../migrations/0001_init.sql"),
    ),
    (
        "0002_hardening",
        include_str!("../../../migrations/0002_hardening.sql"),
    ),
    (
        "0003_vendor_checks",
        include_str!("../../../migrations/0003_vendor_checks.sql"),
    ),
    (
        "0004_vendor_source_state",
        include_str!("../../../migrations/0004_vendor_source_state.sql"),
    ),
    (
        "0005_source_failures",
        include_str!("../../../migrations/0005_source_failures.sql"),
    ),
    (
        "0006_marmot",
        include_str!("../../../migrations/0006_marmot.sql"),
    ),
    (
        "0007_marmot_push_identity",
        include_str!("../../../migrations/0007_marmot_push_identity.sql"),
    ),
    (
        "0008_commit_token",
        include_str!("../../../migrations/0008_commit_token.sql"),
    ),
    (
        "0009_operations",
        include_str!("../../../migrations/0009_operations.sql"),
    ),
    (
        "0010_lifecycle",
        include_str!("../../../migrations/0010_lifecycle.sql"),
    ),
    (
        "0011_delivery_fencing",
        include_str!("../../../migrations/0011_delivery_fencing.sql"),
    ),
    (
        "0012_transport_evidence",
        include_str!("../../../migrations/0012_transport_evidence.sql"),
    ),
    (
        "0013_check_history",
        include_str!("../../../migrations/0013_check_history.sql"),
    ),
    (
        "0014_secondary_page_maintenance",
        include_str!("../../../migrations/0014_secondary_page_maintenance.sql"),
    ),
];

pub const SCHEMA_VERSION: &str = "0014_secondary_page_maintenance";

/// Columns the running binary selects. A ledger entry without the column is
/// not ready. A column without its ledger entry is not ready either.
pub const REQUIRED_COLUMNS: &[(&str, &str)] = &[
    ("monitor_state", "commit_token"),
    ("monitor_state", "generation"),
    ("monitor_state", "consecutive_unknowns"),
    ("alert_outbox", "claim_token"),
    ("alert_outbox", "message_state"),
    ("alert_outbox", "push_state"),
    ("alert_outbox", "message_attempts"),
    ("alert_outbox", "push_attempts"),
    ("alert_outbox", "logical_id"),
    ("alert_outbox", "submission_generation"),
    ("alert_outbox", "message_reconcile_attempts"),
    ("alert_outbox", "token_wait_attempts"),
    ("alert_outbox", "push_publication_attempts"),
    ("alert_outbox", "settled_at"),
    ("alert_outbox", "operation_id"),
    ("alert_outbox", "claim_owner"),
    ("alert_outbox", "terminal_reason"),
    ("alert_outbox", "completion_token"),
    ("alert_outbox", "operation_started_at"),
    ("alert_outbox", "message_phase_started_at"),
    ("alert_outbox", "push_phase_started_at"),
    ("alert_outbox", "auth_message_submissions"),
    ("alert_outbox", "auth_message_publications"),
    ("alert_outbox", "auth_message_reconciles"),
    ("alert_outbox", "auth_ambiguous_reconciles"),
    ("alert_outbox", "auth_token_waits"),
    ("alert_outbox", "auth_push_publications"),
    ("alert_outbox", "auth_push_reconciles"),
    ("alert_outbox", "push_event_id"),
    ("alert_outbox", "evidence"),
    ("alert_outbox", "transport_disposition"),
    ("alert_outbox", "transport_updated_at"),
    ("incidents", "decision_generation"),
    ("incidents", "acked_at"),
    ("scheduler_runs", "run_owner"),
    ("scheduler_runs", "last_success_at"),
    ("observed_versions", "generation"),
    ("observed_versions", "security_reminded_at"),
    ("vendor_checks", "generation"),
    ("vendor_checks", "coverage"),
    ("heartbeats", "reported_at"),
    ("marmot_projects", "onboard_idempotency_key"),
    ("marmot_push_records", "group_id_hex"),
    ("check_history", "error_class"),
    ("check_rollups", "inconclusive"),
    ("incidents", "critical_at"),
    ("incidents", "secondary_paged_at"),
    ("maintenance_windows", "ends_at"),
];

pub const REQUIRED_INDEXES: &[&str] = &[
    "incidents_one_open_kind",
    "incidents_project_status",
    "incidents_closed",
    "alert_outbox_due",
    "alert_outbox_state",
    "alert_outbox_logical",
    "alert_outbox_operation",
    "alert_outbox_owner",
    "alert_outbox_completion",
    "heartbeat_nonces_expiry",
    "relay_list_cache_expiry",
    "idx_marmot_push_records_group",
    "incidents_opened",
    "maintenance_windows_ends",
];

pub const REQUIRED_TABLES: &[&str] = &[
    "monitor_state",
    "incidents",
    "alert_outbox",
    "observed_versions",
    "upstream_cache",
    "heartbeats",
    "heartbeat_nonces",
    "relay_list_cache",
    "scheduler_leases",
    "scheduler_runs",
    "vendor_checks",
    "marmot_projects",
    "marmot_push_records",
    "schema_migrations",
    "marmot_onboard_history",
    "check_history",
    "check_rollups",
    "maintenance_windows",
];

/// `applied` is the migration ledger. `missing` names absent tables, columns,
/// or indexes (`table.column` or `index:name`). An id this binary does not
/// know is a newer schema and is refused.
pub fn schema_status(applied: &[String], missing: &[String]) -> Result<(), &'static str> {
    if !missing.is_empty() {
        return Err("schema_not_ready");
    }
    for (id, _) in MIGRATIONS {
        if !applied.iter().any(|row| row == id) {
            return Err("schema_not_ready");
        }
    }
    for id in applied {
        if !MIGRATIONS.iter().any(|(known, _)| known == id) {
            return Err("schema_unsupported");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<String> {
        MIGRATIONS.iter().map(|(id, _)| (*id).to_string()).collect()
    }

    #[test]
    fn current_ledger_is_ready_and_drift_is_closed() {
        assert_eq!(schema_status(&all(), &[]), Ok(()));
        assert_eq!(
            schema_status(&all(), &["monitor_state.commit_token".to_string()]),
            Err("schema_not_ready")
        );
        let mut missing = all();
        missing.pop();
        assert_eq!(schema_status(&missing, &[]), Err("schema_not_ready"));
        let mut newer = all();
        newer.push("0010_future".to_string());
        assert_eq!(schema_status(&newer, &[]), Err("schema_unsupported"));
        assert_eq!(SCHEMA_VERSION, MIGRATIONS.last().unwrap().0);
        assert!(REQUIRED_TABLES.contains(&"alert_outbox"));
        assert!(REQUIRED_INDEXES.contains(&"alert_outbox_logical"));
        assert!(REQUIRED_COLUMNS
            .iter()
            .any(|(table, column)| *table == "alert_outbox" && *column == "message_state"));
    }
}
