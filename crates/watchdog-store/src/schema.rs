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
    (
        "0015_catalog_revisions",
        include_str!("../../../migrations/0015_catalog_revisions.sql"),
    ),
];

pub const SCHEMA_VERSION: &str = "0015_catalog_revisions";

/// Migration ids this binary recognizes and does not require or apply.
///
/// A compatibility revision lists the next id here and does not add its SQL
/// to [`MIGRATIONS`] or to `migrations/`. Knowing an id is not applying it.
/// Ids this binary recognizes and does not require. The file is the only list.
pub fn forward_compatible_ids() -> Vec<&'static str> {
    include_str!("../../../schema/forward-compatible.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Refuse before any migration write when the ledger contains an id this
/// binary does not know. Optional ids are accepted and are not returned as
/// work. The caller applies only required ids that are still absent.
#[cfg_attr(not(any(test, feature = "sqlite")), allow(dead_code))]
pub fn startup_plan(applied: &[String]) -> Result<(), &'static str> {
    let optional = forward_compatible_ids();
    for id in applied {
        let required = MIGRATIONS.iter().any(|(known, _)| known == id);
        let known = required || optional.iter().any(|row| row == id);
        if !known {
            return Err("schema_unsupported");
        }
    }
    Ok(())
}

/// How a binary treats one migration id.
///
/// Native startup is the caller. The Worker build does not open SQLite.
#[cfg_attr(not(any(test, feature = "sqlite")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationRole {
    /// The binary refuses to run until this id is in the ledger, and startup
    /// may apply its SQL.
    Required,
    /// Known, not required, and never applied by this binary.
    #[cfg_attr(not(test), allow(dead_code))]
    OptionalCompatible,
}

/// Whether startup should apply `id`. Only a required id that is not yet in
/// the ledger qualifies. An optional compatible id never does.
#[cfg_attr(not(any(test, feature = "sqlite")), allow(dead_code))]
pub fn apply_on_open(role: MigrationRole, id: &str, applied: &[String]) -> bool {
    role == MigrationRole::Required && !applied.iter().any(|row| row == id)
}

/// Ledger check shared by the Worker and the native process.
///
/// `missing` names absent tables, columns, or indexes. An applied id that is
/// neither required nor optional compatible is `schema_unsupported`. A missing
/// required id is `schema_not_ready`. An optional compatible id may be absent
/// or present.
pub fn ledger_status(
    required: &[&str],
    optional: &[&str],
    applied: &[String],
    missing: &[String],
) -> Result<(), &'static str> {
    if !missing.is_empty() {
        return Err("schema_not_ready");
    }
    for id in required {
        if !applied.iter().any(|row| row == id) {
            return Err("schema_not_ready");
        }
    }
    for id in applied {
        let known = required.iter().any(|row| row == id) || optional.iter().any(|row| row == id);
        if !known {
            return Err("schema_unsupported");
        }
    }
    Ok(())
}

/// Ids the deploy step may apply. A file is eligible only when the revision
/// that is already live declared it forward compatible, the revision being
/// uploaded requires it, and the ledger does not already contain it.
///
/// The production workflow applies this rule in `scripts/schema-plan.sh`.
/// This function is the same rule for tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn eligible_migrations(
    live_forward_compatible: &[&str],
    uploading_required: &[&str],
    files: &[&str],
    applied: &[&str],
) -> Result<Vec<String>, String> {
    for id in uploading_required {
        if applied.contains(id) {
            continue;
        }
        if !live_forward_compatible.contains(id) {
            return Err(format!(
                "live revision has not declared {id} forward compatible"
            ));
        }
        if !files.contains(id) {
            return Err(format!("migration file for {id} is not in this revision"));
        }
    }
    let mut apply = Vec::new();
    for id in files {
        if applied.contains(id) || !uploading_required.contains(id) {
            continue;
        }
        if live_forward_compatible.contains(id) {
            apply.push((*id).to_string());
        }
    }
    Ok(apply)
}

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
    ("catalog_revisions", "hash"),
    ("catalog_revisions", "author"),
    ("catalog_head", "generation"),
    ("catalog_credentials", "ciphertext"),
    ("catalog_credentials", "usable"),
    ("catalog_audits", "operation"),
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
    "catalog_credentials_project",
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
    "catalog_revisions",
    "catalog_head",
    "catalog_credentials",
    "catalog_audits",
];

/// `applied` is the migration ledger. `missing` names absent tables, columns,
/// or indexes (`table.column` or `index:name`). An id this binary does not
/// know is a newer schema and is refused.
pub fn schema_status(applied: &[String], missing: &[String]) -> Result<(), &'static str> {
    let required: Vec<&str> = MIGRATIONS.iter().map(|(id, _)| *id).collect();
    let optional = forward_compatible_ids();
    ledger_status(&required, &optional, applied, missing)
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
        for id in forward_compatible_ids() {
            assert!(!MIGRATIONS.iter().any(|(known, _)| *known == id));
        }
        assert_eq!(forward_compatible_ids(), ["0016_catalog_revision"]);
        let mut declared = all();
        declared.push("0016_catalog_revision".to_string());
        assert_eq!(schema_status(&declared, &[]), Ok(()));
        assert_eq!(startup_plan(&declared), Ok(()));
        assert_eq!(SCHEMA_VERSION, "0015_catalog_revisions");
        assert_eq!(startup_plan(&all()), Ok(()));
        let mut unknown = all();
        unknown.push("0099_unknown".to_string());
        assert_eq!(startup_plan(&unknown), Err("schema_unsupported"));
    }

    #[test]
    fn an_optional_id_is_accepted_and_is_not_applied() {
        let required = ["0001_init"];
        let optional = ["0002_future"];
        let applied = vec!["0001_init".to_string()];
        assert_eq!(ledger_status(&required, &optional, &applied, &[]), Ok(()));
        let with_future = vec!["0001_init".to_string(), "0002_future".to_string()];
        assert_eq!(
            ledger_status(&required, &optional, &with_future, &[]),
            Ok(())
        );
        let unknown = vec!["0001_init".to_string(), "0003_other".to_string()];
        assert_eq!(
            ledger_status(&required, &optional, &unknown, &[]),
            Err("schema_unsupported")
        );
        assert_eq!(
            ledger_status(&required, &optional, &[], &[]),
            Err("schema_not_ready")
        );
        assert!(!apply_on_open(
            MigrationRole::OptionalCompatible,
            "0002_future",
            &applied
        ));
        assert!(apply_on_open(
            MigrationRole::Required,
            "0002_future",
            &applied
        ));
        assert!(!apply_on_open(
            MigrationRole::Required,
            "0001_init",
            &applied
        ));
    }

    #[test]
    fn a_deploy_applies_only_what_the_live_revision_declared() {
        let live = ["0002_future"];
        let required = ["0001_init", "0002_future"];
        let files = ["0001_init", "0002_future"];
        let applied = ["0001_init"];
        assert_eq!(
            eligible_migrations(&live, &required, &files, &applied).unwrap(),
            vec!["0002_future".to_string()]
        );
        assert!(eligible_migrations(&[], &required, &files, &applied).is_err());
        assert!(eligible_migrations(&live, &required, &applied, &[]).is_err());
        let again = ["0001_init", "0002_future"];
        assert_eq!(
            eligible_migrations(&live, &required, &files, &again).unwrap(),
            Vec::<String>::new()
        );
        // A compatibility revision recognizes the id and does not require it,
        // so the planner applies nothing even if a file were present.
        assert_eq!(
            eligible_migrations(&live, &["0001_init"], &files, &applied).unwrap(),
            Vec::<String>::new()
        );
        assert!(REQUIRED_TABLES.contains(&"alert_outbox"));
        assert!(REQUIRED_INDEXES.contains(&"alert_outbox_logical"));
        assert!(REQUIRED_COLUMNS
            .iter()
            .any(|(table, column)| *table == "alert_outbox" && *column == "message_state"));
    }
}
