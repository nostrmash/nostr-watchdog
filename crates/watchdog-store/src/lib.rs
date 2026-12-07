//! Application state for both deployment targets.
//!
//! The schema is the existing D1 migration chain plus additive Marmot
//! metadata. MLS private keys are not stored here. Official MDK storage is a
//! separate database.

mod contract;
pub mod incident_sql;
mod model;
mod request;
mod schema;
#[cfg(feature = "sqlite")]
mod sqlite;

pub use contract::OperationalStore;
pub use model::{
    ClaimOwnership, CommitOutcome, FailedAlert, HeartbeatStored, HeartbeatWrite, LoadedMemory,
    MarmotDiagnostics, MarmotProjectRow, OnboardReceipt, OutboxLabels, OutboxRow, RetryMode,
    StoreError, UpstreamRow, VersionRow, FAIL_INVALID_ROW, INVALID_ROW_ERROR,
};
pub use request::{
    CheckCommit, ClaimKind, Completion, DeliveryFinish, HeartbeatReport, OutboxClaim,
    TransportReport, VendorCommit,
};
pub use schema::{
    schema_status, CHECK_SUCCESS_SQL, DELIVERY_ERRORS_SQL, INCIDENT_CONTROL_SQL, MIGRATIONS,
    MONITOR_OBSERVATIONS_SQL, OUTBOX_STATUS_SQL, REQUIRED_COLUMNS, REQUIRED_INDEXES,
    REQUIRED_TABLES, SCHEMA_VERSION, SETTLEMENT_PREDICATE,
};
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStore;
