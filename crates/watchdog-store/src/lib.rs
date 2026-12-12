//! Application state for both deployment targets.
//!
//! The schema is the existing D1 migration chain plus additive Marmot
//! metadata. MLS private keys are not stored here. Official MDK storage is a
//! separate database.

mod contract;
mod model;
mod request;
mod schema;
#[cfg(feature = "seal")]
mod seal;
pub mod sql;
#[cfg(feature = "sqlite")]
mod sqlite;

pub use contract::OperationalStore;
pub use model::{
    CheckSample, CheckTotals, ClaimOwnership, CommitOutcome, DayTotals, DeadLetterExport,
    DeliveryEvidence, FailedAlert, HeartbeatStored, HeartbeatWrite, IncidentRecord, LabelledCount,
    LoadedMemory, MaintenanceWindow, MarmotDiagnostics, MarmotProjectRow, MetricsSnapshot,
    MonitorGauge, OnboardReceipt, OutboxLabels, OutboxRow, RetryMode, SchedulerReport, StoreError,
    UpstreamRow, VersionRow, INVALID_ROW_ERROR,
};
pub use request::{
    CatalogFence, CheckCommit, ClaimKind, Completion, DeliveryFinish, EnqueueGuard,
    HeartbeatReport, IncidentFilter, OutboxClaim, TransportReport, VendorCommit,
};
pub use schema::{
    schema_status, MIGRATIONS, REQUIRED_COLUMNS, REQUIRED_INDEXES, REQUIRED_TABLES, SCHEMA_VERSION,
};
#[cfg(feature = "seal")]
pub use seal::{open_secret, seal_secret};
pub use sql::outbox::SETTLEMENT_PREDICATE;
#[cfg(feature = "sqlite")]
pub use sqlite::{CatalogSession, SealedCredentialRow, SqliteStore};
