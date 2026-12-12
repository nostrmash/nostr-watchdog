//! Persistence values shared by the native SQLite adapter and the Worker D1 adapter.

use thiserror::Error;
use watchdog_core::domain::{AlertClass, DeliveryState, Destination, MonitorMemory, Severity};
use watchdog_core::status::RunView;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(String),
    #[error("database lock poisoned")]
    Poison,
    #[error("stored value is invalid")]
    Invalid,
}

#[derive(Clone, Debug)]
pub struct LoadedMemory {
    pub memory: MonitorMemory,
    pub generation: i64,
}

#[derive(Clone, Debug)]
pub struct CommitOutcome {
    pub committed: bool,
}

/// Result of one heartbeat write. Database failures stay on [`StoreError`].
/// Replay and a stale observation are successful classifications, not failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatWrite {
    Stored,
    Replay,
    /// `reported_at` is older than, or equal to, the stored observation.
    /// The nonce is consumed. Stored progress is unchanged.
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryMode {
    Missing,
    /// The prepared envelope is still stored. This is the same submission.
    SameOperation,
    /// No envelope exists, so a later NIP-17 delivery may build a new event.
    NewSubmission,
    /// Marmot or another journaled transport. Reconcile the same operation.
    Reconcile,
}

impl RetryMode {
    /// How an operator retry continues a failed row. A destination this
    /// build does not know is treated like NIP-17: the stored envelope decides.
    pub fn for_failed(destination: Option<Destination>, has_envelope: bool) -> Self {
        match destination {
            Some(Destination::Marmot) => Self::Reconcile,
            Some(
                Destination::Telegram
                | Destination::Webhook
                | Destination::SecondaryWebhook
                | Destination::Email,
            ) => Self::SameOperation,
            Some(Destination::Nostr) | None if has_envelope => Self::SameOperation,
            Some(Destination::Nostr) | None => Self::NewSubmission,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOwnership {
    Active { until: i64 },
    Expired,
    Lost,
    Missing,
}

/// `last_error` of an outbox row whose stored names could not be parsed.
pub const INVALID_ROW_ERROR: &str = "project_invalid";

#[derive(Clone, Debug)]
pub struct FailedAlert {
    pub id: String,
    pub monitor_id: String,
    pub destination: String,
    pub last_error: Option<String>,
}

/// One outbox row the dashboard can show. The payload is not included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryEvidence {
    pub id: String,
    pub incident_id: Option<String>,
    pub monitor_id: String,
    pub destination: String,
    pub state: String,
    pub message_state: Option<String>,
    pub push_state: Option<String>,
    pub updated_at: i64,
}

/// The check scheduler's last success and the catalog revision recorded on
/// the newest check. `ran_revision` is absent when no check stored one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerReport {
    pub success_at: Option<i64>,
    pub error: Option<String>,
    pub ran_revision: Option<i64>,
}

/// A failed outbox row reduced to operational counters. No payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLetterExport {
    pub destination: String,
    pub state: String,
    pub message_state: Option<String>,
    pub attempt_count: i64,
    pub message_attempts: i64,
    pub push_attempts: i64,
    pub updated_at: i64,
    pub last_error: Option<String>,
}

/// The four closed vocabularies of an outbox row, parsed where the row is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxLabels {
    pub alert_class: AlertClass,
    pub destination: Destination,
    pub severity: Severity,
    pub state: DeliveryState,
}

impl OutboxLabels {
    /// `None` when any stored name is outside its vocabulary.
    pub fn parse(
        alert_class: &str,
        destination: &str,
        severity: &str,
        state: &str,
    ) -> Option<Self> {
        Some(Self {
            alert_class: AlertClass::parse(alert_class)?,
            destination: Destination::parse(destination)?,
            severity: Severity::parse(severity)?,
            state: DeliveryState::parse(state)?,
        })
    }
}

/// One notification in the durable outbox.
///
/// `alert_class`, `destination`, `severity` and `state` are parsed by the
/// storage adapter. A row with an unknown name is never returned: a claim
/// marks it failed with [`INVALID_ROW_ERROR`], and a read returns
/// [`StoreError::Invalid`]. The transport phase columns stay text because
/// they also hold names from older transports; compare them through
/// `MessageState::parse` and `PushState::parse`.
#[derive(Clone, Debug)]
pub struct OutboxRow {
    pub id: String,
    pub alert_class: AlertClass,
    pub incident_id: Option<String>,
    pub monitor_id: String,
    pub project_id: String,
    pub dedupe_key: String,
    pub destination: Destination,
    pub severity: Severity,
    pub state: DeliveryState,
    pub payload_text: String,
    pub attempt_count: i64,
    pub next_attempt_at: i64,
    pub claim_until: Option<i64>,
    pub claim_token: Option<String>,
    pub last_error: Option<String>,
    pub envelope_json: Option<String>,
    pub accepted_relays: Option<String>,
    pub failed_relays: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub message_phase: Option<String>,
    pub push_phase: Option<String>,
    pub push_envelope_json: Option<String>,
    pub message_event_id: Option<String>,
    pub message_state: Option<String>,
    pub push_state: Option<String>,
    pub message_attempts: i64,
    pub push_attempts: i64,
    pub message_updated_at: Option<i64>,
    pub push_updated_at: Option<i64>,
    pub terminal_reason: Option<String>,
    pub operator_ack_at: Option<i64>,
    pub logical_id: Option<String>,
    pub submission_generation: i64,
    pub message_reconcile_attempts: i64,
    pub unknown_attempts: i64,
    pub token_wait_attempts: i64,
    pub push_publication_attempts: i64,
    pub unobservable_attempts: i64,
    pub started_at_ms: Option<i64>,
    pub preserve_message: bool,
    pub settled_at: Option<i64>,
    pub operation_id: Option<String>,
    pub claim_owner: Option<String>,
    pub operation_started_at: Option<i64>,
    pub message_phase_started_at: Option<i64>,
    pub push_phase_started_at: Option<i64>,
    pub auth_message_submissions: Option<i64>,
    pub auth_message_publications: Option<i64>,
    pub auth_message_reconciles: Option<i64>,
    pub auth_ambiguous_reconciles: Option<i64>,
    pub auth_token_waits: Option<i64>,
    pub auth_push_publications: Option<i64>,
    pub auth_push_reconciles: Option<i64>,
    pub push_event_id: Option<String>,
    pub evidence: Option<String>,
    pub transport_disposition: Option<String>,
    pub transport_updated_at: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct HeartbeatStored {
    pub received_at: i64,
    pub progress_token: Option<String>,
    pub progress_changed_at: i64,
    pub idle: bool,
    pub loop_at: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct VersionRow {
    pub installed: Option<String>,
    pub latest: Option<String>,
    pub latest_url: Option<String>,
    pub security_status: String,
    pub advisory_fingerprint: Option<String>,
    pub notice_fingerprint: Option<String>,
    pub security_reminded_at: Option<i64>,
    pub generation: i64,
}

#[derive(Clone, Debug)]
pub struct UpstreamRow {
    pub etag: Option<String>,
    pub payload_json: Option<String>,
    pub fetched_at: i64,
    pub rate_limited_until: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct MarmotProjectRow {
    pub project_id: String,
    pub pubkey: Option<String>,
    pub conversation_id: Option<String>,
    pub group_id_hex: Option<String>,
    pub peer_pubkey: Option<String>,
    pub last_sync_at: Option<i64>,
    pub last_sync_error: Option<String>,
    pub key_package_published_at: Option<i64>,
    pub engine_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnboardReceipt {
    pub engine_status: String,
    pub idempotency_key: String,
}

/// Sanitized Marmot readiness projection. Missing values are unknown, not false.
#[derive(Clone, Debug, Default)]
pub struct MarmotDiagnostics {
    pub project_id: String,
    pub engine_status: Option<String>,
    pub last_sync_at: Option<i64>,
    pub last_sync_error: Option<String>,
    pub onboard_idempotency_key: Option<String>,
    pub onboard_requested_at: Option<i64>,
    pub canonical_converged: Option<bool>,
    pub key_package_ready: Option<bool>,
    pub recipient_token_ready: Option<bool>,
    pub pending_messages: i64,
    pub pending_pushes: i64,
}

/// One recorded check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckSample {
    pub checked_at: i64,
    pub status: String,
    pub latency_ms: Option<i64>,
    pub error_class: Option<String>,
}

/// Check counts and latency over a period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckTotals {
    pub checks: i64,
    pub healthy: i64,
    pub degraded: i64,
    pub down: i64,
    /// Checks that could not judge the service: unknown or misconfigured.
    pub inconclusive: i64,
    pub latency_sum_ms: i64,
    pub latency_count: i64,
    pub latency_max_ms: Option<i64>,
}

impl CheckTotals {
    pub fn add(&mut self, other: &Self) {
        self.checks += other.checks;
        self.healthy += other.healthy;
        self.degraded += other.degraded;
        self.down += other.down;
        self.inconclusive += other.inconclusive;
        self.latency_sum_ms += other.latency_sum_ms;
        self.latency_count += other.latency_count;
        self.latency_max_ms = match (self.latency_max_ms, other.latency_max_ms) {
            (Some(left), Some(right)) => Some(left.max(right)),
            (left, right) => left.or(right),
        };
    }

    /// The share of conclusive checks that found the service answering. A
    /// degraded check counts as answering. An inconclusive check counts on
    /// neither side. `None` when no check was conclusive.
    pub fn uptime(&self) -> Option<f64> {
        let up = self.healthy + self.degraded;
        let conclusive = up + self.down;
        (conclusive > 0).then(|| up as f64 / conclusive as f64)
    }

    pub fn average_latency_ms(&self) -> Option<i64> {
        (self.latency_count > 0).then(|| self.latency_sum_ms / self.latency_count)
    }
}

/// The check totals of one UTC day. `day` is its first millisecond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayTotals {
    pub day: i64,
    pub totals: CheckTotals,
}

/// One incident, open or closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentRecord {
    pub id: String,
    pub monitor_id: String,
    pub project_id: String,
    pub status: String,
    pub kind: String,
    pub severity: String,
    pub opened_at: i64,
    pub closed_at: Option<i64>,
    pub open_reason: String,
    pub close_reason: Option<String>,
    pub reminder_count: i64,
    pub acked_at: Option<i64>,
    pub silenced_until: Option<i64>,
    /// When the project's secondary route was paged for this incident.
    pub secondary_paged_at: Option<i64>,
    /// The catalog revision stored when the incident opened. Absent on older rows.
    pub catalog_revision: Option<i64>,
    /// The error class of the check at or before `opened_at`. Absent when no check was stored.
    pub error_class: Option<String>,
}

/// A time during which one monitor is not checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub id: String,
    pub monitor_id: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub note: Option<String>,
    pub created_at: i64,
}

/// The stored state of one monitor, as the metrics page reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorGauge {
    pub monitor_id: String,
    pub project_id: String,
    pub status: String,
    pub last_check_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub last_latency_ms: Option<i64>,
    pub consecutive_failures: i64,
    pub last_error_class: Option<String>,
}

/// A count under two labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelledCount {
    pub first: String,
    pub second: String,
    pub count: i64,
}

/// Everything the metrics page reads from the store.
#[derive(Clone, Debug, Default)]
pub struct MetricsSnapshot {
    pub monitors: Vec<MonitorGauge>,
    /// Open incidents per `(project, severity)`.
    pub open_incidents: Vec<LabelledCount>,
    /// Outbox rows per `(destination, state)`.
    pub outbox: Vec<LabelledCount>,
    pub runs: Vec<RunView>,
}
