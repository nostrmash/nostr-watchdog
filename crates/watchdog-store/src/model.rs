//! Persistence values shared by the native SQLite adapter and the Worker D1 adapter.

use thiserror::Error;
use watchdog_core::domain::{AlertClass, DeliveryState, Destination, MonitorMemory, Severity};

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
            Some(Destination::Telegram) => Self::SameOperation,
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

/// Ends a claimed row whose stored names could not be parsed, so one bad row
/// cannot stop the rows behind it. Parameters: now, id, claim token.
pub const FAIL_INVALID_ROW: &str = "UPDATE alert_outbox
SET state = 'failed', last_error = 'project_invalid', terminal_reason = 'project_invalid',
    claim_until = NULL, claim_token = NULL, claim_owner = NULL, updated_at = ?1
WHERE id = ?2 AND claim_token = ?3";

#[derive(Clone, Debug)]
pub struct FailedAlert {
    pub id: String,
    pub monitor_id: String,
    pub destination: String,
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
