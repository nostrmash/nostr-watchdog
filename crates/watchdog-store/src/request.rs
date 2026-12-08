//! Named arguments for the store operations that take more than a few values.
//!
//! Each struct borrows its inputs, so building one costs nothing. Fields are
//! named at every call site: several are `i64` timestamps or `Option<&str>`
//! values that the compiler cannot tell apart by position.

use watchdog_core::delivery::AuthoritativeCounters;
use watchdog_core::domain::{
    AlertDraft, CheckResult, DeliveryState, Destination, MonitorMemory, Notice,
};
use watchdog_core::status::VendorView;

use crate::model::VersionRow;

/// One monitor observation and everything that follows from it. The store
/// writes all of it in one transaction, or none of it when
/// `previous_generation` is no longer current.
#[derive(Clone, Copy, Debug)]
pub struct CheckCommit<'a> {
    pub monitor_id: &'a str,
    pub project_id: &'a str,
    pub previous_generation: i64,
    pub memory: &'a MonitorMemory,
    pub check: &'a CheckResult,
    pub now: i64,
    pub notices: &'a [Notice],
    pub alerts: &'a [AlertDraft],
    /// Whether to add this check to the monitor's history and daily totals.
    pub record_history: bool,
}

/// Which incidents to list. `None` matches every status or every monitor.
#[derive(Clone, Copy, Debug)]
pub struct IncidentFilter<'a> {
    pub status: Option<&'a str>,
    pub monitor_id: Option<&'a str>,
    pub limit: i64,
}

/// A verified signed heartbeat.
#[derive(Clone, Copy, Debug)]
pub struct HeartbeatReport<'a> {
    pub monitor_id: &'a str,
    pub project_id: &'a str,
    /// When the watchdog received the heartbeat.
    pub now: i64,
    /// When the sender says it produced the heartbeat.
    pub reported_at: i64,
    pub nonce: &'a str,
    pub nonce_expires_at: i64,
    pub progress: Option<&'a str>,
    pub idle: bool,
    pub loop_at: Option<i64>,
}

/// Which rows a claim may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimKind {
    /// Rows that still need their message sent, at any severity.
    Delivery,
    /// As `Delivery`, critical rows only.
    DeliveryCritical,
    /// As `Delivery`, every row that is not critical.
    DeliveryOther,
    /// Marmot rows whose message is accepted and whose push is unresolved.
    Push,
}

impl ClaimKind {
    /// The name the claim statement compares against.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivery => "delivery",
            Self::DeliveryCritical => "delivery-critical",
            Self::DeliveryOther => "delivery-other",
            Self::Push => "push",
        }
    }
}

/// A request to claim due outbox rows for one runtime.
#[derive(Clone, Copy, Debug)]
pub struct OutboxClaim<'a> {
    pub now: i64,
    pub claim_until: i64,
    /// `None` claims rows for every destination.
    pub destination: Option<Destination>,
    pub limit: i64,
    pub kind: ClaimKind,
    /// A push claim skips operations that started before this time.
    pub oldest: i64,
    pub runtime_id: &'a str,
}

/// What the transport reported for one attempt. `None` keeps the stored value.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransportReport<'a> {
    pub error: Option<&'a str>,
    /// JSON array of relay URLs.
    pub accepted_relays: Option<&'a str>,
    /// JSON array of relay URLs.
    pub failed_relays: Option<&'a str>,
    pub message_phase: Option<&'a str>,
    pub push_phase: Option<&'a str>,
    pub message_event_id: Option<&'a str>,
    pub push_envelope: Option<&'a str>,
}

/// The result of one claimed delivery attempt. The store applies it only
/// while `token` still owns the claim.
#[derive(Clone, Copy, Debug)]
pub struct DeliveryFinish<'a> {
    pub id: &'a str,
    pub token: &'a str,
    pub state: DeliveryState,
    pub attempt_count: i64,
    pub next_attempt_at: i64,
    pub now: i64,
    pub report: TransportReport<'a>,
}

/// What is written in the same transaction as a [`DeliveryFinish`].
#[derive(Clone, Copy, Debug)]
pub struct Completion<'a> {
    /// Groups the transports of one notification, so they share one fallback.
    pub logical_id: Option<&'a str>,
    /// Queued only if this finish wins and no fallback exists yet.
    pub fallback: Option<&'a AlertDraft>,
    pub counters: &'a AuthoritativeCounters,
    /// Sanitized transport projection, from `delivery::transport_projection`.
    pub projection: Option<&'a str>,
}

/// One vendor and version observation with the alerts it produced.
#[derive(Clone, Copy, Debug)]
pub struct VendorCommit<'a> {
    pub monitor_id: &'a str,
    /// `None` when this cycle has no version to write.
    pub version_generation: Option<i64>,
    pub version: Option<&'a VersionRow>,
    pub vendor_generation: i64,
    pub vendor: &'a VendorView,
    pub alerts: &'a [AlertDraft],
    pub now: i64,
}
