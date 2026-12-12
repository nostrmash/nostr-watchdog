use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// Text owned by a catalog. A built-in definition borrows a static string.
/// A catalog loaded from a file owns its text, so a reload can drop the
/// previous catalog once the checks that cloned it have finished.
#[derive(Clone, Debug, Eq)]
pub struct Label(Cow<'static, str>);

impl Label {
    pub const fn borrowed(text: &'static str) -> Self {
        Self(Cow::Borrowed(text))
    }
}

impl std::ops::Deref for Label {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Label {
    fn as_ref(&self) -> &str {
        self
    }
}

impl std::borrow::Borrow<str> for Label {
    fn borrow(&self) -> &str {
        self
    }
}

impl std::fmt::Display for Label {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self)
    }
}

impl From<&'static str> for Label {
    fn from(text: &'static str) -> Self {
        Self::borrowed(text)
    }
}

impl From<String> for Label {
    fn from(text: String) -> Self {
        Self(Cow::Owned(text))
    }
}

impl From<Label> for String {
    fn from(text: Label) -> Self {
        text.0.into_owned()
    }
}

impl PartialEq for Label {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl PartialEq<str> for Label {
    fn eq(&self, other: &str) -> bool {
        self.0.as_ref() == other
    }
}

impl PartialEq<&str> for Label {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_ref() == *other
    }
}

impl PartialEq<Label> for str {
    fn eq(&self, other: &Label) -> bool {
        self == other.0.as_ref()
    }
}

impl PartialEq<Label> for &str {
    fn eq(&self, other: &Label) -> bool {
        *self == other.0.as_ref()
    }
}

impl PartialEq<String> for Label {
    fn eq(&self, other: &String) -> bool {
        self.0.as_ref() == other
    }
}

impl PartialEq<Label> for String {
    fn eq(&self, other: &Label) -> bool {
        self == other.0.as_ref()
    }
}

impl PartialEq<Label> for &String {
    fn eq(&self, other: &Label) -> bool {
        *self == other.0.as_ref()
    }
}

impl Serialize for Label {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorStatus {
    Healthy,
    Degraded,
    Down,
    Unknown,
    Misconfigured,
}

impl MonitorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Down => "down",
            Self::Unknown => "unknown",
            Self::Misconfigured => "misconfigured",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "healthy" => Self::Healthy,
            "degraded" => Self::Degraded,
            "down" => Self::Down,
            "unknown" => Self::Unknown,
            "misconfigured" => Self::Misconfigured,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "info" => Self::Info,
            "warning" => Self::Warning,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    Outage,
    Degraded,
    Misconfigured,
    Inconclusive,
}

impl IncidentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outage => "outage",
            Self::Degraded => "degraded",
            Self::Misconfigured => "misconfigured",
            Self::Inconclusive => "inconclusive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "outage" => Self::Outage,
            "degraded" => Self::Degraded,
            "misconfigured" => Self::Misconfigured,
            "inconclusive" => Self::Inconclusive,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    Nostr,
    Telegram,
    Marmot,
    Webhook,
    /// The project's secondary webhook, paged when a critical incident stays
    /// unacknowledged.
    SecondaryWebhook,
    /// Mail submitted to the operator's endpoint. Off until a project opts in.
    Email,
}

impl Destination {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nostr => "nostr",
            Self::Telegram => "telegram",
            Self::Marmot => "marmot",
            Self::Webhook => "webhook",
            Self::SecondaryWebhook => "secondary_webhook",
            Self::Email => "email",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "nostr" => Self::Nostr,
            "telegram" => Self::Telegram,
            "marmot" => Self::Marmot,
            "webhook" => Self::Webhook,
            "secondary_webhook" => Self::SecondaryWebhook,
            "email" => Self::Email,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertClass {
    Outage,
    /// An open warning was raised to a critical outage.
    Escalation,
    /// A critical incident stayed unacknowledged and the secondary route is paged.
    Unacknowledged,
    Recovery,
    Reminder,
    Update,
    Security,
    Integrity,
    TransportHealth,
    Test,
}

impl AlertClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outage => "outage",
            Self::Escalation => "escalation",
            Self::Unacknowledged => "unacknowledged",
            Self::Recovery => "recovery",
            Self::Reminder => "reminder",
            Self::Update => "update",
            Self::Security => "security",
            Self::Integrity => "integrity",
            Self::TransportHealth => "transport_health",
            Self::Test => "test",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "outage" => Self::Outage,
            "escalation" => Self::Escalation,
            "unacknowledged" => Self::Unacknowledged,
            "recovery" => Self::Recovery,
            "reminder" => Self::Reminder,
            "update" => Self::Update,
            "security" => Self::Security,
            "integrity" => Self::Integrity,
            "transport_health" => Self::TransportHealth,
            "test" => Self::Test,
            _ => return None,
        })
    }
}

/// Publication state of one outbox row.
///
/// `RelayAccepted` means at least one relay accepted the prepared event.
/// It does not mean a phone displayed a notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Queued,
    RelayAccepted,
    Retrying,
    Failed,
}

impl DeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::RelayAccepted => "relay_accepted",
            Self::Retrying => "retrying",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "queued" => Self::Queued,
            "relay_accepted" => Self::RelayAccepted,
            "retrying" => Self::Retrying,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

/// Marmot-specific progress, stored beside the shared outbox state.
/// Message publication and push-trigger publication are independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarmotPhase {
    MessagePrepared,
    MessageAccepted,
    PushTokenUnavailable,
    PushTriggerPrepared,
    PushTriggerAccepted,
}

impl MarmotPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MessagePrepared => "message_prepared",
            Self::MessageAccepted => "message_accepted",
            Self::PushTokenUnavailable => "push_token_unavailable",
            Self::PushTriggerPrepared => "push_trigger_prepared",
            Self::PushTriggerAccepted => "push_trigger_accepted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "message_prepared" => Self::MessagePrepared,
            "message_accepted" => Self::MessageAccepted,
            "push_token_unavailable" => Self::PushTokenUnavailable,
            "push_trigger_prepared" => Self::PushTriggerPrepared,
            "push_trigger_accepted" => Self::PushTriggerAccepted,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    /// A readiness endpoint that answers with a JSON contract.
    HttpJson,
    /// Any HTTP endpoint, judged by status, an optional keyword and latency.
    Http,
    /// A TCP port that accepts a connection.
    Tcp,
    /// A DNS name that resolves to the expected records.
    Dns,
    /// The days left on a TLS certificate. The native runtime only.
    TlsExpiry,
    SignedHeartbeat,
    AlbyHub,
    Btcpay,
    /// Public NostrMash readiness, then the iOS Primal cache socket.
    PrimalWs,
    /// The relay's NIP-11 information document. This is not a subscription.
    NostrRelay,
    /// A known Blossom blob, checked by SHA-256.
    Blossom,
}

impl CheckKind {
    /// The name the catalog and the API use for this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HttpJson => "http_json",
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Dns => "dns",
            Self::TlsExpiry => "tls_expiry",
            Self::SignedHeartbeat => "signed_heartbeat",
            Self::AlbyHub => "alby_hub",
            Self::Btcpay => "btcpay",
            Self::PrimalWs => "primal_ws",
            Self::NostrRelay => "nostr_relay",
            Self::Blossom => "blossom",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorId {
    AlbyHub,
    BtcpayServer,
}

impl VendorId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlbyHub => "getAlby/hub",
            Self::BtcpayServer => "btcpayserver/btcpayserver",
        }
    }

    pub fn github(self) -> (&'static str, &'static str) {
        match self {
            Self::AlbyHub => ("getAlby", "hub"),
            Self::BtcpayServer => ("btcpayserver", "btcpayserver"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CheckResult {
    pub status: MonitorStatus,
    pub error_class: Option<String>,
    pub summary: String,
    pub latency_ms: Option<i64>,
    pub observed_version: Option<String>,
}

pub fn check_result(
    status: MonitorStatus,
    error_class: Option<&str>,
    summary: impl Into<String>,
    latency_ms: Option<i64>,
    observed_version: Option<String>,
) -> CheckResult {
    CheckResult {
        status,
        error_class: error_class.map(str::to_string),
        summary: summary.into(),
        latency_ms,
        observed_version,
    }
}

pub fn misconfigured(summary: impl Into<String>, latency_ms: Option<i64>) -> CheckResult {
    check_result(
        MonitorStatus::Misconfigured,
        Some("misconfigured"),
        summary,
        latency_ms,
        None,
    )
}

pub fn unknown_result(
    summary: impl Into<String>,
    error_class: &str,
    latency_ms: Option<i64>,
) -> CheckResult {
    check_result(
        MonitorStatus::Unknown,
        Some(error_class),
        summary,
        latency_ms,
        None,
    )
}

pub fn network_failure(message: &str, name: &str, latency_ms: i64) -> CheckResult {
    let message = message.to_ascii_lowercase();
    let (class, summary) = if name == "AbortError"
        || name == "TimeoutError"
        || message.contains("timeout")
        || message.contains("aborted")
    {
        ("timeout", "The probe timed out.")
    } else if message.contains("cert") || message.contains("tls") || message.contains("ssl") {
        ("tls", "The probe failed TLS validation.")
    } else if message.contains("dns")
        || message.contains("enotfound")
        || message.contains("getaddrinfo")
    {
        ("dns", "The probe could not resolve the host.")
    } else {
        ("network", "The probe could not connect.")
    };
    check_result(
        MonitorStatus::Down,
        Some(class),
        summary,
        Some(latency_ms),
        None,
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenIncident {
    pub id: String,
    pub kind: IncidentKind,
    pub severity: Severity,
    pub opened_at: i64,
    pub reminder_count: i64,
    pub last_reminder_at: Option<i64>,
    pub silenced_until: Option<i64>,
    pub acked_at: Option<i64>,
    /// Advances on acknowledgement and silence. A reminder commit must match
    /// the value observed before the probe.
    pub decision_generation: i64,
    /// When the incident became critical: at opening, or when a warning was
    /// raised. `None` for an incident that is not critical, and for one opened
    /// by a release that did not record it.
    pub critical_at: Option<i64>,
    /// When the secondary route was paged. It is paged once.
    pub secondary_paged_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorMemory {
    pub status: MonitorStatus,
    pub consecutive_successes: i64,
    pub consecutive_failures: i64,
    pub failure_kind: Option<MonitorStatus>,
    pub open_incident: Option<OpenIncident>,
    pub integrity_incident: Option<OpenIncident>,
    pub consecutive_unknowns: i64,
    pub unknown_since: Option<i64>,
    pub last_unknown_reason: Option<String>,
    pub observed_version: Option<String>,
}

impl MonitorMemory {
    pub fn empty() -> Self {
        Self {
            status: MonitorStatus::Unknown,
            consecutive_successes: 0,
            consecutive_failures: 0,
            failure_kind: None,
            open_incident: None,
            integrity_incident: None,
            consecutive_unknowns: 0,
            unknown_since: None,
            last_unknown_reason: None,
            observed_version: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeEvent {
    Open,
    Escalate,
    Close,
    Remind,
    /// A critical incident was not acknowledged within the configured delay.
    Unacknowledged,
}

impl NoticeEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Escalate => "escalate",
            Self::Close => "close",
            Self::Remind => "remind",
            Self::Unacknowledged => "unacknowledged",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub opened_at: i64,
    pub event: NoticeEvent,
    pub incident_id: String,
    pub kind: IncidentKind,
    pub severity: Severity,
    pub reason: String,
    pub occurred_at: i64,
    pub monitor_status: MonitorStatus,
    /// Incident decision generation observed before this notice was computed.
    pub decision_generation: i64,
    /// Reminder count observed before this notice incremented it.
    pub reminder_count: i64,
    /// Whether the secondary route was paged for this incident, so that it is
    /// told about the recovery as well.
    pub secondary_paged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionResult {
    pub memory: MonitorMemory,
    pub notice: Option<Notice>,
    pub notices: Vec<Notice>,
    pub changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertDraft {
    pub id: String,
    pub alert_class: AlertClass,
    pub incident_id: Option<String>,
    pub monitor_id: String,
    pub project_id: String,
    pub dedupe_key: String,
    pub destination: Destination,
    pub severity: Severity,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct JsonPredicate {
    pub pointer: Label,
    pub equals: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpStatusMap {
    pub pointer: Label,
    pub healthy: Label,
    pub degraded: Option<Label>,
    pub down: Option<Label>,
    pub misconfigured: Option<Label>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpCheckSpec {
    pub url_var: Label,
    pub expected_path: Label,
    pub expected_statuses: Vec<u16>,
    pub predicates: Vec<JsonPredicate>,
    pub max_bytes: usize,
    pub bearer_secret: Option<Label>,
    pub status_from_body: Option<HttpStatusMap>,
    /// How long readiness may take. `None` uses the runtime's probe timeout.
    pub timeout_ms: Option<i64>,
    /// Asks a second endpoint whether the service still answers when
    /// readiness fails.
    pub liveness: Option<LivenessFallback>,
    /// The dependencies a 503 readiness body may name. Nothing else from that
    /// body reaches an alert.
    pub dependencies: Vec<DependencyCheck>,
    /// The name probe summaries use for the service.
    pub service: Option<Label>,
    /// Text the response body must contain.
    pub body_contains: Option<Label>,
    /// A passing response slower than this is degraded.
    pub max_latency_ms: Option<i64>,
}

/// A NIP-11 check. The URL comes from `url_var` and must be `wss` or `https`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrRelaySpec {
    pub url_var: Label,
    /// NIP numbers the information document must advertise.
    pub require_nips: Vec<u64>,
    /// A passing document slower than this is degraded.
    pub max_latency_ms: Option<i64>,
    /// When set, the relay's AUTH observation must match. `None` records it.
    pub expect_auth: Option<bool>,
}

/// A Blossom blob check. `sha256_var` names the expected digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlossomSpec {
    pub url_var: Label,
    pub sha256_var: Label,
    pub max_bytes: usize,
}

/// What a `tcp`, `dns` or `tls_expiry` check looks at. The address or name
/// itself comes from the deployment's configuration, as a probe URL does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetCheckSpec {
    Tcp(TcpCheckSpec),
    Dns(DnsCheckSpec),
    TlsExpiry(TlsCheckSpec),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpCheckSpec {
    /// Names the setting that holds `host:port`.
    pub address_var: Label,
    /// `None` uses the runtime's probe timeout.
    pub timeout_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsCheckSpec {
    /// Names the setting that holds the DNS name.
    pub name_var: Label,
    pub record_type: DnsRecordType,
    /// Record values that must all be present. Empty accepts any answer.
    pub expected: Vec<Label>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsCheckSpec {
    /// Names the setting that holds `host` or `host:port`. The port defaults to 443.
    pub address_var: Label,
    /// The check is degraded when the certificate expires within this many days.
    pub warn_days: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum DnsRecordType {
    #[serde(rename = "A")]
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
    #[serde(rename = "CNAME")]
    Cname,
    #[serde(rename = "MX")]
    Mx,
    #[serde(rename = "NS")]
    Ns,
    #[serde(rename = "TXT")]
    Txt,
}

impl DnsRecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Txt => "TXT",
        }
    }

    /// The numeric type a resolver uses for this record in its answers.
    pub fn code(self) -> u64 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
        }
    }
}

/// A cheap endpoint that tells a slow or failing service from one that is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivenessFallback {
    pub path: Label,
    /// The trimmed response body that means the service is alive.
    pub expected_body: Label,
    pub timeout_ms: i64,
}

/// One dependency of a readiness endpoint. It has failed when the body lists
/// `name` in `failedChecks`, or reports `checks.<name>` as `false` or
/// `"unavailable"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyCheck {
    pub name: Label,
    pub label: Label,
    /// Labels for known values of `checks.<name>Error`.
    pub errors: Vec<(Label, Label)>,
}

impl HttpCheckSpec {
    /// Time this check may need beyond the runtime's probe timeout.
    pub fn extra_budget_ms(&self, default_timeout_ms: i64) -> i64 {
        if self.timeout_ms.is_none() && self.liveness.is_none() {
            return 0;
        }
        let readiness = self.timeout_ms.unwrap_or(default_timeout_ms);
        let liveness = self.liveness.as_ref().map_or(0, |item| item.timeout_ms);
        (readiness + liveness - default_timeout_ms).max(0)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonitorDefinition {
    pub id: Label,
    pub project_id: Label,
    pub kind: CheckKind,
    pub display_name: Label,
    pub enable_var: Label,
    pub interval_seconds: i64,
    pub failure_threshold: i64,
    pub recovery_threshold: i64,
    pub unknown_threshold: i64,
    pub severity: Severity,
    pub incident_on_degraded: bool,
    pub runbook_path: Label,
    pub http: Option<HttpCheckSpec>,
    /// Set for the `tcp`, `dns` and `tls_expiry` kinds.
    pub net: Option<NetCheckSpec>,
    /// Set for `nostr_relay`.
    pub nostr: Option<NostrRelaySpec>,
    /// Set for `blossom`.
    pub blossom: Option<BlossomSpec>,
    pub version_vendor: Option<VendorId>,
    /// Whether the public status page may show this monitor.
    pub public: bool,
}

#[derive(Clone, Debug)]
pub struct ProjectDefinition {
    pub id: Label,
    pub display_name: Label,
    pub contact_name: Label,
    pub sender_secret: Label,
}

pub fn clamp_i64(value: i64, min: i64, max: i64) -> i64 {
    value.clamp(min, max)
}

pub fn backoff_ms(attempt: i64) -> i64 {
    let shift = attempt.saturating_sub(1).clamp(0, 16);
    (30_000_i64).saturating_mul(1_i64 << shift).min(3_600_000)
}

pub fn next_delivery_state(attempt: i64, terminal: bool) -> DeliveryState {
    if terminal || attempt >= 8 {
        DeliveryState::Failed
    } else {
        DeliveryState::Retrying
    }
}
