use crate::delivery::{MessageState, PushState};
use crate::domain::{clamp_i64, AlertClass, Destination};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelegramMode {
    Dual,
    NostrFallback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub alerts_enabled: bool,
    pub concurrency: i64,
    pub timeout_ms: i64,
    pub failure_threshold: Option<i64>,
    pub recovery_threshold: Option<i64>,
    pub relay_ttl_seconds: i64,
    pub skew_seconds: i64,
    pub max_body: i64,
    pub stale_seconds: i64,
    pub progress_seconds: i64,
    pub reminder_seconds: i64,
    /// Seconds a critical incident may stay unacknowledged before the
    /// project's secondary webhook is paged. Zero never pages it.
    pub secondary_page_seconds: i64,
    /// How many locations must fail before a failure counts. Zero asks for a
    /// majority of this location and the others.
    pub probe_quorum: i64,
    pub unknown_threshold: i64,
    pub delivery_claim_ms: i64,
    pub scheduler_stale_seconds: i64,
    pub transport_health_pending_seconds: i64,
    pub telegram_mode: TelegramMode,
    /// An https URL of an external checker. Empty means no ping.
    pub deadman_url: String,
    /// The git commit this process was built from, when the deploy recorded it.
    /// Empty when the process has no build identity. A successful scheduler row
    /// is not evidence of this revision unless the id is present.
    pub build_id: String,
    pub bootstrap: Vec<String>,
    pub github_api: String,
    pub private_network: bool,
    /// The DNS-over-HTTPS resolver that `dns` checks query.
    pub dns_resolver: String,
    pub runbook_base: Option<String>,
    /// Public https origin for one-incident acknowledgement links. Empty leaves the links off.
    pub ack_link_base: Option<String>,
    pub environment: String,
    pub marmot_enabled: bool,
    pub nip17_enabled: bool,
    pub sync_interval_seconds: i64,
    /// Emergency stops. These override project and severity routing.
    pub emergency_disable_nip17: bool,
    pub emergency_disable_marmot: bool,
    pub emergency_disable_telegram: bool,
    pub emergency_disable_webhook: bool,
    pub emergency_disable_email: bool,
    /// Whether each check is added to its monitor's history and daily totals.
    pub check_history: bool,
    /// Whether `/dashboard` serves the operator page.
    pub dashboard: bool,
    /// Whether `/status` and `/v1/public/status` answer without a token.
    pub public_status_page: bool,
    /// The heading of the public status page.
    pub public_status_title: String,
}

/// Answers the JSON form of DNS over HTTPS.
pub const DEFAULT_DNS_RESOLVER: &str = "https://cloudflare-dns.com/dns-query";

/// The heading the public status page shows when none is set.
pub const DEFAULT_STATUS_TITLE: &str = "Service status";

/// A heading of at most 80 characters with no control characters, or the default.
fn page_title(raw: &str) -> String {
    let title = raw.trim();
    if title.is_empty() || title.chars().count() > 80 || title.chars().any(char::is_control) {
        DEFAULT_STATUS_TITLE.to_string()
    } else {
        title.to_string()
    }
}

pub fn load_settings(get: impl Fn(&str) -> String) -> Settings {
    let failure = get("FAILURE_THRESHOLD");
    let recovery = get("RECOVERY_THRESHOLD");
    let mode = get("TELEGRAM_CRITICAL_MODE");
    Settings {
        enabled: get("WATCHDOG_ENABLED") != "false",
        alerts_enabled: get("ALERTS_ENABLED") != "false",
        concurrency: clamp_i64(read_int(&get, "CHECK_CONCURRENCY", 4), 1, 6),
        timeout_ms: clamp_i64(read_int(&get, "CHECK_TIMEOUT_MS", 5000), 1000, 15000),
        failure_threshold: if failure.is_empty() {
            None
        } else {
            Some(clamp_i64(read_int(&get, "FAILURE_THRESHOLD", 2), 1, 10))
        },
        recovery_threshold: if recovery.is_empty() {
            None
        } else {
            Some(clamp_i64(read_int(&get, "RECOVERY_THRESHOLD", 2), 1, 10))
        },
        relay_ttl_seconds: clamp_i64(read_int(&get, "RELAY_LIST_TTL_SECONDS", 3600), 60, 86_400),
        skew_seconds: clamp_i64(read_int(&get, "HEARTBEAT_MAX_SKEW_SECONDS", 300), 30, 900),
        max_body: clamp_i64(
            read_int(&get, "HEARTBEAT_MAX_BODY_BYTES", 4096),
            256,
            16_384,
        ),
        stale_seconds: clamp_i64(read_int(&get, "HEARTBEAT_STALE_SECONDS", 180), 30, 86_400),
        progress_seconds: clamp_i64(
            read_int(&get, "HEARTBEAT_PROGRESS_SECONDS", 600),
            30,
            86_400,
        ),
        reminder_seconds: clamp_i64(read_int(&get, "CRITICAL_REMINDER_SECONDS", 0), 0, 604_800),
        secondary_page_seconds: secondary_page_seconds(read_int(&get, "SECONDARY_PAGE_SECONDS", 0)),
        probe_quorum: clamp_i64(read_int(&get, "PROBE_QUORUM", 0), 0, 5),
        unknown_threshold: clamp_i64(read_int(&get, "UNKNOWN_THRESHOLD", 5), 2, 100),
        delivery_claim_ms: clamp_i64(
            read_int(&get, "DELIVERY_CLAIM_MS", 120_000),
            30_000,
            300_000,
        ),
        scheduler_stale_seconds: clamp_i64(
            read_int(&get, "SCHEDULER_STALE_SECONDS", 180),
            90,
            3600,
        ),
        transport_health_pending_seconds: clamp_i64(
            read_int(&get, "TRANSPORT_HEALTH_PENDING_SECONDS", 600),
            60,
            3600,
        ),
        telegram_mode: if mode == "nostr_fallback" {
            TelegramMode::NostrFallback
        } else {
            TelegramMode::Dual
        },
        deadman_url: deadman_url(&get("DEADMAN_URL")),
        build_id: build_id(&get("WATCHDOG_REVISION")),
        bootstrap: get("BOOTSTRAP_RELAYS")
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect(),
        github_api: {
            let value = get("GITHUB_API_BASE");
            if value.is_empty() {
                "https://api.github.com".to_string()
            } else {
                value
            }
        },
        private_network: get("PRIVATE_NETWORK_PROFILE") == "true",
        dns_resolver: {
            let value = get("DNS_RESOLVER_URL");
            if value.is_empty() {
                DEFAULT_DNS_RESOLVER.to_string()
            } else {
                value
            }
        },
        runbook_base: https_origin(&get("RUNBOOK_BASE_URL")),
        ack_link_base: crate::ack_link::ack_base(&get("ACK_LINK_BASE")),
        environment: {
            let value = get("ENVIRONMENT");
            if value.is_empty() {
                "development".to_string()
            } else {
                value
            }
        },
        marmot_enabled: get("ENABLE_MARMOT") == "true",
        nip17_enabled: get("ENABLE_NIP17") != "false",
        sync_interval_seconds: clamp_i64(read_int(&get, "MARMOT_SYNC_SECONDS", 60), 30, 3600),
        emergency_disable_nip17: truthy(&get("EMERGENCY_DISABLE_NIP17")),
        emergency_disable_marmot: truthy(&get("EMERGENCY_DISABLE_MARMOT")),
        emergency_disable_telegram: truthy(&get("EMERGENCY_DISABLE_TELEGRAM")),
        emergency_disable_webhook: truthy(&get("EMERGENCY_DISABLE_WEBHOOK")),
        emergency_disable_email: truthy(&get("EMERGENCY_DISABLE_EMAIL")),
        check_history: get("CHECK_HISTORY") != "false",
        dashboard: get("DASHBOARD_ENABLED") != "false",
        public_status_page: get("PUBLIC_STATUS_PAGE") == "true",
        public_status_title: page_title(&get("PUBLIC_STATUS_TITLE")),
    }
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

fn read_int(get: &impl Fn(&str) -> String, key: &str, fallback: i64) -> i64 {
    let raw = get(key);
    if raw.is_empty() {
        return fallback;
    }
    raw.parse::<i64>().unwrap_or(fallback)
}

fn https_origin(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportRoute {
    pub marmot: bool,
    pub nip17: bool,
    pub telegram: bool,
    /// Whether the severity is routed to the project's webhook. The webhook
    /// itself is configured in `WEBHOOKS`.
    pub webhook: bool,
    /// Whether the severity is routed to email. Email stays off until
    /// `NOTIFY_<PROJECT>_EMAIL` selects it.
    pub email: bool,
}

/// Severity routing. Global flags are defaults. `NOTIFY_<PROJECT>_<TRANSPORT>`
/// overrides one project. An empty override keeps the global default. `false`
/// disables that transport. `true` allows every severity. A comma-separated
/// list allows only those severities. `EMERGENCY_DISABLE_*` stops a transport
/// even when a project override asks for it. Queued rows are finalized on the
/// next dispatch instead of being retried forever.
/// Configuration names read by the engine, the catalog, and the runtimes.
/// Both the Worker and the native process load this list. Existing production
/// environment names remain supported. The two historical Worker typos
/// are accepted only as aliases of the canonical names.
pub const CONFIG_KEYS: &[&str] = &[
    "WATCHDOG_ENABLED",
    "ALERTS_ENABLED",
    "ENABLE_MARMOT",
    "ENABLE_NIP17",
    "TRANSPORT_HEALTH_FAILURE_THRESHOLD",
    "TRANSPORT_HEALTH_PENDING_SECONDS",
    "MARMOT_CAPACITY_WARNING_PERCENT",
    "MARMOT_CAPACITY_CRITICAL_PERCENT",
    "CHECK_CONCURRENCY",
    "CHECK_TIMEOUT_MS",
    "FAILURE_THRESHOLD",
    "RECOVERY_THRESHOLD",
    "RELAY_LIST_TTL_SECONDS",
    "HEARTBEAT_MAX_SKEW_SECONDS",
    "HEARTBEAT_MAX_BODY_BYTES",
    "HEARTBEAT_STALE_SECONDS",
    "HEARTBEAT_PROGRESS_SECONDS",
    "CRITICAL_REMINDER_SECONDS",
    "UNKNOWN_THRESHOLD",
    "DELIVERY_CLAIM_MS",
    "SCHEDULER_STALE_SECONDS",
    "TELEGRAM_CRITICAL_MODE",
    "DEADMAN_URL",
    "BOOTSTRAP_RELAYS",
    "MARMOT_BOOTSTRAP_RELAYS",
    "MARMOT_CONVERSATION_MODE",
    "MARMOT_SMARTFLOWSOCIAL_CONVERSATION_MODE",
    "MARMOT_NOSTRMASH_CONVERSATION_MODE",
    "MARMOT_SMARTFLOWSOCIAL_GROUP_NAME",
    "MARMOT_NOSTRMASH_GROUP_NAME",
    "GITHUB_API_BASE",
    "GITHUB_TOKEN",
    "PRIVATE_NETWORK_PROFILE",
    "DNS_RESOLVER_URL",
    "CHECK_HISTORY",
    "DASHBOARD_ENABLED",
    "PUBLIC_STATUS_PAGE",
    "PUBLIC_STATUS_TITLE",
    "RUNBOOK_BASE_URL",
    "ACK_LINK_BASE",
    "ACK_LINK_SECRET",
    "ENVIRONMENT",
    "MARMOT_SYNC_SECONDS",
    "EMERGENCY_DISABLE_NIP17",
    "EMERGENCY_DISABLE_MARMOT",
    "EMERGENCY_DISABLE_TELEGRAM",
    "EMERGENCY_DISABLE_WEBHOOK",
    "EMERGENCY_DISABLE_EMAIL",
    "EMAIL_FROM",
    "EMAIL_RECIPIENTS",
    "EMAIL_SUBMIT_URL",
    "EMAIL_SUBMIT_TOKEN",
    "PROJECT_RECIPIENTS",
    "ADMIN_NPUB",
    "SFS_BOT_NSEC",
    "NOSTRMASH_BOT_NSEC",
    "TELEGRAM_BOT_TOKEN",
    "WATCHDOG_TEST_TELEGRAM_ENDPOINT",
    "TELEGRAM_CHAT_IDS",
    "WEBHOOKS",
    "SECONDARY_WEBHOOKS",
    "SECONDARY_PAGE_SECONDS",
    "PROBE_LOCATIONS",
    "PROBE_QUORUM",
    "PROBE_PEERS",
    "PROBE_PEER_TOKEN",
    "WEBHOOK_SIGNING_SECRET",
    "OPERATOR_TOKEN",
    "MARMOT_OPERATOR_TOKEN",
    "STATUS_READ_TOKEN",
    "STATUS_SIGNING_SECRET",
    "HEARTBEAT_KEYS",
    "HEARTBEAT_KEYS_PREVIOUS",
    "ENABLE_SFS_WEB",
    "SFS_WEB_READY_URL",
    "ENABLE_SFS_WORKER",
    "ENABLE_SFS_BLOSSOM",
    "SFS_BLOSSOM_READY_URL",
    "ENABLE_SFS_BLASTR",
    "SFS_BLASTR_READY_URL",
    "ENABLE_SFS_ALBY",
    "ALBY_BASE_URL",
    "ALBY_ROUTING_PROFILE",
    "ALBY_HUB_NAME",
    "ALBY_HUB_REGION",
    "ALBY_AUTH_TOKEN",
    "ENABLE_SFS_BTCPAY",
    "BTCPAY_BASE_URL",
    "BTCPAY_API_KEY",
    "ENABLE_NOSTRMASH_API",
    "NOSTRMASH_API_READY_URL",
    "ENABLE_NOSTRMASH_PRIMAL",
    "ENABLE_NOSTRMASH_INGESTOR",
    "ENABLE_NOSTRMASH_WORKER",
    "ENABLE_NOSTRMASH_READ_GATEWAY",
    "NOSTRMASH_READ_GATEWAY_URL",
    "ENABLE_NOSTRMASH_PUBLISH_GATEWAY",
    "NOSTRMASH_PUBLISH_GATEWAY_URL",
    "ENABLE_NOSTRMASH_READ_GATEWAY_DEEP",
    "NOSTRMASH_READ_GATEWAY_DEEP_URL",
    "READ_GATEWAY_HEALTH_TOKEN",
    "ENABLE_NOSTRMASH_PUBLISH_GATEWAY_DEEP",
    "NOSTRMASH_PUBLISH_GATEWAY_DEEP_URL",
    "PUBLISH_GATEWAY_HEALTH_TOKEN",
    "NOTIFY_SMARTFLOWSOCIAL_MARMOT",
    "NOTIFY_SMARTFLOWSOCIAL_NIP17",
    "NOTIFY_SMARTFLOWSOCIAL_TELEGRAM",
    "NOTIFY_SMARTFLOWSOCIAL_WEBHOOK",
    "NOTIFY_NOSTRMASH_MARMOT",
    "NOTIFY_NOSTRMASH_NIP17",
    "NOTIFY_NOSTRMASH_TELEGRAM",
    "NOTIFY_NOSTRMASH_WEBHOOK",
    "DATABASE_PATH",
    "LISTEN_ADDR",
    "MARMOT_SOCKET",
    "MARMOT_ROOT",
    "MARMOT_HELPER",
];

/// Older Worker builds loaded these names. They are not a second configuration.
/// Isolated transport fixture. Production always uses the Telegram origin.
pub fn telegram_fixture_url(environment: &str, endpoint: &str) -> Option<url::Url> {
    if environment != "test" {
        return None;
    }
    let url = url::Url::parse(endpoint).ok()?;
    (url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/telegram")
        .then_some(url)
}

/// Zero is off. A shorter delay than a minute would page the secondary route
/// before the first route had a chance to answer.
fn secondary_page_seconds(raw: i64) -> i64 {
    if raw <= 0 {
        0
    } else {
        raw.clamp(60, 604_800)
    }
}

pub fn config_alias(key: &str) -> Option<&'static str> {
    match key {
        "STATUS_READER_TOKEN" => Some("STATUS_READ_TOKEN"),
        "STATUS_SIGNING_KEY" => Some("STATUS_SIGNING_SECRET"),
        _ => None,
    }
}

/// Drop the transport suffix so two failed transports share one fallback key.
///
/// A NIP-17 fanout row ends in `:nostr:` plus the recipient hex. That hex is
/// removed first, so every recipient of one incident still shares the fallback.
pub fn logical_notification_key(dedupe_key: &str) -> &str {
    let key = strip_route_fingerprint(strip_nip17_recipient(dedupe_key));
    match key.rsplit_once(':') {
        Some((head, tail))
            if crate::domain::Destination::parse(tail).is_some() && !head.is_empty() =>
        {
            head
        }
        _ => key,
    }
}

fn strip_route_fingerprint(key: &str) -> &str {
    let Some((head, tail)) = key.rsplit_once(':') else {
        return key;
    };
    if !is_route_fingerprint(tail) {
        return key;
    }
    match head.rsplit_once(':') {
        Some((_, kind))
            if matches!(kind, "email" | "webhook" | "secondary_webhook" | "telegram") =>
        {
            head
        }
        _ => key,
    }
}

fn is_route_fingerprint(tail: &str) -> bool {
    tail.len() == 64
        && tail.chars().all(|ch| ch.is_ascii_hexdigit())
        && !tail.chars().any(|ch| ch.is_ascii_uppercase())
}

/// The fingerprint bound into a dedupe key for `kind`, when the key has one.
pub fn route_binding<'a>(dedupe_key: &'a str, kind: &str) -> Option<&'a str> {
    let (head, tail) = dedupe_key.rsplit_once(':')?;
    if !is_route_fingerprint(tail) {
        return None;
    }
    match head.rsplit_once(':') {
        Some((_, bound)) if bound == kind => Some(tail),
        _ => None,
    }
}

/// SHA-256 of the canonical target. The mailbox, URL, and chat id are not
/// recoverable from the result and are not written into the dedupe key.
pub fn route_fingerprint(material: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(material.as_bytes()))
}

pub fn email_route_fingerprint(
    recipients_map: &str,
    submit_url: &str,
    project_id: &str,
    private_network: bool,
) -> Option<String> {
    let mut recipients = crate::email::email_recipients(recipients_map, project_id)?;
    let url = crate::email::email_submit_url(submit_url, private_network)?;
    recipients.sort();
    Some(route_fingerprint(&format!(
        "{}\n{url}",
        recipients.join("\n")
    )))
}

pub fn webhook_route_fingerprint(raw_map: &str, project_id: &str) -> Option<String> {
    let target = crate::webhook::webhook_target(raw_map, project_id)?;
    let format = match target.format {
        crate::webhook::WebhookFormat::Json => "json",
        crate::webhook::WebhookFormat::Slack => "slack",
        crate::webhook::WebhookFormat::Discord => "discord",
        crate::webhook::WebhookFormat::Ntfy => "ntfy",
        crate::webhook::WebhookFormat::PagerDuty => "pagerduty",
    };
    Some(route_fingerprint(&format!(
        "{}\n{format}\n{}",
        target.url,
        target.routing_key.unwrap_or_default()
    )))
}

pub fn telegram_route_fingerprint(raw: &str, project_id: &str) -> Option<String> {
    let chat = crate::catalog::telegram_chat(raw, project_id)?;
    Some(route_fingerprint(&chat))
}

/// Forty lowercase hex characters, or empty. Anything else is not a commit id.
pub fn build_id(raw: &str) -> String {
    let raw = raw.trim();
    if raw.len() == 40
        && raw.chars().all(|ch| ch.is_ascii_hexdigit())
        && !raw.chars().any(|ch| ch.is_ascii_uppercase())
    {
        raw.to_string()
    } else {
        String::new()
    }
}

fn strip_nip17_recipient(dedupe_key: &str) -> &str {
    let Some((head, tail)) = dedupe_key.rsplit_once(':') else {
        return dedupe_key;
    };
    if head.ends_with(":nostr")
        && tail.len() == 64
        && tail.chars().all(|ch| ch.is_ascii_hexdigit())
        && !tail.chars().any(|ch| ch.is_ascii_uppercase())
    {
        head
    } else {
        dedupe_key
    }
}

/// Accept only an https URL. Anything else, including http, is ignored.
pub fn deadman_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("https://") && raw.len() > "https://".len() {
        raw.to_string()
    } else {
        String::new()
    }
}

/// A ping is due only after this run recorded success and a URL is configured.
pub fn deadman_due(recorded_success: bool, url: &str) -> bool {
    recorded_success && !url.is_empty()
}

/// `kind` plus the fingerprint, or nothing when the target cannot be bound.
/// An unbound route is not queued: delivery would have to guess the current
/// mailbox, URL, or chat.
pub fn bound_route_suffix(kind: &str, fingerprint: Option<&str>) -> Option<String> {
    let fingerprint = fingerprint?;
    if !is_route_fingerprint(fingerprint) {
        return None;
    }
    Some(format!("{kind}:{fingerprint}"))
}

/// Whether the row's bound target is still the configured one.
///
/// A legacy key with no fingerprint is `route_unbound`. A fingerprint that
/// does not match the current target is `route_redirected`. Neither case
/// sends the stored alert.
pub fn route_target_status(bound: Option<&str>, current: Option<&str>) -> Result<(), &'static str> {
    match (bound, current) {
        (Some(bound), Some(current)) if bound == current => Ok(()),
        (Some(_), _) => Err("route_redirected"),
        (None, _) => Err("route_unbound"),
    }
}

pub fn route_for(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
    severity: crate::domain::Severity,
) -> TransportRoute {
    let project = project_id.to_ascii_uppercase().replace('-', "_");
    TransportRoute {
        marmot: transport_choice(
            get,
            &project,
            "MARMOT",
            settings.marmot_enabled,
            severity,
            TransportDefault::WarningOrCritical,
        ),
        nip17: transport_choice(
            get,
            &project,
            "NIP17",
            settings.nip17_enabled,
            severity,
            TransportDefault::All,
        ),
        telegram: transport_choice(
            get,
            &project,
            "TELEGRAM",
            true,
            severity,
            TransportDefault::CriticalOnly,
        ),
        webhook: transport_choice(
            get,
            &project,
            "WEBHOOK",
            true,
            severity,
            TransportDefault::WarningOrCritical,
        ),
        email: transport_choice(
            get,
            &project,
            "EMAIL",
            false,
            severity,
            TransportDefault::CriticalOnly,
        ),
    }
}

pub fn marmot_enabled_for(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
) -> bool {
    use crate::domain::Severity;
    !settings.emergency_disable_marmot
        && [Severity::Info, Severity::Warning, Severity::Critical]
            .into_iter()
            .any(|severity| route_for(settings, get, project_id, severity).marmot)
}

enum TransportDefault {
    All,
    WarningOrCritical,
    CriticalOnly,
}

fn transport_choice(
    get: &impl Fn(&str) -> String,
    project: &str,
    transport: &str,
    enabled: bool,
    severity: crate::domain::Severity,
    default: TransportDefault,
) -> bool {
    let override_value = get(&format!("NOTIFY_{project}_{transport}"));
    if override_value.is_empty() {
        if !enabled {
            return false;
        }
        return match default {
            TransportDefault::All => true,
            TransportDefault::WarningOrCritical => matches!(
                severity,
                crate::domain::Severity::Warning | crate::domain::Severity::Critical
            ),
            TransportDefault::CriticalOnly => severity == crate::domain::Severity::Critical,
        };
    }
    match override_value.to_ascii_lowercase().as_str() {
        "false" | "off" | "disabled" => false,
        "true" | "all" => true,
        list => list.split(',').any(|item| item.trim() == severity.as_str()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportAvailability {
    Ready,
    TemporarilyUnavailable,
    NotConfigured,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuedTransport {
    Deliver,
    Suppress,
    SuppressWithFallback,
    Defer,
}

/// One policy for every queued notification. Test alerts never create a
/// fallback incident or a second transport. Critical NIP-17 and Marmot rows
/// create one Telegram fallback only in `nostr_fallback` mode.
pub fn queued_transport(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
    destination: Destination,
    severity: crate::domain::Severity,
    alert_class: AlertClass,
    availability: TransportAvailability,
) -> QueuedTransport {
    let emergency = emergency_disabled(settings, destination);
    if alert_class == AlertClass::Test {
        if emergency || explicitly_disabled(get, project_id, destination) {
            return QueuedTransport::Suppress;
        }
        let configured = match destination {
            Destination::Nostr => settings.nip17_enabled,
            Destination::Marmot => marmot_enabled_for(settings, get, project_id),
            Destination::Telegram
            | Destination::Webhook
            | Destination::SecondaryWebhook
            | Destination::Email => availability != TransportAvailability::NotConfigured,
        };
        if !configured || availability == TransportAvailability::NotConfigured {
            return QueuedTransport::Suppress;
        }
        if availability == TransportAvailability::TemporarilyUnavailable {
            return QueuedTransport::Defer;
        }
        return QueuedTransport::Deliver;
    }
    if emergency || availability == TransportAvailability::NotConfigured {
        return if fallback_wanted(
            settings,
            get,
            project_id,
            destination,
            severity,
            alert_class,
        ) {
            QueuedTransport::SuppressWithFallback
        } else {
            QueuedTransport::Suppress
        };
    }
    let route = route_for(settings, get, project_id, severity);
    let allowed = match destination {
        Destination::Nostr => route.nip17,
        Destination::Marmot => route.marmot,
        Destination::Telegram => route.telegram,
        Destination::Webhook => route.webhook,
        Destination::Email => route.email,
        // The secondary route has no severity choice. It exists for a project
        // when `SECONDARY_WEBHOOKS` names one, and only critical incidents page it.
        Destination::SecondaryWebhook => true,
    };
    if !allowed {
        return if fallback_wanted(
            settings,
            get,
            project_id,
            destination,
            severity,
            alert_class,
        ) {
            QueuedTransport::SuppressWithFallback
        } else {
            QueuedTransport::Suppress
        };
    }
    if availability == TransportAvailability::TemporarilyUnavailable {
        QueuedTransport::Defer
    } else {
        QueuedTransport::Deliver
    }
}

/// The operator's emergency switch for one transport.
pub fn emergency_disabled(settings: &Settings, destination: Destination) -> bool {
    match destination {
        Destination::Nostr => settings.emergency_disable_nip17,
        Destination::Marmot => settings.emergency_disable_marmot,
        Destination::Telegram => settings.emergency_disable_telegram,
        Destination::Webhook | Destination::SecondaryWebhook => settings.emergency_disable_webhook,
        Destination::Email => settings.emergency_disable_email,
    }
}

/// The transport's name in `NOTIFY_<PROJECT>_<TRANSPORT>`. The secondary
/// route has no such setting: a project has one when `SECONDARY_WEBHOOKS`
/// names it.
fn route_key(destination: Destination) -> Option<&'static str> {
    match destination {
        Destination::Nostr => Some("NIP17"),
        Destination::Marmot => Some("MARMOT"),
        Destination::Telegram => Some("TELEGRAM"),
        Destination::Webhook => Some("WEBHOOK"),
        Destination::Email => Some("EMAIL"),
        Destination::SecondaryWebhook => None,
    }
}

fn explicitly_disabled(
    get: &impl Fn(&str) -> String,
    project_id: &str,
    destination: Destination,
) -> bool {
    let Some(transport) = route_key(destination) else {
        return false;
    };
    let project = project_id.to_ascii_uppercase().replace('-', "_");
    matches!(
        get(&format!("NOTIFY_{project}_{transport}"))
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "false" | "off" | "disabled"
    )
}

pub fn fallback_wanted(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
    destination: Destination,
    severity: crate::domain::Severity,
    alert_class: AlertClass,
) -> bool {
    !matches!(alert_class, AlertClass::Test | AlertClass::TransportHealth)
        && matches!(destination, Destination::Nostr | Destination::Marmot)
        && severity == crate::domain::Severity::Critical
        && settings.telegram_mode == TelegramMode::NostrFallback
        && !settings.emergency_disable_telegram
        && route_for(settings, get, project_id, severity).telegram
}

pub fn fallback_required(
    outcome_accepted: bool,
    hold_attempt: bool,
    message_state: Option<&str>,
    push_state: Option<&str>,
    destination: Destination,
    severity: crate::domain::Severity,
) -> bool {
    if matches!(
        destination,
        Destination::Telegram
            | Destination::Webhook
            | Destination::SecondaryWebhook
            | Destination::Email
    ) || severity != crate::domain::Severity::Critical
    {
        return false;
    }
    let message = message_state.and_then(MessageState::parse);
    let pending = message == Some(MessageState::AcceptedPending);
    // An absent push state is unknown. A name the parser does not recognize
    // is not treated as evidence either way.
    let push_open = match push_state {
        None => true,
        Some(raw) => matches!(
            PushState::parse(raw),
            Some(
                PushState::Unknown
                    | PushState::Unobservable
                    | PushState::Pending
                    | PushState::Prepared
                    | PushState::PublicationAttempted
                    | PushState::Rejected
                    | PushState::TerminalFailure
                    | PushState::Expired
                    | PushState::TokenUnavailable
                    | PushState::NotAttempted
            )
        ),
    };
    let push_unknown = destination == Destination::Marmot
        && push_open
        && matches!(
            message,
            Some(MessageState::AcceptedPending | MessageState::RelayAccepted)
        );
    !outcome_accepted || pending || (hold_attempt && pending) || push_unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadman_ping_needs_a_recorded_success_and_an_https_url() {
        assert!(deadman_url("https://checks.example/ping/abc").starts_with("https://"));
        assert!(deadman_url("http://checks.example/ping").is_empty());
        assert!(deadman_url("").is_empty());
        assert!(deadman_due(true, "https://checks.example/ping/abc"));
        assert!(!deadman_due(false, "https://checks.example/ping/abc"));
        assert!(!deadman_due(true, ""));
    }

    fn settings(marmot: bool, nip17: bool) -> Settings {
        load_settings(|key| match key {
            "ENABLE_MARMOT" => marmot.to_string(),
            "ENABLE_NIP17" => {
                if nip17 {
                    String::new()
                } else {
                    "false".to_string()
                }
            }
            _ => String::new(),
        })
    }

    #[test]
    fn a_webhook_takes_warnings_and_critical_alerts_unless_the_project_says_otherwise() {
        use crate::domain::Severity::{Critical, Info, Warning};
        let settings = settings(true, true);
        let routed = |value: &'static str| {
            let get = move |key: &str| {
                if key == "NOTIFY_ORDER_DESK_WEBHOOK" {
                    value.to_string()
                } else {
                    String::new()
                }
            };
            [Info, Warning, Critical]
                .map(|severity| route_for(&settings, &get, "order-desk", severity).webhook)
        };

        assert_eq!(routed(""), [false, true, true]);
        assert_eq!(routed("true"), [true, true, true]);
        assert_eq!(routed("critical"), [false, false, true]);
        assert_eq!(routed("off"), [false, false, false]);
        assert!(!emergency_disabled(&settings, Destination::Webhook));
        let stopped = load_settings(|key| match key {
            "EMERGENCY_DISABLE_WEBHOOK" => "true".to_string(),
            _ => String::new(),
        });
        assert!(emergency_disabled(&stopped, Destination::Webhook));
        // A failed webhook never asks for the Telegram fallback.
        assert!(!fallback_required(
            false,
            false,
            None,
            None,
            Destination::Webhook,
            Critical
        ));
    }

    #[test]
    fn the_quorum_defaults_to_a_majority_and_the_location_settings_are_read() {
        let quorum = |value: &'static str| {
            load_settings(move |key| {
                if key == "PROBE_QUORUM" {
                    value.to_string()
                } else {
                    String::new()
                }
            })
            .probe_quorum
        };
        // Zero asks for a majority of the locations there are.
        assert_eq!(quorum(""), 0);
        assert_eq!(quorum("-2"), 0);
        assert_eq!(quorum("many"), 0);
        assert_eq!(quorum("2"), 2);
        assert_eq!(quorum("40"), 5);
        // Both runtimes read only the settings named here, and a catalog may
        // not use one of them as a probe credential or a check target.
        for name in [
            "PROBE_QUORUM",
            "PROBE_LOCATIONS",
            "PROBE_PEERS",
            "PROBE_PEER_TOKEN",
        ] {
            assert!(CONFIG_KEYS.contains(&name), "{name}");
        }
    }

    #[test]
    fn the_secondary_page_is_off_unless_a_delay_is_set_and_never_under_a_minute() {
        let delay = |value: &'static str| {
            load_settings(move |key| {
                if key == "SECONDARY_PAGE_SECONDS" {
                    value.to_string()
                } else {
                    String::new()
                }
            })
            .secondary_page_seconds
        };
        assert_eq!(delay(""), 0);
        assert_eq!(delay("0"), 0);
        assert_eq!(delay("-5"), 0);
        assert_eq!(delay("soon"), 0);
        assert_eq!(delay("1"), 60);
        assert_eq!(delay("900"), 900);
        assert_eq!(delay("99999999"), 604_800);
        for name in ["SECONDARY_WEBHOOKS", "SECONDARY_PAGE_SECONDS"] {
            assert!(CONFIG_KEYS.contains(&name), "{name}");
        }
    }

    #[test]
    fn the_secondary_webhook_follows_the_webhook_stop_and_no_project_route() {
        use crate::domain::Severity::Critical;
        let queued = |vars: &'static [(&'static str, &'static str)], class| {
            let get = move |key: &str| {
                vars.iter()
                    .find(|(name, _)| *name == key)
                    .map_or(String::new(), |(_, value)| (*value).to_string())
            };
            queued_transport(
                &load_settings(get),
                &get,
                "order-desk",
                Destination::SecondaryWebhook,
                Critical,
                class,
                TransportAvailability::Ready,
            )
        };
        let off: &[(&str, &str)] = &[("NOTIFY_ORDER_DESK_WEBHOOK", "false")];
        let stopped: &[(&str, &str)] = &[("EMERGENCY_DISABLE_WEBHOOK", "true")];
        for class in [
            AlertClass::Unacknowledged,
            AlertClass::Recovery,
            AlertClass::Test,
        ] {
            assert_eq!(queued(&[], class), QueuedTransport::Deliver);
            assert_eq!(queued(off, class), QueuedTransport::Deliver);
            assert_eq!(queued(stopped, class), QueuedTransport::Suppress);
        }
    }

    #[test]
    fn project_override_disables_nip17_without_changing_the_global_default() {
        let settings = settings(true, true);
        let get = |key: &str| {
            if key == "NOTIFY_SMARTFLOWSOCIAL_NIP17" {
                "false".to_string()
            } else {
                String::new()
            }
        };
        let smartflow = route_for(
            &settings,
            &get,
            "smartflowsocial",
            crate::domain::Severity::Critical,
        );
        let nostrmash = route_for(
            &settings,
            &|_| String::new(),
            "nostrmash",
            crate::domain::Severity::Critical,
        );
        assert!(!smartflow.nip17);
        assert!(smartflow.marmot);
        assert!(nostrmash.nip17);
    }

    #[test]
    fn a_critical_alert_needs_a_fallback_until_delivery_is_known() {
        use crate::domain::Severity::{Critical, Warning};
        use Destination::{Marmot, Nostr, Telegram};
        let needs = |accepted, message, push, destination, severity| {
            fallback_required(accepted, false, message, push, destination, severity)
        };
        let accepted = Some("relay_accepted");

        assert!(needs(true, accepted, None, Marmot, Critical));
        assert!(needs(
            true,
            accepted,
            Some("token_unavailable"),
            Marmot,
            Critical
        ));
        assert!(needs(
            true,
            Some("accepted"),
            Some("unknown"),
            Marmot,
            Critical
        ));
        assert!(!needs(
            true,
            accepted,
            Some("relay_accepted"),
            Marmot,
            Critical
        ));
        assert!(!needs(
            true,
            accepted,
            Some("not_required"),
            Marmot,
            Critical
        ));
        // A push name this build does not know is not evidence of a problem.
        assert!(!needs(
            true,
            accepted,
            Some("later_state"),
            Marmot,
            Critical
        ));

        assert!(!needs(true, accepted, None, Nostr, Critical));
        assert!(needs(true, Some("accepted_pending"), None, Nostr, Critical));
        assert!(needs(false, None, None, Nostr, Critical));

        assert!(!needs(false, None, None, Telegram, Critical));
        assert!(!needs(false, None, None, Marmot, Warning));
    }

    #[test]
    fn logical_key_collapses_transport_suffixes_and_catalog_names_are_registered() {
        assert_eq!(
            logical_notification_key("incident:inc_1:open:nostr"),
            "incident:inc_1:open"
        );
        assert_eq!(
            logical_notification_key("incident:inc_1:open:marmot"),
            "incident:inc_1:open"
        );
        assert_eq!(logical_notification_key("test:plain"), "test:plain");
        let recipient = "ab".repeat(32);
        assert_eq!(
            logical_notification_key(&format!("incident:inc_1:open:nostr:{recipient}")),
            "incident:inc_1:open"
        );
        assert_eq!(
            logical_notification_key(&format!(
                "incident:inc_1:open:nostr:{}",
                recipient.to_ascii_uppercase()
            )),
            format!(
                "incident:inc_1:open:nostr:{}",
                recipient.to_ascii_uppercase()
            )
        );
        let fingerprint = route_fingerprint("ops@example.com");
        assert_eq!(
            logical_notification_key(&format!("incident:inc_1:open:email:{fingerprint}")),
            "incident:inc_1:open"
        );
        assert_eq!(
            route_binding(&format!("incident:inc_1:open:email:{fingerprint}"), "email"),
            Some(fingerprint.as_str())
        );
        assert_eq!(
            route_binding(&format!("incident:inc_1:open:nostr:{recipient}"), "email"),
            None
        );
        assert_eq!(build_id(&recipient[..40]), recipient[..40].to_string());
        assert_eq!(build_id("HEAD"), "");
        assert_eq!(
            config_alias("STATUS_READER_TOKEN"),
            Some("STATUS_READ_TOKEN")
        );
        assert_eq!(
            config_alias("STATUS_SIGNING_KEY"),
            Some("STATUS_SIGNING_SECRET")
        );
        let listed = |name: &crate::domain::Label| {
            let name = name.as_ref();
            CONFIG_KEYS.contains(&name)
        };
        for monitor in crate::catalog::monitors() {
            assert!(listed(&monitor.enable_var), "{}", monitor.enable_var);
            if let Some(http) = &monitor.http {
                assert!(listed(&http.url_var), "{}", http.url_var);
                if let Some(secret) = &http.bearer_secret {
                    assert!(listed(secret), "{secret}");
                }
            }
        }
        for project in crate::catalog::projects() {
            assert!(listed(&project.sender_secret));
        }
        assert!(CONFIG_KEYS.contains(&"STATUS_READ_TOKEN"));
        assert!(CONFIG_KEYS.contains(&"STATUS_SIGNING_SECRET"));
    }
}
