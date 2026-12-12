use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::Deserialize;
use serde_json::Value;

use crate::{
    BlossomSpec, CheckKind, DependencyCheck, DnsCheckSpec, DnsRecordType, HttpCheckSpec,
    JsonPredicate, LivenessFallback, MonitorDefinition, NetCheckSpec, NostrRelaySpec,
    ProjectDefinition, Severity, TcpCheckSpec, TlsCheckSpec,
};

/// Where the catalog will run. Some check kinds need a runtime that can open
/// its own sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Runtime {
    Native,
    Cloudflare,
}

// The active catalog is owned, so a native process can replace it after a
// validated reload. Readers clone the `Arc` and keep that generation for the
// check they are already running. An empty source is the built-in catalog.
static ACTIVE: RwLock<Option<Arc<Snapshot>>> = RwLock::new(None);
static EPOCH: AtomicU64 = AtomicU64::new(0);

/// Changes whenever this process installs a catalog. A check captures it with
/// the definitions it probes and discards the result if a reload moved it.
pub fn epoch() -> u64 {
    EPOCH.load(Ordering::SeqCst)
}

struct Snapshot {
    source: String,
    projects: Vec<ProjectDefinition>,
    monitors: Vec<MonitorDefinition>,
    overlay: BTreeMap<String, String>,
}

fn current() -> Option<Arc<Snapshot>> {
    ACTIVE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    projects: Vec<Project>,
    monitors: Vec<Monitor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Project {
    id: String,
    name: String,
    sender_secret: String,
    contact_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Monitor {
    id: String,
    project: String,
    name: String,
    enable_var: String,
    severity: Severity,
    #[serde(default)]
    runbook_path: String,
    #[serde(default = "default_interval")]
    interval_seconds: i64,
    #[serde(default = "default_threshold")]
    failure_threshold: i64,
    #[serde(default = "default_threshold")]
    recovery_threshold: i64,
    /// Whether a degraded result opens an incident. The default is `true`
    /// for `signed_heartbeat` and `tls_expiry`, whose degraded state is the
    /// warning they exist to give, and `false` for the other kinds.
    incident_on_degraded: Option<bool>,
    /// Whether the public status page may show this monitor by its name.
    #[serde(default)]
    public: bool,
    kind: Kind,
    http: Option<Http>,
    tcp: Option<Tcp>,
    dns: Option<Dns>,
    tls: Option<Tls>,
    relay: Option<Relay>,
    blossom: Option<Blossom>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    HttpJson,
    Http,
    Tcp,
    Dns,
    TlsExpiry,
    SignedHeartbeat,
    NostrRelay,
    Blossom,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::HttpJson => "http_json",
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Dns => "dns",
            Self::TlsExpiry => "tls_expiry",
            Self::SignedHeartbeat => "signed_heartbeat",
            Self::NostrRelay => "nostr_relay",
            Self::Blossom => "blossom",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Http {
    url_var: String,
    path: String,
    #[serde(default)]
    predicates: Vec<Predicate>,
    expected_statuses: Option<Vec<u16>>,
    body_contains: Option<String>,
    max_latency_ms: Option<i64>,
    max_bytes: Option<usize>,
    bearer_secret: Option<String>,
    timeout_ms: Option<i64>,
    liveness: Option<Liveness>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
    service: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Tcp {
    address_var: String,
    timeout_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Dns {
    name_var: String,
    #[serde(default = "default_record_type")]
    record_type: DnsRecordType,
    #[serde(default)]
    expected: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Tls {
    address_var: String,
    #[serde(default = "default_warn_days")]
    warn_days: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Relay {
    url_var: String,
    #[serde(default)]
    require_nips: Vec<u64>,
    max_latency_ms: Option<i64>,
    /// Publish-and-fetch. This check refuses it.
    #[serde(default)]
    active: bool,
    /// When set, the live AUTH observation must match.
    #[serde(default)]
    expect_auth: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Blossom {
    url_var: String,
    sha256_var: String,
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Liveness {
    path: String,
    #[serde(default = "default_liveness_body")]
    expected_body: String,
    #[serde(default = "default_liveness_timeout")]
    timeout_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dependency {
    name: String,
    label: String,
    #[serde(default)]
    errors: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    pointer: String,
    equals: Value,
}

fn default_interval() -> i64 {
    60
}
fn default_threshold() -> i64 {
    2
}
fn default_liveness_body() -> String {
    "OK".into()
}
fn default_liveness_timeout() -> i64 {
    1_000
}
fn default_record_type() -> DnsRecordType {
    DnsRecordType::A
}
fn default_warn_days() -> i64 {
    14
}

/// The response size an `http_json` check reads when the catalog sets none.
const JSON_MAX_BYTES: usize = 16_384;
/// The same for an `http` check, whose target may be a whole page.
const PAGE_MAX_BYTES: usize = 262_144;

/// The liveness response is read up to this many bytes.
pub const LIVENESS_MAX_BYTES: usize = 64;

fn valid_check_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_short_label(value: &str) -> bool {
    valid_label(value) && value.len() <= 64
}

impl Http {
    /// The optional timing and reporting fields. A readiness timeout above
    /// ten seconds, or a liveness timeout above one, would not fit the
    /// Cloudflare check cycle.
    fn valid_extensions(&self) -> bool {
        self.timeout_ms
            .is_none_or(|timeout| (1_000..=10_000).contains(&timeout))
            && self.liveness.as_ref().is_none_or(|liveness| {
                valid_path(&liveness.path)
                    && valid_label(&liveness.expected_body)
                    && liveness.expected_body.trim() == liveness.expected_body
                    && liveness.expected_body.len() <= LIVENESS_MAX_BYTES
                    && (100..=1_000).contains(&liveness.timeout_ms)
            })
            && self.dependencies.len() <= 16
            && self.dependencies.iter().all(|dependency| {
                valid_check_name(&dependency.name)
                    && valid_short_label(&dependency.label)
                    && dependency.errors.len() <= 8
                    && dependency
                        .errors
                        .iter()
                        .all(|(code, label)| valid_check_name(code) && valid_short_label(label))
            })
            && self
                .service
                .as_ref()
                .is_none_or(|service| valid_short_label(service))
    }

    /// The fields that say what a passing response looks like.
    fn valid_expectations(&self) -> bool {
        self.expected_statuses.as_ref().is_none_or(|statuses| {
            (1..=10).contains(&statuses.len())
                && statuses.iter().all(|status| (100..=599).contains(status))
        }) && self
            .body_contains
            .as_ref()
            .is_none_or(|text| valid_label(text))
            && self
                .max_latency_ms
                .is_none_or(|limit| (1..=60_000).contains(&limit))
            && self
                .max_bytes
                .is_none_or(|limit| (1_024..=1_048_576).contains(&limit))
    }
}

/// Who may name a value in a catalog field that points at a secret or a setting.
///
/// A self-hosted file names environment variables, because the operator owns
/// the process. A hosted document may name only credential ids that were
/// issued for that instance. An uppercase binding is rejected there even when
/// the self-hosted parser accepts it.
#[derive(Clone, Copy, Debug)]
pub enum CatalogTrust<'a> {
    SelfHosted,
    Hosted { issued: &'a [&'a str] },
}

const HOSTED_REFERENCE: &str =
    "hosted catalog names a binding or a credential that was not issued to this instance";

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_binding(key: &str) -> bool {
    (1..=128).contains(&key.len())
        && key.as_bytes()[0].is_ascii_uppercase()
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

// Probe credentials leave the watchdog. A catalog may reference existing
// probe tokens, but an operational secret must never become an HTTP bearer.
fn valid_probe_secret(key: &str) -> bool {
    valid_binding(key)
        && (!crate::settings::CONFIG_KEYS.contains(&key)
            || matches!(
                key,
                "READ_GATEWAY_HEALTH_TOKEN" | "PUBLISH_GATEWAY_HEALTH_TOKEN"
            ))
        && !forbidden_binding(key)
}

// The value of a target setting is sent to a resolver or opened as a
// connection. It must not be a setting the watchdog itself reads, which may
// hold a credential.
fn issued_credential(value: &str, issued: &[&str]) -> bool {
    valid_id(value) && issued.contains(&value)
}

fn accept_binding(value: &str, trust: CatalogTrust<'_>) -> bool {
    match trust {
        CatalogTrust::SelfHosted => valid_binding(value),
        CatalogTrust::Hosted { issued } => issued_credential(value, issued),
    }
}

fn accept_probe(value: &str, trust: CatalogTrust<'_>) -> bool {
    match trust {
        CatalogTrust::SelfHosted => valid_probe_secret(value),
        CatalogTrust::Hosted { .. } => accept_binding(value, trust),
    }
}

fn accept_target(value: &str, trust: CatalogTrust<'_>) -> bool {
    match trust {
        CatalogTrust::SelfHosted => valid_target_binding(value),
        CatalogTrust::Hosted { .. } => accept_binding(value, trust),
    }
}

fn reject_reference(value: &str, trust: CatalogTrust<'_>) -> Result<(), String> {
    match trust {
        CatalogTrust::SelfHosted if valid_binding(value) => Ok(()),
        CatalogTrust::SelfHosted => Err("invalid catalog binding".into()),
        CatalogTrust::Hosted { issued } if issued_credential(value, issued) => Ok(()),
        CatalogTrust::Hosted { .. } => Err(HOSTED_REFERENCE.into()),
    }
}

fn valid_target_binding(key: &str) -> bool {
    valid_binding(key) && !crate::settings::CONFIG_KEYS.contains(&key) && !forbidden_binding(key)
}

fn forbidden_binding(key: &str) -> bool {
    matches!(
        key,
        "MARMOT_STORAGE_KEY"
            | "STATUS_READER_TOKEN"
            | "STATUS_SIGNING_KEY"
            | "CATALOG_SEAL_KEY"
            | "OPERATOR_TOKEN"
    )
}

fn valid_label(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['?', '#', '\\'])
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl Config {
    fn parse(raw: &str, runtime: Runtime) -> Result<Self, String> {
        Self::parse_with(raw, runtime, CatalogTrust::SelfHosted)
    }

    fn parse_with(raw: &str, runtime: Runtime, trust: CatalogTrust<'_>) -> Result<Self, String> {
        if raw.len() > 262_144 {
            return Err("WATCHDOG_CATALOG exceeds 256 KiB".into());
        }
        let config: Self = serde_json::from_str(raw).map_err(|e| {
            format!(
                "invalid WATCHDOG_CATALOG JSON or fields at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
        if config.version != 1 || config.projects.is_empty() || config.monitors.is_empty() {
            return Err("catalog requires version 1 and nonempty projects and monitors".into());
        }
        let mut projects = HashSet::new();
        let mut senders = HashSet::new();
        for p in &config.projects {
            if !valid_id(&p.id)
                || !projects.insert(&p.id)
                || !valid_label(&p.name)
                || p.contact_name.as_ref().is_some_and(|s| !valid_label(s))
                || !senders.insert(&p.sender_secret)
            {
                return Err("invalid or duplicate project ID, name or sender binding".into());
            }
            reject_reference(&p.sender_secret, trust)?;
        }
        let mut monitors = HashSet::new();
        for m in &config.monitors {
            if !valid_id(&m.id)
                || !monitors.insert(&m.id)
                || !projects.contains(&m.project)
                || !valid_label(&m.name)
                || (!m.runbook_path.is_empty() && !valid_path(&m.runbook_path))
                || !(1..=86400).contains(&m.interval_seconds)
                || !(1..=10).contains(&m.failure_threshold)
                || !(1..=10).contains(&m.recovery_threshold)
            {
                return Err("invalid monitor ID, project, name, binding, interval, threshold or runbook path".into());
            }
            reject_reference(&m.enable_var, trust)?;
            let sections = [
                (
                    m.http.is_some(),
                    matches!(m.kind, Kind::HttpJson | Kind::Http),
                ),
                (m.tcp.is_some(), m.kind == Kind::Tcp),
                (m.dns.is_some(), m.kind == Kind::Dns),
                (m.tls.is_some(), m.kind == Kind::TlsExpiry),
                (m.relay.is_some(), m.kind == Kind::NostrRelay),
                (m.blossom.is_some(), m.kind == Kind::Blossom),
            ];
            if sections.iter().any(|(present, wanted)| present != wanted) {
                return Err(format!(
                    "monitor {} must have exactly the settings its kind {} uses",
                    m.id,
                    m.kind.name()
                ));
            }
            if m.kind == Kind::TlsExpiry && runtime == Runtime::Cloudflare {
                return Err(format!(
                    "monitor {} uses tls_expiry, which only the native runtime supports",
                    m.id
                ));
            }
            if m.relay.as_ref().is_some_and(|relay| relay.active) {
                return Err(format!(
                    "monitor {} asks to publish a relay event, which is not supported",
                    m.id
                ));
            }
            if let Some(h) = &m.http {
                if !valid_path(&h.path)
                    || h.bearer_secret
                        .as_ref()
                        .is_some_and(|s| !accept_probe(s, trust) || senders.contains(s))
                    || (m.kind == Kind::HttpJson && h.predicates.is_empty())
                    || h.predicates.iter().any(|p| {
                        !p.pointer.starts_with('/') || p.pointer.chars().any(char::is_control)
                    })
                    || !h.valid_extensions()
                    || !h.valid_expectations()
                {
                    return Err(format!("invalid HTTP contract for monitor {}", m.id));
                }
                reject_reference(&h.url_var, trust)?;
                if let Some(bearer) = &h.bearer_secret {
                    if matches!(trust, CatalogTrust::Hosted { .. }) {
                        reject_reference(bearer, trust)?;
                    }
                }
            }
            let target =
                |binding: &String| accept_target(binding, trust) && !senders.contains(binding);
            let valid_net =
                m.tcp.as_ref().is_none_or(|tcp| {
                    target(&tcp.address_var)
                        && tcp
                            .timeout_ms
                            .is_none_or(|timeout| (100..=10_000).contains(&timeout))
                }) && m.dns.as_ref().is_none_or(|dns| {
                    target(&dns.name_var)
                        && dns.expected.len() <= 16
                        && dns.expected.iter().all(|value| valid_label(value))
                }) && m.tls.as_ref().is_none_or(|tls| {
                    target(&tls.address_var) && (1..=365).contains(&tls.warn_days)
                }) && m.relay.as_ref().is_none_or(|relay| {
                    target(&relay.url_var)
                        && relay.require_nips.len() <= 16
                        && relay.require_nips.iter().all(|nip| *nip <= 10_000)
                        && relay
                            .max_latency_ms
                            .is_none_or(|limit| (1..=60_000).contains(&limit))
                }) && m.blossom.as_ref().is_none_or(|blob| {
                    target(&blob.url_var)
                        && target(&blob.sha256_var)
                        && blob
                            .max_bytes
                            .is_none_or(|limit| (1_024..=1_048_576).contains(&limit))
                });
            if !valid_net {
                return Err(format!(
                    "invalid {} settings for monitor {}",
                    m.kind.name(),
                    m.id
                ));
            }
        }
        if matches!(trust, CatalogTrust::Hosted { .. }) {
            for reference in config.references() {
                reject_reference(reference, trust)?;
            }
        }
        Ok(config)
    }

    fn references(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for project in &self.projects {
            names.push(project.sender_secret.as_str());
        }
        for monitor in &self.monitors {
            names.push(monitor.enable_var.as_str());
            if let Some(http) = &monitor.http {
                names.push(http.url_var.as_str());
                if let Some(bearer) = &http.bearer_secret {
                    names.push(bearer.as_str());
                }
            }
            if let Some(tcp) = &monitor.tcp {
                names.push(tcp.address_var.as_str());
            }
            if let Some(dns) = &monitor.dns {
                names.push(dns.name_var.as_str());
            }
            if let Some(tls) = &monitor.tls {
                names.push(tls.address_var.as_str());
            }
            if let Some(relay) = &monitor.relay {
                names.push(relay.url_var.as_str());
            }
            if let Some(blob) = &monitor.blossom {
                names.push(blob.url_var.as_str());
                names.push(blob.sha256_var.as_str());
            }
        }
        names
    }
}

/// Validates a catalog document without installing it.
pub fn validate_catalog(
    raw: &str,
    runtime: Runtime,
    trust: CatalogTrust<'_>,
) -> Result<(), String> {
    if crate::operator::is_operator_layer(raw) {
        return crate::operator::validate_layer(raw, runtime);
    }
    Config::parse_with(raw, runtime, trust).map(|_| ())
}

impl Monitor {
    /// Owns every string, so the parsed config can be dropped.
    fn definition(&self) -> MonitorDefinition {
        let text = |value: &str| crate::domain::Label::from(value.to_string());
        let kind = match self.kind {
            Kind::Http => CheckKind::Http,
            Kind::HttpJson => CheckKind::HttpJson,
            Kind::Tcp => CheckKind::Tcp,
            Kind::Dns => CheckKind::Dns,
            Kind::TlsExpiry => CheckKind::TlsExpiry,
            Kind::SignedHeartbeat => CheckKind::SignedHeartbeat,
            Kind::NostrRelay => CheckKind::NostrRelay,
            Kind::Blossom => CheckKind::Blossom,
        };
        let http = self.http.as_ref().map(|spec| HttpCheckSpec {
            url_var: text(&spec.url_var),
            expected_path: text(&spec.path),
            expected_statuses: spec.expected_statuses.clone().unwrap_or_else(|| vec![200]),
            predicates: spec
                .predicates
                .iter()
                .map(|predicate| JsonPredicate {
                    pointer: text(&predicate.pointer),
                    equals: predicate.equals.clone(),
                })
                .collect(),
            max_bytes: spec.max_bytes.unwrap_or(if self.kind == Kind::Http {
                PAGE_MAX_BYTES
            } else {
                JSON_MAX_BYTES
            }),
            bearer_secret: spec.bearer_secret.as_ref().map(|secret| text(secret)),
            status_from_body: None,
            timeout_ms: spec.timeout_ms,
            liveness: spec.liveness.as_ref().map(|liveness| LivenessFallback {
                path: text(&liveness.path),
                expected_body: text(&liveness.expected_body),
                timeout_ms: liveness.timeout_ms,
            }),
            dependencies: spec
                .dependencies
                .iter()
                .map(|dependency| DependencyCheck {
                    name: text(&dependency.name),
                    label: text(&dependency.label),
                    errors: dependency
                        .errors
                        .iter()
                        .map(|(code, label)| (text(code), text(label)))
                        .collect(),
                })
                .collect(),
            service: spec.service.as_ref().map(|service| text(service)),
            body_contains: spec.body_contains.as_ref().map(|body| text(body)),
            max_latency_ms: spec.max_latency_ms,
        });
        let net = if let Some(tcp) = &self.tcp {
            Some(NetCheckSpec::Tcp(TcpCheckSpec {
                address_var: text(&tcp.address_var),
                timeout_ms: tcp.timeout_ms,
            }))
        } else if let Some(dns) = &self.dns {
            Some(NetCheckSpec::Dns(DnsCheckSpec {
                name_var: text(&dns.name_var),
                record_type: dns.record_type,
                expected: dns.expected.iter().map(|value| text(value)).collect(),
            }))
        } else {
            self.tls.as_ref().map(|tls| {
                NetCheckSpec::TlsExpiry(TlsCheckSpec {
                    address_var: text(&tls.address_var),
                    warn_days: tls.warn_days,
                })
            })
        };
        let nostr = self.relay.as_ref().map(|relay| NostrRelaySpec {
            url_var: text(&relay.url_var),
            require_nips: relay.require_nips.clone(),
            max_latency_ms: relay.max_latency_ms,
            expect_auth: relay.expect_auth,
        });
        let blossom = self.blossom.as_ref().map(|blob| BlossomSpec {
            url_var: text(&blob.url_var),
            sha256_var: text(&blob.sha256_var),
            max_bytes: blob.max_bytes.unwrap_or(262_144),
        });
        MonitorDefinition {
            id: text(&self.id),
            project_id: text(&self.project),
            kind,
            display_name: text(&self.name),
            enable_var: text(&self.enable_var),
            interval_seconds: self.interval_seconds,
            failure_threshold: self.failure_threshold,
            recovery_threshold: self.recovery_threshold,
            unknown_threshold: super::COMMON_UNKNOWN,
            severity: self.severity,
            incident_on_degraded: self
                .incident_on_degraded
                .unwrap_or(matches!(self.kind, Kind::SignedHeartbeat | Kind::TlsExpiry)),
            runbook_path: text(&self.runbook_path),
            http,
            net,
            nostr,
            blossom,
            version_vendor: None,
            public: self.public,
        }
    }
}

fn snapshot(raw: &str, runtime: Runtime) -> Result<Snapshot, String> {
    let config = Config::parse(raw, runtime)?;
    Ok(Snapshot {
        source: raw.to_string(),
        projects: config
            .projects
            .iter()
            .map(|project| ProjectDefinition {
                id: project.id.clone().into(),
                display_name: project.name.clone().into(),
                contact_name: project
                    .contact_name
                    .clone()
                    .unwrap_or_else(|| project.name.clone())
                    .into(),
                sender_secret: project.sender_secret.clone().into(),
            })
            .collect(),
        monitors: config.monitors.iter().map(Monitor::definition).collect(),
        overlay: BTreeMap::new(),
    })
}

/// Installs a stored document. A full catalog replaces the base. An operator
/// layer is merged onto the file catalog, or onto the built-in catalog when
/// there is no file.
pub fn reload_layered(
    stored: Option<&str>,
    base: Option<&str>,
    runtime: Runtime,
) -> Result<(), String> {
    let stored = stored.map(str::trim).filter(|text| !text.is_empty());
    let Some(stored) = stored else {
        return reload(base, runtime);
    };
    if !crate::operator::is_operator_layer(stored) {
        return reload(Some(stored), runtime);
    }
    let (projects, monitors) = match base.map(str::trim).filter(|text| !text.is_empty()) {
        Some(base) => {
            let parsed = snapshot(base, runtime)?;
            (parsed.projects, parsed.monitors)
        }
        None => (super::builtin_projects(), super::builtin_monitors()),
    };
    let merged = crate::operator::merge(projects, monitors, stored, runtime)?;
    let next = Snapshot {
        source: stored.to_string(),
        projects: merged.projects,
        monitors: merged.monitors,
        overlay: merged.overlay,
    };
    if current().is_some_and(|active| active.source == next.source) {
        return Ok(());
    }
    install(Some(next));
    Ok(())
}

/// The operator overlay for one binding, when a layer is installed.
pub fn overlay_value(key: &str) -> Option<String> {
    current().and_then(|active| active.overlay.get(key).cloned())
}

/// Every overlay binding. Notification lookup merges the map keys itself.
pub fn overlay_map() -> BTreeMap<String, String> {
    current()
        .map(|active| active.overlay.clone())
        .unwrap_or_default()
}

fn install(snapshot: Option<Snapshot>) {
    *ACTIVE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = snapshot.map(Arc::new);
    EPOCH.fetch_add(1, Ordering::SeqCst);
}

/// Installs the catalog for this process. A second call with the same text
/// succeeds. A different text is refused: use [`reload`] to replace it.
pub fn configure(raw: Option<&str>, runtime: Runtime) -> Result<(), String> {
    let source = raw.unwrap_or("");
    if let Some(active) = current() {
        if active.source == source {
            return Ok(());
        }
        return Err(
            "catalog changed in an active runtime; restart with the new configuration".into(),
        );
    }
    let Some(raw) = raw else {
        return Ok(());
    };
    install(Some(snapshot(raw, runtime)?));
    Ok(())
}

/// Replaces the active catalog after the new text validates. The previous
/// catalog stays in place when validation fails, and an identical text is
/// left as it is. `None` restores the built-in catalog.
pub fn reload(raw: Option<&str>, runtime: Runtime) -> Result<(), String> {
    let Some(raw) = raw else {
        install(None);
        return Ok(());
    };
    let next = snapshot(raw, runtime)?;
    if current().is_some_and(|active| active.source == next.source) {
        return Ok(());
    }
    install(Some(next));
    Ok(())
}

pub(super) fn projects() -> Option<Vec<ProjectDefinition>> {
    current().map(|active| active.projects.clone())
}

pub(super) fn monitors() -> Option<Vec<MonitorDefinition>> {
    current().map(|active| active.monitors.clone())
}

/// The text of the catalog installed over the built-in one. `None` while the
/// built-in catalog is active.
pub fn active_source() -> Option<String> {
    current().map(|active| active.source.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../../examples/orders/catalog.json");

    fn with_http(extra: &str) -> String {
        let patched = EXAMPLE.replacen("\"urlVar\"", &format!("{extra}, \"urlVar\""), 1);
        assert_ne!(patched, EXAMPLE);
        patched
    }

    #[test]
    fn readiness_timing_and_dependency_fields_are_optional() {
        let config = Config::parse(EXAMPLE, Runtime::Native).unwrap();
        let http = config.monitors[0].http.as_ref().unwrap();
        assert!(http.timeout_ms.is_none() && http.liveness.is_none());
        assert!(http.dependencies.is_empty() && http.service.is_none());
    }

    #[test]
    fn a_catalog_can_set_a_timeout_a_liveness_fallback_and_dependencies() {
        let raw = with_http(
            r#""timeoutMs": 10000, "service": "Orders", "liveness": {"path": "/health"},
               "dependencies": [{"name": "db", "label": "database", "errors": {"timeout": "database timed out"}}]"#,
        );
        let config: &'static Config =
            Box::leak(Box::new(Config::parse(&raw, Runtime::Native).unwrap()));
        let spec = config.monitors[0].definition().http.unwrap();
        assert_eq!(spec.timeout_ms, Some(10_000));
        assert_eq!(spec.service.as_deref(), Some("Orders"));
        let liveness = spec.liveness.as_ref().unwrap();
        assert_eq!(
            (
                liveness.path.as_ref(),
                liveness.expected_body.as_ref(),
                liveness.timeout_ms
            ),
            ("/health", "OK", 1_000)
        );
        assert_eq!(spec.dependencies[0].name, "db");
        assert_eq!(
            spec.dependencies[0]
                .errors
                .iter()
                .map(|(code, label)| (code.as_ref(), label.as_ref()))
                .collect::<Vec<_>>(),
            vec![("timeout", "database timed out")]
        );
        assert_eq!(spec.extra_budget_ms(5_000), 6_000);
    }

    #[test]
    fn out_of_range_timing_and_unsafe_labels_are_rejected() {
        for extra in [
            r#""timeoutMs": 999"#,
            r#""timeoutMs": 10001"#,
            r#""liveness": {"path": "health"}"#,
            r#""liveness": {"path": "/health?x=1"}"#,
            r#""liveness": {"path": "/health", "timeoutMs": 1001}"#,
            r#""liveness": {"path": "/health", "timeoutMs": 99}"#,
            r#""liveness": {"path": "/health", "expectedBody": ""}"#,
            r#""liveness": {"path": "/health", "expectedBody": " OK"}"#,
            r#""liveness": {"path": "/health", "unknown": true}"#,
            r#""dependencies": [{"name": "", "label": "database"}]"#,
            r#""dependencies": [{"name": "db", "label": "line\nbreak"}]"#,
            r#""dependencies": [{"name": "db", "label": "database", "errors": {"bad code": "x"}}]"#,
            r#""service": """#,
        ] {
            assert!(
                Config::parse(&with_http(extra), Runtime::Native).is_err(),
                "{extra}"
            );
        }
    }

    /// A catalog with one project and the given monitors.
    fn catalog(monitors: &str) -> String {
        format!(
            r#"{{"version": 1,
                "projects": [{{"id": "shop", "name": "Shop", "senderSecret": "SHOP_BOT_NSEC"}}],
                "monitors": [{monitors}]}}"#
        )
    }

    fn monitor(kind: &str, settings: &str) -> String {
        format!(
            r#"{{"id": "shop-check", "project": "shop", "name": "Shop check", "kind": "{kind}",
                "enableVar": "ENABLE_SHOP_CHECK", "severity": "warning"{}{settings}}}"#,
            if settings.is_empty() { "" } else { ", " }
        )
    }

    fn definition(kind: &str, settings: &str, runtime: Runtime) -> MonitorDefinition {
        let raw = catalog(&monitor(kind, settings));
        let config: &'static Config = Box::leak(Box::new(Config::parse(&raw, runtime).unwrap()));
        config.monitors[0].definition()
    }

    #[test]
    fn a_monitor_is_private_unless_the_catalog_marks_it_public() {
        let http = r#""http": {"urlVar": "SHOP_URL", "path": "/"}"#;
        assert!(!definition("http", http, Runtime::Native).public);
        let public = format!(r#""public": true, {http}"#);
        assert!(definition("http", &public, Runtime::Cloudflare).public);
        let private = format!(r#""public": false, {http}"#);
        assert!(!definition("http", &private, Runtime::Native).public);
        // The flag is a boolean. A word that reads as yes is not accepted.
        for bad in [r#""public": "true""#, r#""public": 1"#, r#""public": null"#] {
            let raw = catalog(&monitor("http", &format!("{bad}, {http}")));
            assert!(Config::parse(&raw, Runtime::Native).is_err(), "{bad}");
        }
        // Nothing in the bundled catalog is published.
        assert!(crate::catalog::monitors()
            .iter()
            .all(|monitor| !monitor.public));
    }

    #[test]
    fn a_page_check_needs_no_predicates_and_reads_a_larger_body() {
        let page = definition(
            "http",
            r#""http": {"urlVar": "SHOP_URL", "path": "/"}"#,
            Runtime::Cloudflare,
        );
        let spec = page.http.as_ref().unwrap();
        assert_eq!(page.kind, CheckKind::Http);
        assert!(spec.predicates.is_empty());
        assert_eq!(spec.expected_statuses, vec![200]);
        assert_eq!(spec.max_bytes, PAGE_MAX_BYTES);
        assert_eq!(
            (spec.body_contains.as_ref(), spec.max_latency_ms),
            (None, None)
        );
        assert!(!page.incident_on_degraded);

        let tuned = definition(
            "http",
            r#""incidentOnDegraded": true,
               "http": {"urlVar": "SHOP_URL", "path": "/login", "expectedStatuses": [200, 401],
                        "bodyContains": "Sign in", "maxLatencyMs": 800, "maxBytes": 4096}"#,
            Runtime::Native,
        );
        let spec = tuned.http.as_ref().unwrap();
        assert_eq!(spec.expected_statuses, vec![200, 401]);
        assert_eq!(spec.body_contains.as_deref(), Some("Sign in"));
        assert_eq!(spec.max_latency_ms, Some(800));
        assert_eq!(spec.max_bytes, 4096);
        assert!(tuned.incident_on_degraded);

        // An http_json check still needs at least one predicate.
        let bare = monitor(
            "http_json",
            r#""http": {"urlVar": "SHOP_URL", "path": "/"}"#,
        );
        assert!(Config::parse(&catalog(&bare), Runtime::Native).is_err());
        let example: &'static Config =
            Box::leak(Box::new(Config::parse(EXAMPLE, Runtime::Native).unwrap()));
        assert_eq!(
            example.monitors[0].definition().http.unwrap().max_bytes,
            JSON_MAX_BYTES
        );
    }

    #[test]
    fn tcp_dns_and_certificate_checks_carry_their_settings() {
        let tcp = definition(
            "tcp",
            r#""tcp": {"addressVar": "SHOP_DB_ADDRESS", "timeoutMs": 2500}"#,
            Runtime::Cloudflare,
        );
        assert_eq!(tcp.kind, CheckKind::Tcp);
        assert!(tcp.http.is_none() && !tcp.incident_on_degraded);
        assert_eq!(
            tcp.net,
            Some(NetCheckSpec::Tcp(TcpCheckSpec {
                address_var: "SHOP_DB_ADDRESS".into(),
                timeout_ms: Some(2500),
            }))
        );

        let dns = definition(
            "dns",
            r#""dns": {"nameVar": "SHOP_DNS_NAME", "recordType": "MX",
                       "expected": ["10 mail.example.com"]}"#,
            Runtime::Cloudflare,
        );
        assert_eq!(dns.kind, CheckKind::Dns);
        assert_eq!(
            dns.net,
            Some(NetCheckSpec::Dns(DnsCheckSpec {
                name_var: "SHOP_DNS_NAME".into(),
                record_type: DnsRecordType::Mx,
                expected: vec!["10 mail.example.com".into()],
            }))
        );
        let plain = definition(
            "dns",
            r#""dns": {"nameVar": "SHOP_DNS_NAME"}"#,
            Runtime::Native,
        );
        assert_eq!(
            plain.net,
            Some(NetCheckSpec::Dns(DnsCheckSpec {
                name_var: "SHOP_DNS_NAME".into(),
                record_type: DnsRecordType::A,
                expected: Vec::new(),
            }))
        );

        // A certificate close to expiry is degraded, and that opens an
        // incident unless the catalog says otherwise.
        let tls = definition(
            "tls_expiry",
            r#""tls": {"addressVar": "SHOP_TLS_ADDRESS"}"#,
            Runtime::Native,
        );
        assert_eq!(tls.kind, CheckKind::TlsExpiry);
        assert!(tls.incident_on_degraded);
        assert_eq!(
            tls.net,
            Some(NetCheckSpec::TlsExpiry(TlsCheckSpec {
                address_var: "SHOP_TLS_ADDRESS".into(),
                warn_days: 14,
            }))
        );
        let quiet = definition(
            "tls_expiry",
            r#""incidentOnDegraded": false, "tls": {"addressVar": "SHOP_TLS_ADDRESS", "warnDays": 30}"#,
            Runtime::Native,
        );
        assert!(!quiet.incident_on_degraded);
        assert!(definition("signed_heartbeat", "", Runtime::Native).incident_on_degraded);

        let relay = definition(
            "nostr_relay",
            r#""relay": {"urlVar": "RELAY_URL", "requireNips": [1, 11], "maxLatencyMs": 800}"#,
            Runtime::Cloudflare,
        );
        assert_eq!(
            relay.nostr,
            Some(NostrRelaySpec {
                url_var: "RELAY_URL".into(),
                require_nips: vec![1, 11],
                max_latency_ms: Some(800),
                expect_auth: None,
            })
        );
        assert!(relay.blossom.is_none() && relay.http.is_none());
        let blob = definition(
            "blossom",
            r#""blossom": {"urlVar": "BLOB_URL", "sha256Var": "BLOB_SHA256"}"#,
            Runtime::Native,
        );
        assert_eq!(
            blob.blossom,
            Some(BlossomSpec {
                url_var: "BLOB_URL".into(),
                sha256_var: "BLOB_SHA256".into(),
                max_bytes: 262_144,
            })
        );
    }

    #[test]
    fn an_active_relay_check_is_refused_and_a_blossom_upload_field_is_refused() {
        let relay = catalog(&monitor(
            "nostr_relay",
            r#""relay": {"urlVar": "RELAY_URL", "active": true}"#,
        ));
        for runtime in [Runtime::Native, Runtime::Cloudflare] {
            let error = match Config::parse(&relay, runtime) {
                Ok(_) => panic!("an active relay check was accepted"),
                Err(error) => error,
            };
            assert!(error.contains("publish"), "{error}");
        }
        let counted = definition(
            "nostr_relay",
            r#""relay": {"urlVar": "RELAY_URL", "expectAuth": true}"#,
            Runtime::Cloudflare,
        );
        assert_eq!(counted.nostr.unwrap().expect_auth, Some(true));
        let upload = catalog(&monitor(
            "blossom",
            r#""blossom": {"urlVar": "BLOB_URL", "sha256Var": "BLOB_SHA256", "upload": true}"#,
        ));
        assert!(Config::parse(&upload, Runtime::Native).is_err());
    }

    #[test]
    fn the_network_checks_example_is_a_valid_native_catalog() {
        let raw = include_str!("../../../../examples/shop/catalog.json");
        let config = Config::parse(raw, Runtime::Native).unwrap();
        let kinds: Vec<_> = config.monitors.iter().map(|m| m.kind.name()).collect();
        assert_eq!(kinds, ["http", "tcp", "dns", "tls_expiry"]);
        // Only the front page is offered to the public status page.
        let public: Vec<_> = config.monitors.iter().map(|m| m.public).collect();
        assert_eq!(public, [true, false, false, false]);
        assert!(Config::parse(raw, Runtime::Cloudflare).is_err());
    }

    #[test]
    fn a_certificate_check_is_refused_on_cloudflare() {
        let raw = catalog(&monitor(
            "tls_expiry",
            r#""tls": {"addressVar": "SHOP_TLS_ADDRESS"}"#,
        ));
        assert!(Config::parse(&raw, Runtime::Native).is_ok());
        assert_eq!(
            Config::parse(&raw, Runtime::Cloudflare).err().unwrap(),
            "monitor shop-check uses tls_expiry, which only the native runtime supports"
        );
    }

    #[test]
    fn a_monitor_has_exactly_the_settings_of_its_kind() {
        let http = r#""http": {"urlVar": "SHOP_URL", "path": "/"}"#;
        let tcp = r#""tcp": {"addressVar": "SHOP_DB_ADDRESS"}"#;
        let dns = r#""dns": {"nameVar": "SHOP_DNS_NAME"}"#;
        let tls = r#""tls": {"addressVar": "SHOP_TLS_ADDRESS"}"#;
        for (kind, settings) in [
            ("http", ""),
            ("http", tcp),
            ("tcp", ""),
            ("tcp", http),
            ("tcp", &format!("{tcp}, {dns}")),
            ("dns", tls),
            ("tls_expiry", dns),
            ("signed_heartbeat", tcp),
            ("signed_heartbeat", http),
            ("ping", tcp),
        ] {
            let raw = catalog(&monitor(kind, settings));
            assert!(
                Config::parse(&raw, Runtime::Native).is_err(),
                "{kind} {settings}"
            );
        }
        assert_eq!(
            Config::parse(&catalog(&monitor("dns", tls)), Runtime::Native)
                .err()
                .unwrap(),
            "monitor shop-check must have exactly the settings its kind dns uses"
        );
    }

    #[test]
    fn out_of_range_expectations_and_network_settings_are_rejected() {
        for (kind, settings) in [
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "expectedStatuses": []}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "expectedStatuses": [99]}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "expectedStatuses": [600]}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/",
                            "expectedStatuses": [200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300]}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "bodyContains": " "}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "bodyContains": "a\nb"}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "maxLatencyMs": 0}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "maxLatencyMs": 60001}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "maxBytes": 1023}"#,
            ),
            (
                "http",
                r#""http": {"urlVar": "SHOP_URL", "path": "/", "maxBytes": 1048577}"#,
            ),
            (
                "tcp",
                r#""tcp": {"addressVar": "SHOP_DB_ADDRESS", "timeoutMs": 99}"#,
            ),
            (
                "tcp",
                r#""tcp": {"addressVar": "SHOP_DB_ADDRESS", "timeoutMs": 10001}"#,
            ),
            ("tcp", r#""tcp": {"addressVar": "shop_db"}"#),
            (
                "tcp",
                r#""tcp": {"addressVar": "SHOP_DB_ADDRESS", "port": 5432}"#,
            ),
            (
                "dns",
                r#""dns": {"nameVar": "SHOP_DNS_NAME", "recordType": "SOA"}"#,
            ),
            (
                "dns",
                r#""dns": {"nameVar": "SHOP_DNS_NAME", "expected": [""]}"#,
            ),
            (
                "tls_expiry",
                r#""tls": {"addressVar": "SHOP_TLS_ADDRESS", "warnDays": 0}"#,
            ),
            (
                "tls_expiry",
                r#""tls": {"addressVar": "SHOP_TLS_ADDRESS", "warnDays": 366}"#,
            ),
        ] {
            let raw = catalog(&monitor(kind, settings));
            assert!(
                Config::parse(&raw, Runtime::Native).is_err(),
                "{kind} {settings}"
            );
        }
        let many = format!(
            r#""dns": {{"nameVar": "SHOP_DNS_NAME", "expected": [{}]}}"#,
            vec![r#""192.0.2.1""#; 17].join(", ")
        );
        assert!(Config::parse(&catalog(&monitor("dns", &many)), Runtime::Native).is_err());
    }

    #[test]
    fn a_target_cannot_be_a_setting_that_may_hold_a_credential() {
        // The value of a target setting is sent to a resolver or connected
        // to, so it must not be one the watchdog reads for itself.
        for binding in [
            "TELEGRAM_BOT_TOKEN",
            "OPERATOR_TOKEN",
            "STATUS_READER_TOKEN",
            "STATUS_SIGNING_KEY",
            "MARMOT_STORAGE_KEY",
            "DNS_RESOLVER_URL",
            "SHOP_BOT_NSEC",
        ] {
            for (kind, settings) in [
                ("tcp", format!(r#""tcp": {{"addressVar": "{binding}"}}"#)),
                ("dns", format!(r#""dns": {{"nameVar": "{binding}"}}"#)),
                (
                    "tls_expiry",
                    format!(r#""tls": {{"addressVar": "{binding}"}}"#),
                ),
            ] {
                let raw = catalog(&monitor(kind, &settings));
                assert_eq!(
                    Config::parse(&raw, Runtime::Native).err().unwrap(),
                    format!("invalid {kind} settings for monitor shop-check"),
                    "{binding}"
                );
            }
        }
    }
}
