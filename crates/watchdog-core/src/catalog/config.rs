use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

use super::{heartbeat, http, HttpMonitor};
use crate::{
    DependencyCheck, JsonPredicate, LivenessFallback, MonitorDefinition, ProjectDefinition,
    Severity,
};

// Both deployment targets bind one immutable configuration per process/isolate.
// Definitions borrow from that configuration for the lifetime of the runtime.
static ACTIVE: OnceLock<Active> = OnceLock::new();

struct Active {
    source: String,
    custom: Option<Config>,
    projects: OnceLock<Vec<ProjectDefinition>>,
    monitors: OnceLock<Vec<MonitorDefinition>>,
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
    kind: Kind,
    http: Option<Http>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    HttpJson,
    SignedHeartbeat,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Http {
    url_var: String,
    path: String,
    predicates: Vec<Predicate>,
    bearer_secret: Option<String>,
    timeout_ms: Option<i64>,
    liveness: Option<Liveness>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
    service: Option<String>,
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
}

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
        && !matches!(
            key,
            "MARMOT_STORAGE_KEY" | "STATUS_READER_TOKEN" | "STATUS_SIGNING_KEY"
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
    fn parse(raw: &str) -> Result<Self, String> {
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
                || !valid_binding(&p.sender_secret)
                || !senders.insert(&p.sender_secret)
            {
                return Err("invalid or duplicate project ID, name or sender binding".into());
            }
        }
        let mut monitors = HashSet::new();
        for m in &config.monitors {
            if !valid_id(&m.id)
                || !monitors.insert(&m.id)
                || !projects.contains(&m.project)
                || !valid_label(&m.name)
                || !valid_binding(&m.enable_var)
                || (!m.runbook_path.is_empty() && !valid_path(&m.runbook_path))
                || !(1..=86400).contains(&m.interval_seconds)
                || !(1..=10).contains(&m.failure_threshold)
                || !(1..=10).contains(&m.recovery_threshold)
            {
                return Err("invalid monitor ID, project, name, binding, interval, threshold or runbook path".into());
            }
            if (m.kind == Kind::HttpJson) != m.http.is_some() {
                return Err(format!(
                    "monitor {} requires http settings only for http_json",
                    m.id
                ));
            }
            if let Some(h) = &m.http {
                if !valid_path(&h.path)
                    || !valid_binding(&h.url_var)
                    || h.bearer_secret
                        .as_ref()
                        .is_some_and(|s| !valid_probe_secret(s) || senders.contains(s))
                    || h.predicates.is_empty()
                    || h.predicates.iter().any(|p| {
                        !p.pointer.starts_with('/') || p.pointer.chars().any(char::is_control)
                    })
                    || !h.valid_extensions()
                {
                    return Err(format!("invalid HTTP contract for monitor {}", m.id));
                }
            }
        }
        Ok(config)
    }
}

impl Monitor {
    fn definition(&'static self) -> MonitorDefinition {
        let mut monitor = match &self.http {
            Some(h) => http(HttpMonitor {
                id: &self.id,
                project_id: &self.project,
                display_name: &self.name,
                enable_var: &self.enable_var,
                severity: self.severity,
                incident_on_degraded: false,
                runbook_path: &self.runbook_path,
                url_var: &h.url_var,
                expected_path: &h.path,
                expected_statuses: &[200],
                predicates: &h
                    .predicates
                    .iter()
                    .map(|p| JsonPredicate {
                        pointer: &p.pointer,
                        equals: p.equals.clone(),
                    })
                    .collect::<Vec<_>>(),
                max_bytes: 16_384,
                bearer_secret: h.bearer_secret.as_deref(),
                status_from_body: None,
            }),
            None => heartbeat(
                &self.id,
                &self.project,
                &self.name,
                &self.enable_var,
                &self.runbook_path,
            ),
        };
        if let (Some(spec), Some(h)) = (monitor.http.as_mut(), &self.http) {
            spec.timeout_ms = h.timeout_ms;
            spec.service = h.service.as_deref();
            spec.liveness = h.liveness.as_ref().map(|liveness| LivenessFallback {
                path: &liveness.path,
                expected_body: &liveness.expected_body,
                timeout_ms: liveness.timeout_ms,
            });
            spec.dependencies = h
                .dependencies
                .iter()
                .map(|dependency| DependencyCheck {
                    name: &dependency.name,
                    label: &dependency.label,
                    errors: dependency
                        .errors
                        .iter()
                        .map(|(code, label)| (code.as_str(), label.as_str()))
                        .collect(),
                })
                .collect();
        }
        monitor.interval_seconds = self.interval_seconds;
        monitor.severity = self.severity;
        monitor.failure_threshold = self.failure_threshold;
        monitor.recovery_threshold = self.recovery_threshold;
        monitor
    }
}

pub fn configure(raw: Option<&str>) -> Result<(), String> {
    let source = raw.unwrap_or("");
    if ACTIVE.get().is_none() {
        let custom = raw.map(Config::parse).transpose()?;
        let _ = ACTIVE.set(Active {
            source: source.into(),
            custom,
            projects: OnceLock::new(),
            monitors: OnceLock::new(),
        });
    }
    let current = ACTIVE.get().expect("catalog initialized");
    if current.source != source || current.custom.is_some() != raw.is_some() {
        return Err(
            "catalog changed in an active runtime; restart with the new configuration".into(),
        );
    }
    Ok(())
}

pub(super) fn projects() -> Option<&'static [ProjectDefinition]> {
    let active = ACTIVE.get()?;
    let custom = active.custom.as_ref()?;
    Some(active.projects.get_or_init(|| {
        custom
            .projects
            .iter()
            .map(|p| ProjectDefinition {
                id: &p.id,
                display_name: &p.name,
                contact_name: p.contact_name.as_deref().unwrap_or(&p.name),
                sender_secret: &p.sender_secret,
            })
            .collect()
    }))
}

pub(super) fn monitors() -> Option<&'static [MonitorDefinition]> {
    let active = ACTIVE.get()?;
    let custom = active.custom.as_ref()?;
    Some(
        active
            .monitors
            .get_or_init(|| custom.monitors.iter().map(Monitor::definition).collect()),
    )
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
        let config = Config::parse(EXAMPLE).unwrap();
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
        let config: &'static Config = Box::leak(Box::new(Config::parse(&raw).unwrap()));
        let spec = config.monitors[0].definition().http.unwrap();
        assert_eq!(spec.timeout_ms, Some(10_000));
        assert_eq!(spec.service, Some("Orders"));
        let liveness = spec.liveness.as_ref().unwrap();
        assert_eq!(
            (liveness.path, liveness.expected_body, liveness.timeout_ms),
            ("/health", "OK", 1_000)
        );
        assert_eq!(spec.dependencies[0].name, "db");
        assert_eq!(
            spec.dependencies[0].errors,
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
            assert!(Config::parse(&with_http(extra)).is_err(), "{extra}");
        }
    }
}
