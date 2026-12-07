use std::collections::HashSet;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

use super::{heartbeat, http, HttpMonitor};
use crate::{JsonPredicate, MonitorDefinition, ProjectDefinition, Severity};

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
