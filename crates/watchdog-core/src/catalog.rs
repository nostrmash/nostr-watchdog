mod config;
pub use config::{
    active_source, configure, epoch, overlay_map, overlay_value, reload, reload_layered,
    validate_catalog, CatalogTrust, Runtime, LIVENESS_MAX_BYTES,
};

use serde_json::{json, Value};

use crate::domain::{
    CheckKind, DependencyCheck, HttpCheckSpec, HttpStatusMap, JsonPredicate, Label,
    LivenessFallback, MonitorDefinition, NetCheckSpec, ProjectDefinition, Severity, VendorId,
};

const COMMON_INTERVAL: i64 = 60;
const COMMON_FAILURE: i64 = 2;
const COMMON_RECOVERY: i64 = 2;
const COMMON_UNKNOWN: i64 = 5;

/// Built-in definitions. Use `projects()` to read the active deployment catalog.
pub static PROJECTS: &[ProjectDefinition] = &[
    ProjectDefinition {
        id: Label::borrowed("smartflowsocial"),
        display_name: Label::borrowed("SmartFlowSocial"),
        contact_name: Label::borrowed("SmartFlowSocial Watchdog"),
        sender_secret: Label::borrowed("SFS_BOT_NSEC"),
    },
    ProjectDefinition {
        id: Label::borrowed("nostrmash"),
        display_name: Label::borrowed("NostrMash"),
        contact_name: Label::borrowed("NostrMash Watchdog"),
        sender_secret: Label::borrowed("NOSTRMASH_BOT_NSEC"),
    },
];

pub fn projects() -> Vec<ProjectDefinition> {
    config::projects().unwrap_or_else(|| PROJECTS.to_vec())
}

pub fn uses_builtin_catalog() -> bool {
    config::projects().is_none()
}

fn predicate(pointer: &'static str, equals: Value) -> JsonPredicate {
    JsonPredicate {
        pointer: pointer.into(),
        equals,
    }
}

pub fn monitors() -> Vec<MonitorDefinition> {
    if let Some(monitors) = config::monitors() {
        return monitors;
    }
    builtin_monitors()
}

/// Projects compiled into the binary. A stored operator layer is merged onto
/// these when no catalog file is installed.
pub fn builtin_projects() -> Vec<ProjectDefinition> {
    PROJECTS.to_vec()
}

/// Monitors compiled into the binary. This does not read the active catalog.
pub fn builtin_monitors() -> Vec<MonitorDefinition> {
    vec![
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "sfs-web",
            project_id: "smartflowsocial",
            display_name: "SmartFlowSocial app readiness",
            enable_var: "ENABLE_SFS_WEB",
            severity: Severity::Critical,
            incident_on_degraded: false,
            runbook_path: "/smartflowsocial/web",
            url_var: "SFS_WEB_READY_URL",
            expected_path: "/healthcheck",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ok"))],
            max_bytes: 16_384,
            bearer_secret: None,
            status_from_body: None,
        }),
        heartbeat(
            "sfs-worker",
            "smartflowsocial",
            "SmartFlowSocial worker loop",
            "ENABLE_SFS_WORKER",
            "/smartflowsocial/worker",
        ),
        blossom_readiness(http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "sfs-blossom",
            project_id: "smartflowsocial",
            display_name: "Blossom gateway readiness",
            enable_var: "ENABLE_SFS_BLOSSOM",
            severity: Severity::Critical,
            incident_on_degraded: false,
            runbook_path: "/smartflowsocial/blossom",
            url_var: "SFS_BLOSSOM_READY_URL",
            expected_path: "/ready",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ready"))],
            max_bytes: 16_384,
            bearer_secret: None,
            status_from_body: None,
        })),
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "sfs-blastr",
            project_id: "smartflowsocial",
            display_name: "Blastr readiness",
            enable_var: "ENABLE_SFS_BLASTR",
            severity: Severity::Warning,
            incident_on_degraded: false,
            runbook_path: "/smartflowsocial/blastr",
            url_var: "SFS_BLASTR_READY_URL",
            expected_path: "/ready",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ok"))],
            max_bytes: 16_384,
            bearer_secret: None,
            status_from_body: None,
        }),
        MonitorDefinition {
            id: "sfs-alby-hub".into(),
            project_id: "smartflowsocial".into(),
            kind: CheckKind::AlbyHub,
            display_name: "Alby Hub".into(),
            enable_var: "ENABLE_SFS_ALBY".into(),
            interval_seconds: COMMON_INTERVAL,
            failure_threshold: COMMON_FAILURE,
            recovery_threshold: COMMON_RECOVERY,
            unknown_threshold: COMMON_UNKNOWN,
            severity: Severity::Critical,
            incident_on_degraded: true,
            runbook_path: "/smartflowsocial/alby-hub".into(),
            http: None,
            net: None,
            nostr: None,
            blossom: None,
            version_vendor: Some(VendorId::AlbyHub),
            public: false,
        },
        MonitorDefinition {
            id: "sfs-btcpay".into(),
            project_id: "smartflowsocial".into(),
            kind: CheckKind::Btcpay,
            display_name: "BTCPay Server".into(),
            enable_var: "ENABLE_SFS_BTCPAY".into(),
            interval_seconds: COMMON_INTERVAL,
            failure_threshold: COMMON_FAILURE,
            recovery_threshold: COMMON_RECOVERY,
            unknown_threshold: COMMON_UNKNOWN,
            severity: Severity::Critical,
            incident_on_degraded: true,
            runbook_path: "/smartflowsocial/btcpay".into(),
            http: None,
            net: None,
            nostr: None,
            blossom: None,
            version_vendor: Some(VendorId::BtcpayServer),
            public: false,
        },
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "nostrmash-api",
            project_id: "nostrmash",
            display_name: "NostrMash API readiness",
            enable_var: "ENABLE_NOSTRMASH_API",
            severity: Severity::Critical,
            incident_on_degraded: false,
            runbook_path: "/nostrmash/api",
            url_var: "NOSTRMASH_API_READY_URL",
            expected_path: "/ready",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ready"))],
            max_bytes: 8_192,
            bearer_secret: None,
            status_from_body: None,
        }),
        MonitorDefinition {
            id: "nostrmash-primal".into(),
            project_id: "nostrmash".into(),
            kind: CheckKind::PrimalWs,
            display_name: "NostrMash Primal cache".into(),
            enable_var: "ENABLE_NOSTRMASH_PRIMAL".into(),
            interval_seconds: COMMON_INTERVAL,
            failure_threshold: COMMON_FAILURE,
            recovery_threshold: COMMON_RECOVERY,
            unknown_threshold: COMMON_UNKNOWN,
            severity: Severity::Critical,
            incident_on_degraded: false,
            runbook_path: "/nostrmash/primal".into(),
            http: None,
            net: None,
            nostr: None,
            blossom: None,
            version_vendor: None,
            public: false,
        },
        heartbeat(
            "nostrmash-ingestor",
            "nostrmash",
            "NostrMash ingestor loop",
            "ENABLE_NOSTRMASH_INGESTOR",
            "/nostrmash/ingestor",
        ),
        heartbeat(
            "nostrmash-worker",
            "nostrmash",
            "NostrMash worker loop",
            "ENABLE_NOSTRMASH_WORKER",
            "/nostrmash/worker",
        ),
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "nostrmash-read-gateway",
            project_id: "nostrmash",
            display_name: "Nostr read gateway",
            enable_var: "ENABLE_NOSTRMASH_READ_GATEWAY",
            severity: Severity::Warning,
            incident_on_degraded: false,
            runbook_path: "/nostrmash/read-gateway",
            url_var: "NOSTRMASH_READ_GATEWAY_URL",
            expected_path: "/health",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ok"))],
            max_bytes: 8_192,
            bearer_secret: None,
            status_from_body: None,
        }),
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "nostrmash-publish-gateway",
            project_id: "nostrmash",
            display_name: "Nostr publish gateway",
            enable_var: "ENABLE_NOSTRMASH_PUBLISH_GATEWAY",
            severity: Severity::Warning,
            incident_on_degraded: false,
            runbook_path: "/nostrmash/publish-gateway",
            url_var: "NOSTRMASH_PUBLISH_GATEWAY_URL",
            expected_path: "/health",
            expected_statuses: &[200],
            predicates: &[predicate("/status", json!("ok"))],
            max_bytes: 8_192,
            bearer_secret: None,
            status_from_body: None,
        }),
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "nostrmash-read-gateway-deep",
            project_id: "nostrmash",
            display_name: "Nostr read gateway upstream probe",
            enable_var: "ENABLE_NOSTRMASH_READ_GATEWAY_DEEP",
            severity: Severity::Warning,
            incident_on_degraded: false,
            runbook_path: "/nostrmash/read-gateway",
            url_var: "NOSTRMASH_READ_GATEWAY_DEEP_URL",
            expected_path: "/health/deep",
            expected_statuses: &[200, 503],
            predicates: &[],
            max_bytes: 8_192,
            bearer_secret: Some("READ_GATEWAY_HEALTH_TOKEN"),
            status_from_body: Some(HttpStatusMap {
                pointer: "/status".into(),
                healthy: "ok".into(),
                degraded: None,
                down: Some("down".into()),
                misconfigured: Some("misconfigured".into()),
            }),
        }),
        http(HttpMonitor {
            kind: CheckKind::HttpJson,
            id: "nostrmash-publish-gateway-deep",
            project_id: "nostrmash",
            display_name: "Nostr publish gateway relay probe",
            enable_var: "ENABLE_NOSTRMASH_PUBLISH_GATEWAY_DEEP",
            severity: Severity::Warning,
            incident_on_degraded: true,
            runbook_path: "/nostrmash/publish-gateway",
            url_var: "NOSTRMASH_PUBLISH_GATEWAY_DEEP_URL",
            expected_path: "/health/deep",
            expected_statuses: &[200, 503],
            predicates: &[],
            max_bytes: 8_192,
            bearer_secret: Some("PUBLISH_GATEWAY_HEALTH_TOKEN"),
            status_from_body: Some(HttpStatusMap {
                pointer: "/status".into(),
                healthy: "healthy".into(),
                degraded: Some("degraded".into()),
                down: Some("down".into()),
                misconfigured: Some("misconfigured".into()),
            }),
        }),
    ]
}

fn heartbeat(
    id: &'static str,
    project_id: &'static str,
    display_name: &'static str,
    enable_var: &'static str,
    runbook_path: &'static str,
) -> MonitorDefinition {
    MonitorDefinition {
        id: id.into(),
        project_id: project_id.into(),
        kind: CheckKind::SignedHeartbeat,
        display_name: display_name.into(),
        enable_var: enable_var.into(),
        interval_seconds: COMMON_INTERVAL,
        failure_threshold: COMMON_FAILURE,
        recovery_threshold: COMMON_RECOVERY,
        unknown_threshold: COMMON_UNKNOWN,
        severity: Severity::Critical,
        incident_on_degraded: true,
        runbook_path: runbook_path.into(),
        http: None,
        net: None,
        nostr: None,
        blossom: None,
        version_vendor: None,
        public: false,
    }
}

/// One HTTP monitor with the common interval and thresholds.
struct HttpMonitor<'a> {
    kind: CheckKind,
    id: &'static str,
    project_id: &'static str,
    display_name: &'static str,
    enable_var: &'static str,
    severity: Severity,
    incident_on_degraded: bool,
    runbook_path: &'static str,
    url_var: &'static str,
    expected_path: &'static str,
    expected_statuses: &'a [u16],
    predicates: &'a [JsonPredicate],
    max_bytes: usize,
    bearer_secret: Option<&'static str>,
    status_from_body: Option<HttpStatusMap>,
}

/// Longest extra time any enabled HTTP check may need beyond the default
/// probe timeout. A runtime with a fixed cycle budget adds this to it.
pub fn extra_probe_budget_ms(get: &impl Fn(&str) -> String, default_timeout_ms: i64) -> i64 {
    monitors()
        .iter()
        .filter(|monitor| get(monitor.enable_var.as_ref()) == "true")
        .map(|monitor| {
            let http = monitor
                .http
                .as_ref()
                .map_or(0, |spec| spec.extra_budget_ms(default_timeout_ms));
            let tcp = match &monitor.net {
                Some(NetCheckSpec::Tcp(spec)) => spec
                    .timeout_ms
                    .map_or(0, |timeout| (timeout - default_timeout_ms).max(0)),
                _ => 0,
            };
            // The Primal socket needs several seconds beside the short probes.
            let primal = if monitor.kind == CheckKind::PrimalWs {
                6_000
            } else {
                0
            };
            http.max(tcp).max(primal)
        })
        .max()
        .unwrap_or(0)
}

fn http(spec: HttpMonitor<'_>) -> MonitorDefinition {
    let HttpMonitor {
        kind,
        id,
        project_id,
        display_name,
        enable_var,
        severity,
        incident_on_degraded,
        runbook_path,
        url_var,
        expected_path,
        expected_statuses,
        predicates,
        max_bytes,
        bearer_secret,
        status_from_body,
    } = spec;
    MonitorDefinition {
        id: id.into(),
        project_id: project_id.into(),
        kind,
        display_name: display_name.into(),
        enable_var: enable_var.into(),
        interval_seconds: COMMON_INTERVAL,
        failure_threshold: COMMON_FAILURE,
        recovery_threshold: COMMON_RECOVERY,
        unknown_threshold: COMMON_UNKNOWN,
        severity,
        incident_on_degraded,
        runbook_path: runbook_path.into(),
        http: Some(HttpCheckSpec {
            url_var: url_var.into(),
            expected_path: expected_path.into(),
            expected_statuses: expected_statuses.to_vec(),
            predicates: predicates.to_vec(),
            max_bytes,
            bearer_secret: bearer_secret.map(Into::into),
            status_from_body,
            timeout_ms: None,
            liveness: None,
            dependencies: Vec::new(),
            service: None,
            body_contains: None,
            max_latency_ms: None,
        }),
        net: None,
        nostr: None,
        blossom: None,
        version_vendor: None,
        public: false,
    }
}

/// Blossom's readiness can take ten seconds and names its failing
/// dependencies; `/health` answers `OK` while the process is up.
fn blossom_readiness(mut monitor: MonitorDefinition) -> MonitorDefinition {
    let dependency =
        |name: &'static str, label: &'static str, errors: &[(&'static str, &'static str)]| {
            DependencyCheck {
                name: name.into(),
                label: label.into(),
                errors: errors
                    .iter()
                    .map(|(code, text)| ((*code).into(), (*text).into()))
                    .collect(),
            }
        };
    if let Some(spec) = monitor.http.as_mut() {
        spec.service = Some("Blossom".into());
        spec.timeout_ms = Some(10_000);
        spec.liveness = Some(LivenessFallback {
            path: "/health".into(),
            expected_body: "OK".into(),
            timeout_ms: 1_000,
        });
        spec.dependencies = vec![
            dependency("db", "database", &[]),
            dependency(
                "storage",
                "R2 storage unavailable",
                &[
                    ("timeout", "R2 storage timed out"),
                    ("access_denied", "R2 storage access denied"),
                    ("network", "R2 storage network error"),
                ],
            ),
            dependency(
                "policy",
                "upload policy unavailable",
                &[("timeout", "upload policy timed out")],
            ),
            dependency("pending_commits", "pending commit backlog", &[]),
            dependency("dead_letter_commits", "dead-letter commit backlog", &[]),
        ];
    }
    monitor
}

pub fn project_by_id(id: &str) -> Option<ProjectDefinition> {
    projects().into_iter().find(|project| project.id == id)
}

pub fn monitor_by_id(id: &str) -> Option<MonitorDefinition> {
    monitors().into_iter().find(|monitor| monitor.id == id)
}

pub fn enabled_monitors(get: impl Fn(&str) -> String) -> Vec<MonitorDefinition> {
    monitors()
        .into_iter()
        .filter(|monitor| get(monitor.enable_var.as_ref()) == "true")
        .collect()
}

/// How many NIP-17 recipients one project may name. Marmot stays one account.
pub const NIP17_RECIPIENT_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientListError {
    Missing,
    Invalid,
    Limit,
}

/// Raw recipient strings for one project, in listed order.
///
/// A string value is one recipient. An array is a NIP-17 list. Callers
/// normalize `npub` and hex and drop duplicates. An empty map still uses
/// `admin`. Invalid JSON does not fall through to `admin`.
pub fn project_recipient_values(
    raw_map: &str,
    admin: &str,
    project_id: &str,
) -> Result<Vec<String>, RecipientListError> {
    let raw = raw_map.trim();
    if raw.is_empty() || raw == "{}" {
        let admin = admin.trim();
        return if admin.is_empty() {
            Err(RecipientListError::Missing)
        } else {
            Ok(vec![admin.to_string()])
        };
    }
    let parsed: Value = serde_json::from_str(raw).map_err(|_| RecipientListError::Invalid)?;
    let Some(value) = parsed.get(project_id) else {
        return Err(RecipientListError::Missing);
    };
    match value {
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                Err(RecipientListError::Missing)
            } else {
                Ok(vec![text.to_string()])
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(RecipientListError::Missing);
            }
            if items.len() > NIP17_RECIPIENT_LIMIT {
                return Err(RecipientListError::Limit);
            }
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(RecipientListError::Invalid);
                };
                let text = text.trim();
                if text.is_empty() {
                    return Err(RecipientListError::Invalid);
                }
                values.push(text.to_string());
            }
            Ok(values)
        }
        _ => Err(RecipientListError::Invalid),
    }
}

pub fn project_recipient(raw_map: &str, admin: &str, project_id: &str) -> Option<String> {
    let raw = raw_map.trim();
    if !raw.is_empty() && raw != "{}" {
        let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
        let value = parsed.get(project_id)?.as_str()?.trim();
        if value.is_empty() {
            return None;
        }
        return Some(value.to_string());
    }
    let admin = admin.trim();
    if admin.is_empty() {
        None
    } else {
        Some(admin.to_string())
    }
}

pub fn telegram_chat(raw: &str, project_id: &str) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
    let value = parsed.get(project_id)?.as_str()?;
    if value.chars().all(|ch| ch.is_ascii_digit() || ch == '-')
        && value.chars().any(|ch| ch.is_ascii_digit())
    {
        Some(value.to_string())
    } else {
        None
    }
}

pub fn known_project(id: &str) -> bool {
    project_by_id(id).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cycle_budget_grows_only_for_enabled_checks_that_need_it() {
        let none = |_: &str| String::new();
        assert_eq!(extra_probe_budget_ms(&none, 5_000), 0);

        let plain = |key: &str| String::from(if key == "ENABLE_SFS_WEB" { "true" } else { "" });
        assert_eq!(extra_probe_budget_ms(&plain, 5_000), 0);

        // Ten seconds of readiness plus one of liveness, less the five the
        // cycle already allows.
        let blossom = |key: &str| {
            String::from(if key == "ENABLE_SFS_BLOSSOM" {
                "true"
            } else {
                ""
            })
        };
        assert_eq!(extra_probe_budget_ms(&blossom, 5_000), 6_000);
        assert_eq!(extra_probe_budget_ms(&blossom, 12_000), 0);
    }
}
