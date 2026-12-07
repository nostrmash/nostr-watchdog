use chrono::{DateTime, SecondsFormat, Utc};

use crate::domain::{AlertClass, CheckKind, IncidentKind, Notice, NoticeEvent, Severity};
use crate::redact::{safe_version, sanitize_text};
use crate::security_feed::SecurityStatus;

pub struct IncidentMessage<'a> {
    pub project_name: &'a str,
    pub display_name: &'a str,
    pub check_kind: CheckKind,
    pub severity: Severity,
    pub kind: IncidentKind,
    pub event: NoticeEvent,
    pub incident_id: &'a str,
    pub occurred_at: i64,
    pub opened_at: i64,
    pub healthy_checks: i64,
    pub reason: &'a str,
    pub observed_version: Option<&'a str>,
    pub runbook_url: Option<&'a str>,
}

pub fn format_unix_ms(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_else(|| "invalid-time".to_string())
}

pub fn alert_context(project: &str, ms: i64) -> String {
    let time = DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "time unavailable".into());
    format!("{project} · {time}")
}

fn incident_label(event: NoticeEvent, kind: IncidentKind, severity: Severity) -> &'static str {
    match (event, kind) {
        (NoticeEvent::Close, IncidentKind::Inconclusive) => "ℹ️ Monitoring resumed",
        (NoticeEvent::Close, _) => "✅ Recovered",
        (NoticeEvent::Escalate, _) => "🔴 Escalated to critical",
        (NoticeEvent::Remind, _) => "🔴 Still failing",
        (NoticeEvent::Open, IncidentKind::Inconclusive) => "⚠️ Checks inconclusive",
        (NoticeEvent::Open, IncidentKind::Misconfigured) => "⚠️ Monitor misconfigured",
        (NoticeEvent::Open, IncidentKind::Degraded) => "⚠️ Degraded",
        (NoticeEvent::Open, IncidentKind::Outage) if severity == Severity::Critical => {
            "🔴 Critical outage"
        }
        (NoticeEvent::Open, IncidentKind::Outage) => "⚠️ Outage",
    }
}

fn first_check(kind: IncidentKind, probe: CheckKind) -> &'static str {
    match (kind, probe) {
        (IncidentKind::Misconfigured, _) => "Check the monitor configuration and credentials.",
        (IncidentKind::Inconclusive, _) => "Check whether the watchdog can reach the probe target.",
        (_, CheckKind::SignedHeartbeat) => "Check the worker loop and its last heartbeat.",
        (_, CheckKind::HttpJson) => "Check the readiness endpoint and the dependencies it reports.",
        (_, CheckKind::AlbyHub) => "Check Alby Hub status and its node connection.",
        (_, CheckKind::Btcpay) => "Check BTCPay Server health and node synchronization.",
    }
}

fn incident_age(opened_at: i64, now: i64) -> String {
    let minutes = now.saturating_sub(opened_at) / 60_000;
    match minutes {
        ..=0 => "less than a minute".into(),
        1 => "1 minute".into(),
        2..60 => format!("{minutes} minutes"),
        _ => format!("{}h {}m", minutes / 60, minutes % 60),
    }
}

pub fn format_incident_message(input: IncidentMessage<'_>) -> String {
    let label = incident_label(input.event, input.kind, input.severity);
    let mut lines = vec![
        format!("{label} · {}", input.display_name),
        alert_context(input.project_name, input.occurred_at),
        sanitize_text(input.reason, 180),
    ];
    if input.event == NoticeEvent::Close && input.kind != IncidentKind::Inconclusive {
        lines.push(match input.healthy_checks {
            1 => "1 healthy check.".into(),
            n => format!("{n} consecutive healthy checks."),
        });
    }
    if input.event != NoticeEvent::Open && input.opened_at <= input.occurred_at {
        let age = incident_age(input.opened_at, input.occurred_at);
        lines.push(if input.event == NoticeEvent::Close {
            format!("Incident was open for {age}.")
        } else {
            format!("Incident open for {age}.")
        });
    }
    if let Some(version) = safe_version(input.observed_version) {
        lines.push(format!("Observed version {version}"));
    }
    if input.event != NoticeEvent::Close {
        lines.push(String::new());
        lines.push(first_check(input.kind, input.check_kind).into());
    }
    if let Some(url) = input.runbook_url {
        lines.push(format!("Runbook · {url}"));
    }
    lines.push(format!("Incident · {}", input.incident_id));
    lines.join("\n")
}

pub fn format_telegram_incident(project: &str, display: &str, notice: &Notice) -> String {
    let label = incident_label(notice.event, notice.kind, notice.severity);
    format!(
        "{label} · {display}\n{project}\nIncident · {}",
        notice.incident_id
    )
}

/// Only a known headline, project, and reference may cross into the compact channel.
/// Rows queued by an older formatter still have a trustworthy class and severity.
pub fn format_telegram_fallback(
    project: &str,
    display: &str,
    class: AlertClass,
    severity: Severity,
    incident_id: Option<&str>,
    alert_id: &str,
    full: &str,
) -> String {
    let first = full.lines().next().unwrap_or_default();
    let label = match (class, incident_id) {
        (AlertClass::Recovery, _) if first == format!("✅ Recovered · {display}") => {
            "✅ Recovered"
        }
        (AlertClass::Recovery, _) if first == format!("ℹ️ Monitoring resumed · {display}") => {
            "ℹ️ Monitoring resumed"
        }
        (AlertClass::Recovery, _) => "ℹ️ Incident closed",
        (AlertClass::Escalation, _) => "🔴 Escalated to critical",
        (AlertClass::Reminder, Some(_)) => "🔴 Still failing",
        (AlertClass::Reminder, None) => "🔴 Version still affected",
        (AlertClass::Security, _) if severity == Severity::Critical => {
            "🔴 Installed version affected"
        }
        (AlertClass::Security, _) => "⚠️ Version needs review",
        (AlertClass::Update, _) => "ℹ️ Update available",
        (AlertClass::Integrity, _) => "⚠️ Advisory checks failing",
        (AlertClass::Test, _) => "🧪 Delivery test",
        (AlertClass::TransportHealth, _) => "⚠️ Check alert delivery",
        (AlertClass::Outage, _) => [
            IncidentKind::Outage,
            IncidentKind::Degraded,
            IncidentKind::Misconfigured,
            IncidentKind::Inconclusive,
        ]
        .into_iter()
        .map(|kind| incident_label(NoticeEvent::Open, kind, severity))
        .find(|label| first == format!("{label} · {display}"))
        .unwrap_or(if severity == Severity::Critical {
            "🔴 Critical alert"
        } else {
            "⚠️ Alert"
        }),
    };
    let reference = incident_id.map_or_else(
        || format!("Alert · {alert_id}"),
        |id| format!("Incident · {id}"),
    );
    format!("{label} · {display}\n{project}\n{reference}")
}

pub fn format_version_message(
    project_name: &str,
    display_name: &str,
    installed: &str,
    latest: &str,
    url: &str,
    occurred_at: i64,
) -> String {
    format!("ℹ️ Update available · {display_name}\n{}\n{installed} → {latest}\nReview the release notes · {url}", alert_context(project_name, occurred_at))
}

pub fn format_security_message(
    project_name: &str,
    display_name: &str,
    status: SecurityStatus,
    installed: Option<&str>,
    summary: &str,
    url: Option<&str>,
    occurred_at: i64,
    reminder: bool,
) -> String {
    let (label, action) = match status {
        SecurityStatus::Affected if reminder => (
            "🔴 Version still affected",
            "Review the mitigation in the advisory.",
        ),
        SecurityStatus::Affected => (
            "🔴 Installed version affected",
            "Review the mitigation in the advisory.",
        ),
        SecurityStatus::VersionUnavailable => (
            "⚠️ Installed version unknown",
            "Confirm the installed version and compare it with the advisory.",
        ),
        _ => (
            "⚠️ Version needs review",
            "Compare the installed version with the published advisory.",
        ),
    };
    let mut lines = vec![
        format!("{label} · {display_name}"),
        alert_context(project_name, occurred_at),
        sanitize_text(summary, 300),
    ];
    if let Some(version) = safe_version(installed) {
        lines.push(format!("Installed version {version}"));
    }
    lines.push(action.into());
    if let Some(url) = url {
        lines.push(url.into());
    }
    lines.join("\n")
}

pub fn format_test_message(project_name: &str, occurred_at: i64) -> String {
    format!("🧪 Delivery test\n{}\nConfirm that this message appeared on your device. Relay acceptance alone cannot verify phone delivery.", alert_context(project_name, occurred_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn operator_copy_matches_the_shared_mobile_examples() {
        let examples: BTreeMap<String, Vec<String>> =
            serde_json::from_str(include_str!("../../../tests/fixtures/alert-messages.json"))
                .unwrap();
        let opened_at = 1_796_567_520_000;
        let message = || IncidentMessage {
            project_name: "SmartFlowSocial",
            display_name: "Blossom gateway readiness",
            check_kind: CheckKind::HttpJson,
            event: NoticeEvent::Open,
            severity: Severity::Critical,
            kind: IncidentKind::Outage,
            incident_id: "inc_fixture",
            opened_at,
            occurred_at: opened_at,
            healthy_checks: 0,
            reason: "Blossom readiness returned HTTP 503 (R2 storage timed out).",
            observed_version: None,
            runbook_url: Some("https://runbooks.example/smartflowsocial/blossom"),
        };
        let open = format_incident_message(message());
        assert_eq!(open, examples["outage"].join("\n"));
        let close = format_incident_message(IncidentMessage {
            event: NoticeEvent::Close,
            healthy_checks: 2,
            occurred_at: opened_at + 720_000,
            reason: "Readiness check passed.",
            ..message()
        });
        assert_eq!(close, examples["recovery"].join("\n"));
        assert_eq!(
            format_telegram_fallback(
                message().project_name,
                message().display_name,
                AlertClass::Outage,
                Severity::Critical,
                Some("inc_fixture"),
                "alt_fixture",
                &open
            ),
            examples["telegram"].join("\n")
        );
        let resumed = format_incident_message(IncidentMessage {
            event: NoticeEvent::Close,
            kind: IncidentKind::Inconclusive,
            reason: "Monitoring produced a conclusive sample. HTTP 503.",
            ..message()
        });
        assert!(resumed.starts_with("ℹ️ Monitoring resumed · Blossom gateway readiness\n"));
        assert!(!resumed.contains("healthy checks"));
        assert!(resumed.contains("HTTP 503"));
    }

    #[test]
    fn compact_fallback_handles_old_rows_and_advisory_reminders() {
        assert_eq!(
            format_telegram_fallback(
                "Project",
                "Service",
                AlertClass::Recovery,
                Severity::Critical,
                Some("inc_old"),
                "alt_old",
                "[Project] CRITICAL recovery\nprivate evidence"
            ),
            "ℹ️ Incident closed · Service\nProject\nIncident · inc_old"
        );
        assert_eq!(
            format_telegram_fallback(
                "Project",
                "Service",
                AlertClass::Reminder,
                Severity::Critical,
                None,
                "alt_old",
                "private evidence"
            ),
            "🔴 Version still affected · Service\nProject\nAlert · alt_old"
        );
    }
}
