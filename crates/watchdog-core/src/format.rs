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
    /// An acknowledgement link. Omitted when the incident is closing.
    pub ack_url: Option<&'a str>,
}

pub fn format_unix_ms(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_else(|| "invalid-time".to_string())
}

pub fn format_minute(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "time unavailable".into())
}

pub fn alert_context(project: &str, ms: i64) -> String {
    format!("{project} · {}", format_minute(ms))
}

pub fn format_elapsed(opened_at: i64, now: i64) -> String {
    let minutes = now.saturating_sub(opened_at) / 60_000;
    match minutes {
        ..=0 => "less than a minute".into(),
        1 => "1 minute".into(),
        2..60 => format!("{minutes} minutes"),
        _ => format!("{}h {}m", minutes / 60, minutes % 60),
    }
}

fn incident_label(event: NoticeEvent, kind: IncidentKind, severity: Severity) -> &'static str {
    match (event, kind) {
        (NoticeEvent::Close, IncidentKind::Inconclusive) => "ℹ️ Monitoring resumed",
        (NoticeEvent::Close, _) => "✅ Recovered",
        (NoticeEvent::Escalate, _) => "🔴 Escalated to critical",
        (NoticeEvent::Remind, _) => "🔴 Still failing",
        (NoticeEvent::Unacknowledged, _) => "🔴 Not acknowledged",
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
        (_, CheckKind::Http) => "Check that the endpoint answers and what it returns.",
        (_, CheckKind::Tcp) => "Check that the service is running and its port is reachable.",
        (_, CheckKind::Dns) => "Check the DNS records for the name.",
        (_, CheckKind::TlsExpiry) => "Check the certificate and its renewal.",
        (_, CheckKind::AlbyHub) => "Check Alby Hub status and its node connection.",
        (_, CheckKind::Btcpay) => "Check BTCPay Server health and node synchronization.",
        (_, CheckKind::PrimalWs) => {
            "Check the public Primal cache socket and the stored note it returns."
        }
        (_, CheckKind::NostrRelay) => {
            "Check the relay information document and that a read-only subscription reaches EOSE."
        }
        (_, CheckKind::Blossom) => "Check that the blob is reachable and its SHA-256 matches.",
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
        let age = format_elapsed(input.opened_at, input.occurred_at);
        lines.push(if input.event == NoticeEvent::Close {
            format!("Incident was open for {age}.")
        } else {
            format!("Incident open for {age}.")
        });
    }
    if let Some(version) = safe_version(input.observed_version) {
        lines.push(format!("Observed version {version}."));
    }
    if input.event != NoticeEvent::Close {
        lines.push(String::new());
        lines.push(first_check(input.kind, input.check_kind).into());
    }
    if let Some(url) = input.runbook_url {
        lines.push(format!("Runbook · {url}"));
    }
    if input.event != NoticeEvent::Close {
        if let Some(url) = input.ack_url.and_then(crate::ack_link::display_url) {
            lines.push(format!("Acknowledge · {url}"));
        }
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
    if let Some(headline) = preserved_headline(first) {
        let reference = incident_id.map_or_else(
            || format!("Alert · {alert_id}"),
            |id| format!("Incident · {id}"),
        );
        return format!("{headline}\n{project}\n{reference}");
    }
    let label = match (class, incident_id) {
        (AlertClass::Recovery, _) if first == format!("✅ Recovered · {display}") => {
            "✅ Recovered"
        }
        (AlertClass::Recovery, _) if first == format!("ℹ️ Monitoring resumed · {display}") => {
            "ℹ️ Monitoring resumed"
        }
        (AlertClass::Recovery, _) => "ℹ️ Incident closed",
        (AlertClass::Escalation, _) => "🔴 Escalated to critical",
        (AlertClass::Unacknowledged, _) => "🔴 Not acknowledged",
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

pub struct NoticeMessage<'a> {
    pub label: &'a str,
    pub subject: &'a str,
    pub project: &'a str,
    pub occurred_at: i64,
    pub reason: &'a str,
    pub facts: &'a [String],
    pub action: Option<&'a str>,
    pub link_label: Option<&'a str>,
    pub link: Option<&'a str>,
    pub alert_id: &'a str,
}

pub fn format_notice(input: &NoticeMessage<'_>) -> String {
    let mut lines = vec![
        format!("{} · {}", input.label, input.subject),
        alert_context(input.project, input.occurred_at),
        sanitize_text(input.reason, 300),
    ];
    for fact in input.facts {
        let clean = sanitize_text(fact, 180);
        if !clean.is_empty() {
            lines.push(clean);
        }
    }
    if let Some(action) = input.action.filter(|action| !action.is_empty()) {
        lines.push(String::new());
        lines.push((*action).to_string());
    }
    if let Some(link) = labeled_link(input.link_label, input.link) {
        lines.push(link);
    }
    lines.push(format!("Alert · {}", input.alert_id));
    lines.join("\n")
}

pub fn format_compact_notice(label: &str, subject: &str, project: &str, alert_id: &str) -> String {
    format!("{label} · {subject}\n{project}\nAlert · {alert_id}")
}

pub fn format_version_message(
    project_name: &str,
    display_name: &str,
    installed: &str,
    latest: &str,
    url: &str,
    occurred_at: i64,
    alert_id: &str,
) -> String {
    let installed = safe_version(Some(installed)).unwrap_or_else(|| "unknown".into());
    let latest = safe_version(Some(latest)).unwrap_or_else(|| "unknown".into());
    format_notice(&NoticeMessage {
        label: "ℹ️ Update available",
        subject: display_name,
        project: project_name,
        occurred_at,
        reason: &format!("{installed} → {latest}"),
        facts: &[],
        action: Some("Review the release notes."),
        link_label: Some("Release"),
        link: Some(url),
        alert_id,
    })
}

pub fn security_label(status: SecurityStatus, reminder: bool) -> &'static str {
    match status {
        SecurityStatus::Affected if reminder => "🔴 Version still affected",
        SecurityStatus::Affected => "🔴 Installed version affected",
        SecurityStatus::VersionUnavailable => "⚠️ Installed version unknown",
        _ => "⚠️ Version needs review",
    }
}

/// The facts in a version or advisory notification.
#[derive(Clone, Copy, Debug)]
pub struct SecurityMessage<'a> {
    pub project_name: &'a str,
    pub display_name: &'a str,
    pub status: SecurityStatus,
    pub installed: Option<&'a str>,
    pub summary: &'a str,
    pub url: Option<&'a str>,
    pub occurred_at: i64,
    pub reminder: bool,
    pub alert_id: &'a str,
}

pub fn format_security_message(message: &SecurityMessage<'_>) -> String {
    let SecurityMessage {
        project_name,
        display_name,
        status,
        installed,
        summary,
        url,
        occurred_at,
        reminder,
        alert_id,
    } = *message;
    let action = match status {
        SecurityStatus::Affected => "Review the mitigation in the advisory.",
        SecurityStatus::VersionUnavailable => {
            "Confirm the installed version and compare it with the advisory."
        }
        _ => "Compare the installed version with the published advisory.",
    };
    let mut facts = Vec::new();
    if let Some(version) = safe_version(installed) {
        facts.push(format!("Installed version {version}."));
    }
    format_notice(&NoticeMessage {
        label: security_label(status, reminder),
        subject: display_name,
        project: project_name,
        occurred_at,
        reason: summary,
        facts: &facts,
        action: Some(action),
        link_label: url.map(|_| "Advisory"),
        link: url,
        alert_id,
    })
}

pub fn format_integrity_message(
    project_name: &str,
    display_name: &str,
    failed_checks: i64,
    error_code: &str,
    occurred_at: i64,
    alert_id: &str,
) -> String {
    let count = failed_checks.max(0);
    let checks = if count == 1 {
        "1 check failed".to_string()
    } else {
        format!("{count} checks failed")
    };
    format_notice(&NoticeMessage {
        label: "⚠️ Advisory checks failing",
        subject: display_name,
        project: project_name,
        occurred_at,
        reason: &format!("{checks} ({error_code}). Cached advisories were kept."),
        facts: &[],
        action: Some("Check the upstream feed."),
        link_label: None,
        link: None,
        alert_id,
    })
}

pub fn format_test_message(project_name: &str, occurred_at: i64, alert_id: &str) -> String {
    format_notice(&NoticeMessage {
        label: "🧪 Delivery test",
        subject: project_name,
        project: project_name,
        occurred_at,
        reason: "Relay acceptance alone cannot verify phone delivery.",
        facts: &[],
        action: Some("Confirm that this message appeared on your device."),
        link_label: None,
        link: None,
        alert_id,
    })
}

pub fn capacity_reading(name: &str, used: u64, limit: u64) -> String {
    let (label, plural) = match name {
        "sealedSnapshotBytes" => ("Sealed snapshot", false),
        "plainSnapshotBytes" => ("Plain snapshot", false),
        "activeJournal" => ("Active journal", false),
        "unresolvedJournal" => ("Unresolved journal", false),
        "messagesPerGroup" => ("Messages per group", true),
        "mlsEntries" => ("MLS entries", true),
        "snapshotsPerGroup" => ("Snapshots per group", true),
        "checkpointsPerGroup" => ("Checkpoints per group", true),
        "historyRecordsPerBucket" => ("History records per bucket", true),
        "groups" => ("Groups", true),
        _ => ("Storage", false),
    };
    let percent = if limit == 0 {
        0.0
    } else {
        used as f64 * 100.0 / limit as f64
    };
    let verb = if plural { "are" } else { "is" };
    format!("{label} {verb} {percent:.1}% full ({used} of {limit}).")
}

fn labeled_link(label: Option<&str>, url: Option<&str>) -> Option<String> {
    let label = label?;
    let url = url?.trim();
    if url.starts_with("https://") && !url.chars().any(char::is_whitespace) && url.len() <= 300 {
        Some(format!("{label} · {url}"))
    } else {
        None
    }
}

fn preserved_headline(first: &str) -> Option<&str> {
    const PREFIXES: &[&str] = &[
        "🔴 Escalated to critical",
        "🔴 Not acknowledged",
        "🔴 Installed version affected",
        "🔴 Version still affected",
        "🔴 Delivery degraded",
        "🔴 Delivery failing",
        "⚠️ Delivery degraded",
        "🔴 Critical outage",
        "🔴 Still failing",
        "🔴 Storage critical",
        "🔴 Critical",
        "⚠️ Checks inconclusive",
        "⚠️ Monitor misconfigured",
        "⚠️ Advisory checks failing",
        "⚠️ Installed version unknown",
        "⚠️ Version needs review",
        "⚠️ Capacity warning",
        "⚠️ Storage warning",
        "⚠️ Check alert delivery",
        "⚠️ Degraded",
        "⚠️ Outage",
        "⚠️ Alert",
        "✅ Recovered",
        "ℹ️ Monitoring resumed",
        "ℹ️ Update available",
        "ℹ️ Incident closed",
        "🧪 Delivery test",
    ];
    PREFIXES.iter().find_map(|prefix| {
        let rest = first.strip_prefix(prefix)?;
        if rest.starts_with(" · ") && rest.len() > " · ".len() {
            Some(first)
        } else {
            None
        }
    })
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
            ack_url: None,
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
        assert_eq!(
            format_telegram_fallback(
                "SmartFlowSocial",
                "BTCPay Server",
                AlertClass::Security,
                Severity::Critical,
                None,
                "alt_failed",
                "🔴 Version still affected · BTCPay Server\nprivate evidence"
            ),
            "🔴 Version still affected · BTCPay Server\nSmartFlowSocial\nAlert · alt_failed"
        );
        assert_eq!(
            format_telegram_fallback(
                "SmartFlowSocial",
                "Marmot",
                AlertClass::TransportHealth,
                Severity::Critical,
                None,
                "alt_failed",
                "🔴 Delivery degraded · Marmot\nprivate evidence"
            ),
            "🔴 Delivery degraded · Marmot\nSmartFlowSocial\nAlert · alt_failed"
        );
        assert_eq!(
            format_telegram_fallback(
                "Project",
                "Service",
                AlertClass::Test,
                Severity::Info,
                None,
                "alt_old",
                "🧪 Delivery test\nConfirm that this message appeared."
            ),
            "🧪 Delivery test · Service\nProject\nAlert · alt_old"
        );
    }

    #[test]
    fn every_notice_uses_the_incident_frame() {
        let at = 1_796_567_520_000;
        assert_eq!(
            format_version_message(
                "SmartFlowSocial",
                "Alby Hub",
                "v1.24.9",
                "v1.25.0",
                "https://github.com/getAlby/hub/releases/tag/v1.25.0",
                at,
                "alt_update"
            ),
            [
                "ℹ️ Update available · Alby Hub",
                "SmartFlowSocial · 2026-12-06 14:32 UTC",
                "v1.24.9 → v1.25.0",
                "",
                "Review the release notes.",
                "Release · https://github.com/getAlby/hub/releases/tag/v1.25.0",
                "Alert · alt_update",
            ]
            .join("\n")
        );
        assert_eq!(
            format_compact_notice(
                "ℹ️ Update available",
                "Alby Hub",
                "SmartFlowSocial",
                "alt_update"
            ),
            "ℹ️ Update available · Alby Hub\nSmartFlowSocial\nAlert · alt_update"
        );
        assert_eq!(
            format_security_message(&SecurityMessage {
                project_name: "SmartFlowSocial",
                display_name: "BTCPay Server",
                status: SecurityStatus::Affected,
                installed: Some("2.4.1"),
                summary:
                    "Installed version 2.4.1 matches a confirmed affected range for btcpay-2026-11.",
                url: Some(
                    "https://github.com/btcpayserver/btcpayserver/security/advisories/example"
                ),
                occurred_at: at,
                reminder: false,
                alert_id: "alt_security",
            }),
            [
                "🔴 Installed version affected · BTCPay Server",
                "SmartFlowSocial · 2026-12-06 14:32 UTC",
                "Installed version 2.4.1 matches a confirmed affected range for btcpay-2026-11.",
                "Installed version 2.4.1.",
                "",
                "Review the mitigation in the advisory.",
                "Advisory · https://github.com/btcpayserver/btcpayserver/security/advisories/example",
                "Alert · alt_security",
            ]
            .join("\n")
        );
        assert_eq!(
            format_integrity_message(
                "SmartFlowSocial",
                "Alby Hub",
                3,
                "rate_limited",
                at,
                "alt_integrity"
            ),
            [
                "⚠️ Advisory checks failing · Alby Hub",
                "SmartFlowSocial · 2026-12-06 14:32 UTC",
                "3 checks failed (rate_limited). Cached advisories were kept.",
                "",
                "Check the upstream feed.",
                "Alert · alt_integrity",
            ]
            .join("\n")
        );
        assert_eq!(
            format_test_message("SmartFlowSocial", at, "alt_test"),
            [
                "🧪 Delivery test · SmartFlowSocial",
                "SmartFlowSocial · 2026-12-06 14:32 UTC",
                "Relay acceptance alone cannot verify phone delivery.",
                "",
                "Confirm that this message appeared on your device.",
                "Alert · alt_test",
            ]
            .join("\n")
        );
        assert_eq!(
            capacity_reading("sealedSnapshotBytes", 80, 100),
            "Sealed snapshot is 80.0% full (80 of 100)."
        );
        assert_eq!(
            capacity_reading("mlsEntries", 8, 10),
            "MLS entries are 80.0% full (8 of 10)."
        );
        let transport = format_notice(&NoticeMessage {
            label: "🔴 Delivery failing",
            subject: "Marmot",
            project: "SmartFlowSocial",
            occurred_at: at,
            reason: "3 consecutive unsuccessful or uncertain deliveries.",
            facts: &[
                "Last confirmed delivery was 2026-12-06 13:32 UTC.".into(),
                "Sent via Telegram.".into(),
            ],
            action: Some("Check transport diagnostics for this project."),
            link_label: None,
            link: None,
            alert_id: "alt_transport",
        });
        assert_eq!(
            transport,
            [
                "🔴 Delivery failing · Marmot",
                "SmartFlowSocial · 2026-12-06 14:32 UTC",
                "3 consecutive unsuccessful or uncertain deliveries.",
                "Last confirmed delivery was 2026-12-06 13:32 UTC.",
                "Sent via Telegram.",
                "",
                "Check transport diagnostics for this project.",
                "Alert · alt_transport",
            ]
            .join("\n")
        );
        assert!(format_version_message(
            "SmartFlowSocial",
            "Alby Hub",
            "v1",
            "v2",
            "http://example.invalid/release",
            at,
            "alt_update"
        )
        .contains("Review the release notes.\nAlert · alt_update"));
    }
}
