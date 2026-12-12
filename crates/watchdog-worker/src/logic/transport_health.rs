//! How one project's transports are judged from stored evidence. Nothing here
//! reads or writes: the Worker gathers the evidence and stores the result.

use serde_json::{json, Map, Value};
use watchdog_core::catalog::telegram_chat;
use watchdog_core::format::{
    capacity_reading, format_elapsed, format_minute, format_notice, NoticeMessage,
};
use watchdog_core::settings::{
    bound_route_suffix, route_for, telegram_route_fingerprint, Settings,
};
use watchdog_core::transport_health::{
    Capacity, CapacityLevel, Episode, Health, Notice, Observation,
};
use watchdog_core::{Destination, ProjectDefinition, Severity};

/// The transports whose health is sampled. The webhook is not one of them:
/// its failures show in the outbox and in `/v1/status`.
const CHANNELS: [Destination; 3] = [
    Destination::Nostr,
    Destination::Marmot,
    Destination::Telegram,
];
const CAPACITY_TYPES: &[&str] = &[
    "sealedSnapshotBytes",
    "plainSnapshotBytes",
    "activeJournal",
    "unresolvedJournal",
    "messagesPerGroup",
    "mlsEntries",
    "snapshotsPerGroup",
    "checkpointsPerGroup",
    "historyRecordsPerBucket",
    "groups",
];
const CACHE_PREFIX: &str = "transport-health/v1/";

pub(crate) struct Subject {
    pub(crate) destination: Destination,
    pub(crate) enabled: bool,
    pub(crate) configuration_valid: bool,
}

pub(crate) fn subjects(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project: &str,
    valid_nostr_identity: bool,
) -> Vec<Subject> {
    let token = !get("TELEGRAM_BOT_TOKEN").is_empty();
    let chat_config = get("TELEGRAM_CHAT_IDS");
    let chat = telegram_chat(&chat_config, project).is_some();
    let chat_declared = serde_json::from_str::<Value>(&chat_config)
        .is_ok_and(|config| config.get(project).is_some());
    let override_key = format!(
        "NOTIFY_{}_TELEGRAM",
        project.to_ascii_uppercase().replace('-', "_")
    );
    let telegram_intended = chat_declared || !get(&override_key).is_empty();
    CHANNELS
        .iter()
        .map(|&destination| {
            let configured_route = [Severity::Info, Severity::Warning, Severity::Critical]
                .into_iter()
                .any(|severity| allows(settings, get, project, destination, severity));
            Subject {
                destination,
                enabled: configured_route
                    && (destination != Destination::Telegram || telegram_intended),
                configuration_valid: match destination {
                    Destination::Telegram => token && chat,
                    _ => valid_nostr_identity,
                },
            }
        })
        .collect()
}

fn allows(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project: &str,
    destination: Destination,
    severity: Severity,
) -> bool {
    let route = route_for(settings, get, project, severity);
    match destination {
        Destination::Nostr => route.nip17 && !settings.emergency_disable_nip17,
        Destination::Marmot => route.marmot && !settings.emergency_disable_marmot,
        Destination::Telegram => route.telegram && !settings.emergency_disable_telegram,
        Destination::Webhook => route.webhook && !settings.emergency_disable_webhook,
        Destination::Email => route.email && !settings.emergency_disable_email,
        Destination::SecondaryWebhook => !settings.emergency_disable_webhook,
    }
}

fn setting(get: &impl Fn(&str) -> String, name: &str, default: i64, min: i64, max: i64) -> i64 {
    get(name).parse::<i64>().unwrap_or(default).clamp(min, max)
}

pub(crate) fn cache_key(project: &str) -> String {
    format!("{CACHE_PREFIX}{project}")
}

/// The stored view of one project, marked current or stale. A project that
/// was never sampled is unverified.
pub(crate) fn view_at(mut view: Value, project: &str, now: i64) -> Value {
    if view.is_null() {
        return json!({"projectId": project, "sampleStatus": "unverified"});
    }
    let sampled = view["observedAt"].as_i64().unwrap_or_default();
    view["sampleStatus"] = json!(if now.saturating_sub(sampled) > 180_000 {
        "stale"
    } else {
        "current"
    });
    view
}

fn observed(health: Health, reason: &'static str) -> Observation {
    Observation { health, reason }
}

fn accepted(row: &Value, destination: Destination) -> bool {
    row["state"] == "relay_accepted"
        && (destination != Destination::Marmot
            || (row["message"] == "relay_accepted" && row["push"] == "relay_accepted"))
}

/// What the outbox and the Marmot authority show for one channel.
#[derive(Clone, Copy)]
struct ChannelEvidence {
    last_sync: Option<i64>,
    sync_max_age: i64,
    now: i64,
    /// Consecutive unsuccessful operations, newest first.
    failures: usize,
    threshold: usize,
    /// When the last delivery was confirmed.
    confirmed: Option<i64>,
    /// Age of the oldest pending operation.
    oldest_pending: Option<i64>,
    pending_after: i64,
}

fn classify_channel(
    subject: &Subject,
    authority: &Value,
    evidence: &ChannelEvidence,
) -> Observation {
    let ChannelEvidence {
        last_sync,
        sync_max_age,
        now,
        failures,
        threshold,
        confirmed,
        oldest_pending,
        pending_after,
    } = *evidence;
    if !subject.enabled {
        return observed(Health::Disabled, "route_disabled");
    }
    if !subject.configuration_valid {
        return observed(
            Health::ConfigurationError,
            "transport_identity_or_destination_missing",
        );
    }
    if subject.destination == Destination::Marmot {
        match authority["binding"].as_str() {
            Some("authenticated") => {}
            Some(
                "identity_mismatch" | "identity_invalid" | "configuration_invalid" | "unauthorized",
            ) => return observed(Health::ConfigurationError, "authority_configuration"),
            _ => return observed(Health::Unavailable, "authority_unavailable"),
        }
        if authority["storageIntegrity"] != true {
            return observed(Health::Unavailable, "storage_integrity_unverified");
        }
        if authority["conversationReady"] != true {
            return observed(Health::Degraded, "conversation_incomplete");
        }
        if authority["recipientTokenReady"] != true {
            return observed(Health::Degraded, "recipient_token_unavailable");
        }
        if last_sync.is_some_and(|last_sync| now.saturating_sub(last_sync) > sync_max_age) {
            return observed(Health::Degraded, "synchronization_stale");
        }
    }
    if failures >= threshold {
        return observed(Health::Degraded, "consecutive_unsuccessful_operations");
    }
    if oldest_pending.is_some_and(|age| age >= pending_after) {
        return observed(Health::Degraded, "reconciliation_backlog");
    }
    if confirmed.is_some()
        && failures == 0
        && (subject.destination != Destination::Marmot || last_sync.is_some())
    {
        observed(Health::Healthy, "authoritative_delivery")
    } else {
        observed(Health::Unverified, "delivery_unverified")
    }
}

fn notice_key(
    get: &impl Fn(&str) -> String,
    project: &str,
    destination: Destination,
    base: &str,
) -> Option<String> {
    match destination {
        Destination::Telegram => {
            let suffix = bound_route_suffix(
                "telegram",
                telegram_route_fingerprint(&get("TELEGRAM_CHAT_IDS"), project).as_deref(),
            )?;
            Some(format!("{base}:{suffix}"))
        }
        Destination::Nostr | Destination::Marmot => Some(base.to_string()),
        Destination::Email | Destination::Webhook | Destination::SecondaryWebhook => None,
    }
}

fn display(destination: Destination) -> &'static str {
    match destination {
        Destination::Nostr => "NIP-17",
        Destination::Marmot => "Marmot",
        Destination::Telegram => "Telegram",
        Destination::Webhook => "Webhook",
        Destination::Email => "Email",
        Destination::SecondaryWebhook => "Secondary webhook",
    }
}

fn fallback(
    channels: &Map<String, Value>,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project: &str,
    excluded: Option<Destination>,
    severity: Severity,
) -> Option<Destination> {
    CHANNELS.into_iter().find(|&destination| {
        Some(destination) != excluded
            && channels[destination.as_str()]["health"] == "healthy"
            && allows(settings, get, project, destination, severity)
    })
}

fn capacity_view(authority: &Value, enabled: bool, warning: u64, critical: u64) -> Value {
    let readings = &authority["storageCapacity"];
    let warnings: Vec<_> = CAPACITY_TYPES
        .iter()
        .filter_map(|&name| {
            let reading: Capacity = serde_json::from_value(readings[name].clone()).ok()?;
            let level = reading.level(warning, critical)?;
            Some(json!({
                "type": name, "used": reading.used, "limit": reading.limit,
                "percentage": reading.used as f64 * 100.0 / reading.limit as f64, "level": level,
            }))
        })
        .collect();
    let status = if !enabled {
        Health::Disabled
    } else if readings.is_null() {
        Health::Unverified
    } else if warnings.is_empty() {
        Health::Healthy
    } else {
        Health::Degraded
    };
    let mut readings = readings.clone();
    if let Some(fields) = readings.as_object_mut() {
        fields.remove("warnings");
    }
    json!({
        "health": status, "readings": readings, "warnings": warnings,
        "warningThresholdPercent": warning, "criticalThresholdPercent": critical,
    })
}

/// What the Worker read for one project before judging it.
#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    /// Recent outbox rows, pending counts and unsent notices.
    pub(crate) observations: &'a Value,
    /// What the previous sample stored: its view and its episodes.
    pub(crate) previous: &'a Value,
    /// The project's last successful Marmot synchronization.
    pub(crate) last_sync: Option<i64>,
    /// The Marmot authority's readiness answer, or null when Marmot is off.
    pub(crate) authority: &'a Value,
    pub(crate) now: i64,
}

/// The record to store for one sample and the notices to queue with it.
pub(crate) struct Assessment {
    pub(crate) payload: Value,
    pub(crate) notices: Vec<Value>,
}

/// How many consecutive unsuccessful operations make a transport degraded.
pub(crate) fn failure_threshold(get: &impl Fn(&str) -> String) -> i64 {
    setting(get, "TRANSPORT_HEALTH_FAILURE_THRESHOLD", 3, 1, 10)
}

/// Judges every transport and the Marmot storage capacity of one project.
/// `next_id` names each notice that is queued.
pub(crate) fn assess(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project: &ProjectDefinition,
    subjects: &[Subject],
    evidence: &Evidence<'_>,
    mut next_id: impl FnMut() -> String,
) -> Assessment {
    let Evidence {
        observations,
        previous,
        last_sync,
        authority,
        now,
    } = *evidence;
    let threshold = failure_threshold(get);
    let pending_after = settings.transport_health_pending_seconds * 1_000;
    let warning = setting(get, "MARMOT_CAPACITY_WARNING_PERCENT", 80, 50, 95) as u64;
    let critical = setting(
        get,
        "MARMOT_CAPACITY_CRITICAL_PERCENT",
        95,
        warning as i64 + 1,
        100,
    ) as u64;
    let mut channels = Map::new();
    for subject in subjects {
        let key = subject.destination.as_str();
        let rows: Vec<_> = observations["recent"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| row["destination"] == key)
            .collect();
        let prior = &previous["view"]["transports"][key];
        let evidence = |row_key: &str, prior_key: &str| {
            rows.first()
                .and_then(|row| row[row_key].as_i64())
                .into_iter()
                .chain(prior[prior_key].as_i64())
                .max()
        };
        let confirmed = evidence("lastConfirmed", "lastConfirmedAt");
        let oldest_pending = observations["pending"][key]["oldest"]
            .as_i64()
            .map(|start| now.saturating_sub(start).max(0));
        // Accepted outbox records expire before dead letters. Compare the
        // surviving rows with the cached receipt, including during quiet periods.
        let failures = rows
            .iter()
            .take_while(|row| {
                !accepted(row, subject.destination)
                    && confirmed.is_none_or(|last| {
                        row["observedAt"].as_i64().is_some_and(|time| time > last)
                    })
            })
            .count();
        let reading = classify_channel(
            subject,
            authority,
            &ChannelEvidence {
                last_sync,
                sync_max_age: settings.sync_interval_seconds * 3_000,
                now,
                failures,
                threshold: threshold as usize,
                confirmed,
                oldest_pending,
                pending_after,
            },
        );
        channels.insert(
            key.to_owned(),
            json!({
                "health": reading.health, "reason": reading.reason, "lastConfirmedAt": confirmed,
                "lastAcceptedMessageAt": evidence("lastMessage", "lastAcceptedMessageAt"),
                "lastAcceptedPushAt": evidence("lastPush", "lastAcceptedPushAt"),
                "consecutiveUnsuccessfulOperations": failures,
                "pendingCount": observations["pending"][key]["count"].as_i64().unwrap_or(0),
                "oldestPendingAgeMs": oldest_pending,
            }),
        );
    }
    channels.get_mut("marmot").expect("known transport")["authority"] = json!({
        "binding": authority["binding"], "lastSuccessfulSynchronizationAt": last_sync,
        "accountInitialized": authority["accountInitialized"], "conversationReady": authority["conversationReady"],
        "recipientTokenReady": authority["recipientTokenReady"], "storageIntegrity": authority["storageIntegrity"],
        "failure": authority["failure"],
    });
    let marmot_enabled = subjects
        .iter()
        .any(|subject| subject.destination == Destination::Marmot && subject.enabled);
    let mut capacity = capacity_view(authority, marmot_enabled, warning, critical);
    let mut episodes = Map::new();
    let mut notices = Vec::new();
    let pending_notices = observations["notices"].as_array();
    for (key, excluded) in [
        ("nostr", Some(Destination::Nostr)),
        ("marmot", Some(Destination::Marmot)),
        ("telegram", Some(Destination::Telegram)),
        ("capacity", Some(Destination::Marmot)),
    ] {
        let monitor = format!("transport-health-{key}");
        let reading = if key == "capacity" {
            &capacity
        } else {
            &channels[key]
        };
        let health: Health = serde_json::from_value(reading["health"].clone()).unwrap_or_default();
        let mut episode: Episode =
            serde_json::from_value(previous["episodes"][key].clone()).unwrap_or_default();
        let critical_capacity = reading["warnings"].as_array().is_some_and(|warnings| {
            warnings
                .iter()
                .any(|warning| warning["level"] == json!(CapacityLevel::Critical))
        });
        let notice = if key == "capacity" {
            episode.observe_capacity(health, critical_capacity, now, threshold as u32)
        } else {
            episode.observe(health, now, threshold as u32)
        };
        let severity =
            if key == "capacity" && !critical_capacity && notice != Some(Notice::Recovered) {
                Severity::Warning
            } else {
                Severity::Critical
            };
        let route = fallback(&channels, settings, get, &project.id, excluded, severity);
        if let (Some(notice), Some(destination)) = (notice, route) {
            if settings.enabled
                && settings.alerts_enabled
                && !pending_notices.is_some_and(|ids| ids.iter().any(|id| id == &monitor))
            {
                let phase = match notice {
                    Notice::Critical => "critical",
                    Notice::Recovered => "recovery",
                    Notice::Degraded => "open",
                };
                let label = match notice {
                    Notice::Degraded if key == "capacity" => "⚠️ Storage warning",
                    Notice::Degraded => "🔴 Delivery failing",
                    Notice::Critical => "🔴 Storage critical",
                    Notice::Recovered => "✅ Recovered",
                };
                let subject = if key == "capacity" {
                    "Marmot storage"
                } else {
                    display(excluded.unwrap())
                };
                let id = next_id();
                let text = transport_notice(&TransportNotice {
                    notice,
                    capacity_subject: key == "capacity",
                    label,
                    subject,
                    project: &project.display_name,
                    now,
                    alert_id: &id,
                    via: display(destination),
                    reading,
                    capacity: &capacity,
                    episode: &episode,
                });
                let base = format!(
                    "transport-health:{}:{key}:{}:{phase}",
                    project.id,
                    episode.started_at.unwrap_or(now)
                );
                if let Some(dedupe_key) = notice_key(get, &project.id, destination, &base) {
                    notices.push(json!({
                        "id": id,
                        "monitorId": monitor, "projectId": project.id,
                        "dedupeKey": dedupe_key,
                        "destination": destination.as_str(), "severity": severity.as_str(),
                        "text": text,
                    }));
                    episode.record_notice(notice);
                }
            }
        }
        let reading = if key == "capacity" {
            &mut capacity
        } else {
            channels.get_mut(key).expect("known transport")
        };
        reading["independentChannel"] = json!(route.map(display));
        reading["noIndependentHealthyChannel"] = json!(health.is_failure() && route.is_none());
        reading["incidentOpen"] = json!(
            episode.opened || (health.is_failure() && episode.failing_samples >= threshold as u32)
        );
        episodes.insert(key.to_owned(), json!(episode));
    }
    let payload = json!({
        "view": {"projectId": project.id, "observedAt": now, "transports": channels, "capacity": capacity},
        "episodes": episodes,
    });
    Assessment { payload, notices }
}

/// One transport-health notification before it is rendered.
#[derive(Clone, Copy)]
struct TransportNotice<'a> {
    notice: Notice,
    /// The subject is the project's paging capacity, not one transport.
    capacity_subject: bool,
    label: &'a str,
    subject: &'a str,
    project: &'a str,
    now: i64,
    alert_id: &'a str,
    /// The transport that carries this notification.
    via: &'a str,
    reading: &'a Value,
    capacity: &'a Value,
    episode: &'a Episode,
}

fn transport_notice(message: &TransportNotice<'_>) -> String {
    let TransportNotice {
        notice,
        capacity_subject,
        label,
        subject,
        project,
        now,
        alert_id,
        via,
        reading,
        capacity,
        episode,
    } = *message;
    let sent_via = format!("Sent via {via}.");
    let (reason, facts, action) = if notice == Notice::Recovered {
        let mut facts = vec![match episode.healthy_samples {
            1 => "1 healthy check.".to_string(),
            count => format!("{count} consecutive healthy checks."),
        }];
        if let Some(started) = episode.started_at.filter(|started| *started <= now) {
            facts.push(format!("Open for {}.", format_elapsed(started, now)));
        }
        facts.push(sent_via);
        let reason = if capacity_subject {
            "Storage checks passed."
        } else {
            "Transport checks passed."
        };
        (reason.to_string(), facts, None)
    } else if capacity_subject {
        let reason = if notice == Notice::Critical {
            "Marmot storage is above the critical threshold."
        } else {
            "Marmot storage is above the warning threshold."
        };
        let mut facts = capacity_facts(capacity);
        facts.push(sent_via);
        (
            reason.to_string(),
            facts,
            Some("Check pending operation reconciliation and follow the storage capacity runbook."),
        )
    } else {
        let reason = match reading["reason"].as_str() {
            Some("consecutive_unsuccessful_operations") => format!(
                "{} consecutive unsuccessful or uncertain deliveries.",
                reading["consecutiveUnsuccessfulOperations"]
                    .as_u64()
                    .unwrap_or_default()
            ),
            Some("reconciliation_backlog") => {
                "A pending operation exceeded the age threshold.".into()
            }
            Some("recipient_token_unavailable") => {
                "The recipient has no active notification token.".into()
            }
            Some("conversation_incomplete") => {
                "The authorized conversation is awaiting readiness.".into()
            }
            Some("storage_integrity_unverified") => {
                "The authority could not verify storage integrity.".into()
            }
            Some("authority_unavailable") => {
                "The authority did not return authenticated readiness.".into()
            }
            Some("synchronization_stale") => "The last successful synchronization is stale.".into(),
            _ => "The transport configuration requires attention.".into(),
        };
        let confirmed = reading["lastConfirmedAt"]
            .as_i64()
            .map(|at| format!("Last confirmed delivery was {}.", format_minute(at)))
            .unwrap_or_else(|| "No confirmed delivery yet.".into());
        (
            reason,
            vec![confirmed, sent_via],
            Some("Check transport diagnostics for this project."),
        )
    };
    format_notice(&NoticeMessage {
        label,
        subject,
        project,
        occurred_at: now,
        reason: &reason,
        facts: &facts,
        action,
        link_label: None,
        link: None,
        alert_id,
    })
}

fn capacity_facts(capacity: &Value) -> Vec<String> {
    capacity["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| {
            Some(capacity_reading(
                warning["type"].as_str()?,
                warning["used"].as_u64()?,
                warning["limit"].as_u64()?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests;
