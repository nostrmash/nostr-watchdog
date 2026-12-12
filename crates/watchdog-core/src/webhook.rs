//! The webhook transport: where a project's alerts are posted and what the
//! request looks like.
//!
//! `WEBHOOKS` is a JSON object from project id to a target. A target is a URL
//! string, which receives the signed JSON payload, or an object with `url`,
//! `format` (`json`, `slack`, `discord`, `ntfy`, or `pagerduty`) and, for
//! PagerDuty, `routingKey`.

use serde_json::{json, Value};

use crate::crypto::hmac_sha256_hex;
use crate::domain::{AlertClass, Destination, Severity};
use crate::url_policy::{assert_probe_url, UrlPolicy};

/// The Events API v2 endpoint a PagerDuty target posts to when it names no URL.
pub const PAGERDUTY_EVENTS_URL: &str = "https://events.pagerduty.com/v2/enqueue";

/// A signing secret shorter than this is treated as unset.
pub const MIN_SIGNING_SECRET_BYTES: usize = 32;

/// PagerDuty truncates a longer summary.
const PAGERDUTY_SUMMARY_CHARS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookFormat {
    /// The watchdog's own payload, always signed.
    Json,
    /// A Slack incoming webhook: `{"text": ...}`.
    Slack,
    /// A Discord incoming webhook: `{"content": ...}`.
    Discord,
    /// An ntfy topic. The body is the message text.
    Ntfy,
    /// A PagerDuty Events API v2 event.
    PagerDuty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookTarget {
    pub url: String,
    pub format: WebhookFormat,
    pub routing_key: Option<String>,
}

/// What one webhook delivery says. The text is the same message the other
/// transports send.
#[derive(Clone, Copy, Debug)]
pub struct WebhookAlert<'a> {
    pub id: &'a str,
    pub alert_class: AlertClass,
    pub severity: Severity,
    pub project_id: &'a str,
    pub project_name: &'a str,
    pub monitor_id: &'a str,
    pub monitor_name: Option<&'a str>,
    pub incident_id: Option<&'a str>,
    pub dedupe_key: &'a str,
    pub text: &'a str,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookRequest {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

/// The target configured for `project_id`, or `None` when the map has no
/// usable entry for it. A map that is not a JSON object configures nothing.
pub fn webhook_target(raw_map: &str, project_id: &str) -> Option<WebhookTarget> {
    if raw_map.trim().is_empty() {
        return None;
    }
    let parsed: Value = serde_json::from_str(raw_map).ok()?;
    let entry = parsed.as_object()?.get(project_id)?;
    let (url, format, routing_key) = match entry {
        Value::String(url) => (Some(url.as_str()), WebhookFormat::Json, None),
        Value::Object(fields) => {
            if fields
                .keys()
                .any(|key| !matches!(key.as_str(), "url" | "format" | "routingKey"))
            {
                return None;
            }
            let format = match fields.get("format") {
                None => WebhookFormat::Json,
                Some(Value::String(name)) => match name.as_str() {
                    "json" => WebhookFormat::Json,
                    "slack" => WebhookFormat::Slack,
                    "discord" => WebhookFormat::Discord,
                    "ntfy" => WebhookFormat::Ntfy,
                    "pagerduty" => WebhookFormat::PagerDuty,
                    _ => return None,
                },
                Some(_) => return None,
            };
            let text = |key: &str| match fields.get(key) {
                None => Some(None),
                Some(Value::String(value)) => Some(Some(value.as_str())),
                Some(_) => None,
            };
            (text("url")?, format, text("routingKey")?)
        }
        _ => return None,
    };
    let routing_key = match (format, routing_key) {
        (WebhookFormat::PagerDuty, Some(key))
            if (1..=64).contains(&key.len())
                && key.bytes().all(|byte| byte.is_ascii_alphanumeric()) =>
        {
            Some(key.to_string())
        }
        (WebhookFormat::PagerDuty, _) | (_, Some(_)) => return None,
        (_, None) => None,
    };
    let url = match (format, url) {
        (_, Some(url)) if !url.trim().is_empty() => url.trim().to_string(),
        (WebhookFormat::PagerDuty, None) => PAGERDUTY_EVENTS_URL.to_string(),
        _ => return None,
    };
    Some(WebhookTarget {
        url,
        format,
        routing_key,
    })
}

/// A usable signing secret, or `None`.
pub fn signing_secret(raw: &str) -> Option<&str> {
    let secret = raw.trim();
    (secret.len() >= MIN_SIGNING_SECRET_BYTES).then_some(secret)
}

/// The setting that maps projects to the webhooks of `destination`: the
/// primary route or the secondary one. `None` for a destination that is not
/// a webhook.
pub fn webhook_map_name(destination: Destination) -> Option<&'static str> {
    match destination {
        Destination::Webhook => Some("WEBHOOKS"),
        Destination::SecondaryWebhook => Some("SECONDARY_WEBHOOKS"),
        Destination::Nostr | Destination::Telegram | Destination::Marmot | Destination::Email => {
            None
        }
    }
}

/// Whether `project_id` has a webhook that can be delivered to. The
/// watchdog's own payload is only ever sent signed, so a `json` target
/// without a signing secret is not configured.
pub fn webhook_configured(get: &impl Fn(&str) -> String, project_id: &str) -> bool {
    webhook_configured_for(get, Destination::Webhook, project_id)
}

/// [`webhook_configured`] for the primary or the secondary webhook.
pub fn webhook_configured_for(
    get: &impl Fn(&str) -> String,
    destination: Destination,
    project_id: &str,
) -> bool {
    webhook_map_name(destination)
        .and_then(|name| webhook_target(&get(name), project_id))
        .is_some_and(|target| {
            target.format != WebhookFormat::Json
                || signing_secret(&get("WEBHOOK_SIGNING_SECRET")).is_some()
        })
}

/// The signature sent as `X-Watchdog-Signature`: `sha256=` and the HMAC of
/// the timestamp, a full stop and the exact body bytes.
pub fn webhook_signature(secret: &str, timestamp_seconds: i64, body: &str) -> String {
    format!(
        "sha256={}",
        hmac_sha256_hex(secret, &format!("{timestamp_seconds}.{body}"))
    )
}

/// Builds the request for one alert. The URL must pass the outbound policy
/// that probe URLs pass.
pub fn webhook_request(
    target: &WebhookTarget,
    alert: &WebhookAlert<'_>,
    signing_secret_raw: &str,
    private_network: bool,
    now_ms: i64,
) -> Result<WebhookRequest, &'static str> {
    let host = url::Url::parse(&target.url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .ok_or("webhook_url_invalid")?;
    let url = assert_probe_url(
        &target.url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    )
    .map_err(|_| "webhook_url_blocked")?;
    let secret = signing_secret(signing_secret_raw);
    let body = match target.format {
        WebhookFormat::Json => json!({
            "version": 1,
            "id": alert.id,
            "event": alert.alert_class.as_str(),
            "severity": alert.severity.as_str(),
            "project": {"id": alert.project_id, "name": alert.project_name},
            "monitor": {"id": alert.monitor_id, "name": alert.monitor_name},
            "incidentId": alert.incident_id,
            "dedupeKey": alert.dedupe_key,
            "text": alert.text,
            "createdAt": alert.created_at,
        }),
        WebhookFormat::Slack => json!({"text": alert.text}),
        WebhookFormat::Discord => json!({"content": bounded_chars(alert.text, 2000)}),
        WebhookFormat::Ntfy => {
            return ntfy_request(url.as_str(), alert);
        }
        WebhookFormat::PagerDuty => pagerduty_event(
            target.routing_key.as_deref().ok_or("webhook_unavailable")?,
            alert,
        ),
    }
    .to_string();
    let mut headers = vec![
        ("content-type", "application/json".to_string()),
        ("user-agent", "nostr-watchdog".to_string()),
        ("x-watchdog-delivery", alert.id.to_string()),
    ];
    match (target.format, secret) {
        (WebhookFormat::Json, None) => return Err("webhook_unsigned"),
        (WebhookFormat::Json, Some(secret)) => {
            let timestamp = now_ms.div_euclid(1000);
            headers.push(("x-watchdog-timestamp", timestamp.to_string()));
            headers.push((
                "x-watchdog-signature",
                webhook_signature(secret, timestamp, &body),
            ));
        }
        // Slack, Discord, ntfy, and PagerDuty authenticate the URL or the routing key.
        // ntfy returns before this match.
        (
            WebhookFormat::Slack
            | WebhookFormat::Discord
            | WebhookFormat::Ntfy
            | WebhookFormat::PagerDuty,
            _,
        ) => {}
    }
    Ok(WebhookRequest {
        url: url.to_string(),
        headers,
        body,
    })
}

fn bounded_chars(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut shortened: String = text.chars().take(limit.saturating_sub(1)).collect();
    shortened.push('…');
    shortened
}

fn ntfy_request(url: &str, alert: &WebhookAlert<'_>) -> Result<WebhookRequest, &'static str> {
    let title: String = alert
        .text
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(250)
        .collect();
    let priority = if alert.alert_class == AlertClass::Recovery {
        "3"
    } else {
        match alert.severity {
            Severity::Critical => "5",
            Severity::Warning => "4",
            Severity::Info => "3",
        }
    };
    let mut headers = vec![
        ("content-type", "text/plain; charset=utf-8".to_string()),
        ("user-agent", "nostr-watchdog".to_string()),
        ("x-watchdog-delivery", alert.id.to_string()),
        ("priority", priority.to_string()),
        ("markdown", "yes".to_string()),
    ];
    if !title.is_empty() {
        headers.push(("title", title));
    }
    Ok(WebhookRequest {
        url: url.to_string(),
        headers,
        body: bounded_chars(alert.text, 4096),
    })
}

/// A recovery resolves the event the incident opened, so every alert of one
/// incident shares the incident id as its deduplication key.
fn pagerduty_event(routing_key: &str, alert: &WebhookAlert<'_>) -> Value {
    let action = if alert.alert_class == AlertClass::Recovery {
        "resolve"
    } else {
        "trigger"
    };
    let headline = alert.text.lines().next().unwrap_or_default();
    let summary: String = format!("{headline} · {}", alert.project_name)
        .chars()
        .take(PAGERDUTY_SUMMARY_CHARS)
        .collect();
    json!({
        "routing_key": routing_key,
        "event_action": action,
        "dedup_key": alert.incident_id.unwrap_or(alert.dedupe_key),
        "client": "Watchdog",
        "payload": {
            "summary": summary,
            "source": alert.monitor_id,
            "severity": match alert.severity {
                Severity::Critical => "critical",
                Severity::Warning => "warning",
                Severity::Info => "info",
            },
            "component": alert.monitor_name.unwrap_or(alert.monitor_id),
            "group": alert.project_id,
            "class": alert.alert_class.as_str(),
            "custom_details": {"text": alert.text, "alertId": alert.id},
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_hmac_sha256;

    const SECRET: &str = "public-webhook-test-vector-key-0001";

    fn alert(class: AlertClass, incident: Option<&'static str>) -> WebhookAlert<'static> {
        WebhookAlert {
            id: "alt_1",
            alert_class: class,
            severity: Severity::Critical,
            project_id: "orders",
            project_name: "Orders",
            monitor_id: "orders-api",
            monitor_name: Some("Orders API readiness"),
            incident_id: incident,
            dedupe_key: "incident:inc_1:open:webhook",
            text: "⚠️ Outage · Orders API readiness\nOrders · 12:00 UTC\nThe database is down.",
            created_at: 1_780_000_000_000,
        }
    }

    fn target(raw: &str) -> Option<WebhookTarget> {
        webhook_target(raw, "orders")
    }

    #[test]
    fn a_target_is_a_url_or_an_object_naming_a_format() {
        assert_eq!(
            target(r#"{"orders": "https://hooks.example.com/alerts"}"#),
            Some(WebhookTarget {
                url: "https://hooks.example.com/alerts".into(),
                format: WebhookFormat::Json,
                routing_key: None,
            })
        );
        assert_eq!(
            target(
                r#"{"orders": {"url": " https://hooks.slack.com/services/T/B/x ", "format": "slack"}}"#
            ),
            Some(WebhookTarget {
                url: "https://hooks.slack.com/services/T/B/x".into(),
                format: WebhookFormat::Slack,
                routing_key: None,
            })
        );
        assert_eq!(
            target(
                r#"{"orders": {"format": "pagerduty", "routingKey": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"}}"#
            ),
            Some(WebhookTarget {
                url: PAGERDUTY_EVENTS_URL.into(),
                format: WebhookFormat::PagerDuty,
                routing_key: Some("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into()),
            })
        );
        assert_eq!(
            target(r#"{"orders": {"url": "https://events.eu.pagerduty.com/v2/enqueue", "format": "pagerduty", "routingKey": "abc"}}"#)
                .unwrap()
                .url,
            "https://events.eu.pagerduty.com/v2/enqueue"
        );
    }

    #[test]
    fn a_malformed_map_or_entry_configures_nothing() {
        for raw in [
            "",
            "  ",
            "not json",
            "[]",
            r#"{"other": "https://hooks.example.com/alerts"}"#,
            r#"{"orders": ""}"#,
            r#"{"orders": 5}"#,
            r#"{"orders": {"format": "slack"}}"#,
            r#"{"orders": {"url": "https://hooks.example.com/x", "format": "teams"}}"#,
            r#"{"orders": {"url": "https://hooks.example.com/x", "format": 1}}"#,
            r#"{"orders": {"url": 1}}"#,
            r#"{"orders": {"url": "https://hooks.example.com/x", "secret": "x"}}"#,
            r#"{"orders": {"url": "https://hooks.example.com/x", "routingKey": "abc"}}"#,
            r#"{"orders": {"format": "pagerduty"}}"#,
            r#"{"orders": {"format": "pagerduty", "routingKey": ""}}"#,
            r#"{"orders": {"format": "pagerduty", "routingKey": "has space"}}"#,
        ] {
            assert_eq!(target(raw), None, "{raw}");
        }
    }

    #[test]
    fn the_watchdog_payload_is_signed_over_the_timestamp_and_the_exact_body() {
        let target = target(r#"{"orders": "https://hooks.example.com/alerts"}"#).unwrap();
        let request = webhook_request(
            &target,
            &alert(AlertClass::Outage, Some("inc_1")),
            SECRET,
            false,
            1_780_000_123_456,
        )
        .unwrap();
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
        };

        assert_eq!(request.url, "https://hooks.example.com/alerts");
        assert_eq!(header("content-type"), Some("application/json"));
        assert_eq!(header("x-watchdog-delivery"), Some("alt_1"));
        assert_eq!(header("x-watchdog-timestamp"), Some("1780000123"));
        let signature = header("x-watchdog-signature")
            .unwrap()
            .strip_prefix("sha256=")
            .unwrap();
        assert!(verify_hmac_sha256(
            SECRET,
            &format!("1780000123.{}", request.body),
            signature
        ));
        let body: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(
            body,
            json!({
                "version": 1, "id": "alt_1", "event": "outage", "severity": "critical",
                "project": {"id": "orders", "name": "Orders"},
                "monitor": {"id": "orders-api", "name": "Orders API readiness"},
                "incidentId": "inc_1", "dedupeKey": "incident:inc_1:open:webhook",
                "text": alert(AlertClass::Outage, None).text,
                "createdAt": 1_780_000_000_000i64,
            })
        );
    }

    #[test]
    fn the_watchdog_payload_is_never_sent_unsigned() {
        let target = target(r#"{"orders": "https://hooks.example.com/alerts"}"#).unwrap();
        for secret in ["", "too-short", "   "] {
            assert_eq!(
                webhook_request(&target, &alert(AlertClass::Outage, None), secret, false, 0),
                Err("webhook_unsigned")
            );
        }
        let get = |secret: &'static str| {
            move |key: &str| {
                match key {
                "WEBHOOKS" => r#"{"orders": "https://hooks.example.com/alerts",
                                   "chat": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#
                    .to_string(),
                "WEBHOOK_SIGNING_SECRET" => secret.to_string(),
                _ => String::new(),
            }
            }
        };
        assert!(!webhook_configured(&get(""), "orders"));
        assert!(webhook_configured(&get(SECRET), "orders"));
        assert!(webhook_configured(&get(""), "chat"));
        assert!(!webhook_configured(&get(SECRET), "missing"));
    }

    #[test]
    fn discord_truncates_content_and_ntfy_sets_priority_without_a_signature() {
        let long = "x".repeat(2001);
        let mut notice = alert(AlertClass::Outage, Some("inc_1"));
        notice.text = &long;
        let discord = target(
            r#"{"orders": {"url": "https://discord.com/api/webhooks/1/token", "format": "discord"}}"#,
        )
        .unwrap();
        let request = webhook_request(&discord, &notice, SECRET, false, 0).unwrap();
        let body: Value = serde_json::from_str(&request.body).unwrap();
        assert_eq!(body["content"].as_str().unwrap().chars().count(), 2000);
        assert!(body["content"].as_str().unwrap().ends_with('…'));
        assert!(request
            .headers
            .iter()
            .all(|(name, _)| *name != "x-watchdog-signature"));

        let ntfy =
            target(r#"{"orders": {"url": "https://ntfy.example/ops", "format": "ntfy"}}"#).unwrap();
        let sent = webhook_request(
            &ntfy,
            &alert(AlertClass::Outage, Some("inc_1")),
            "",
            false,
            0,
        )
        .unwrap();
        assert_eq!(sent.body, alert(AlertClass::Outage, None).text);
        assert_eq!(
            sent.headers
                .iter()
                .find(|(name, _)| *name == "content-type")
                .map(|(_, value)| value.as_str()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            sent.headers
                .iter()
                .find(|(name, _)| *name == "priority")
                .map(|(_, value)| value.as_str()),
            Some("5")
        );
        let recovery = webhook_request(
            &ntfy,
            &alert(AlertClass::Recovery, Some("inc_1")),
            "",
            false,
            0,
        )
        .unwrap();
        assert_eq!(
            recovery
                .headers
                .iter()
                .find(|(name, _)| *name == "priority")
                .map(|(_, value)| value.as_str()),
            Some("3")
        );
        assert!(sent
            .headers
            .iter()
            .all(|(name, _)| *name != "x-watchdog-signature"));
        assert!(target(r#"{"orders": {"url": "https://ntfy.example/ops", "format": "ntfy", "routingKey": "nope"}}"#).is_none());
    }

    #[test]
    fn a_slack_target_receives_the_message_text_and_no_signature() {
        let target = target(
            r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#,
        )
        .unwrap();
        let request = webhook_request(
            &target,
            &alert(AlertClass::Outage, Some("inc_1")),
            SECRET,
            false,
            0,
        )
        .unwrap();

        assert_eq!(
            serde_json::from_str::<Value>(&request.body).unwrap(),
            json!({"text": alert(AlertClass::Outage, None).text})
        );
        assert!(request
            .headers
            .iter()
            .all(|(name, _)| !name.contains("signature") && !name.contains("timestamp")));
    }

    #[test]
    fn a_pagerduty_event_triggers_on_an_incident_and_resolves_on_recovery() {
        let target =
            target(r#"{"orders": {"format": "pagerduty", "routingKey": "R0UTINGKEY"}}"#).unwrap();
        let event = |class, incident| {
            let request = webhook_request(&target, &alert(class, incident), "", false, 0).unwrap();
            assert_eq!(request.url, PAGERDUTY_EVENTS_URL);
            serde_json::from_str::<Value>(&request.body).unwrap()
        };

        let opened = event(AlertClass::Outage, Some("inc_1"));
        assert_eq!(opened["routing_key"], "R0UTINGKEY");
        assert_eq!(opened["event_action"], "trigger");
        assert_eq!(opened["dedup_key"], "inc_1");
        assert_eq!(
            opened["payload"],
            json!({
                "summary": "⚠️ Outage · Orders API readiness · Orders",
                "source": "orders-api", "severity": "critical",
                "component": "Orders API readiness", "group": "orders", "class": "outage",
                "custom_details": {"text": alert(AlertClass::Outage, None).text, "alertId": "alt_1"},
            })
        );
        for class in [AlertClass::Reminder, AlertClass::Escalation] {
            let again = event(class, Some("inc_1"));
            assert_eq!(
                (&again["event_action"], &again["dedup_key"]),
                (&json!("trigger"), &json!("inc_1"))
            );
        }
        let closed = event(AlertClass::Recovery, Some("inc_1"));
        assert_eq!(closed["event_action"], "resolve");
        assert_eq!(closed["dedup_key"], "inc_1");
        // A notice outside an incident is its own event.
        let notice = event(AlertClass::Test, None);
        assert_eq!(notice["dedup_key"], "incident:inc_1:open:webhook");
    }

    #[test]
    fn the_secondary_webhook_has_its_own_address_book() {
        let get = |key: &str| {
            match key {
            "WEBHOOKS" => r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#.to_string(),
            "SECONDARY_WEBHOOKS" => r#"{"billing": {"format": "pagerduty", "routingKey": "SECONDROUTE"}, "orders": "https://hooks.example.com/second"}"#.to_string(),
            _ => String::new(),
        }
        };
        assert!(webhook_configured_for(&get, Destination::Webhook, "orders"));
        assert!(!webhook_configured_for(
            &get,
            Destination::Webhook,
            "billing"
        ));
        assert!(webhook_configured_for(
            &get,
            Destination::SecondaryWebhook,
            "billing"
        ));
        // The watchdog's own payload needs the signing secret on either route.
        assert!(!webhook_configured_for(
            &get,
            Destination::SecondaryWebhook,
            "orders"
        ));
        for destination in [
            Destination::Nostr,
            Destination::Marmot,
            Destination::Telegram,
            Destination::Email,
        ] {
            assert_eq!(webhook_map_name(destination), None);
            assert!(!webhook_configured_for(&get, destination, "orders"));
        }
    }

    #[test]
    fn a_webhook_url_passes_the_same_policy_as_a_probe_url() {
        let blocked = |url: &str, private: bool| {
            let target = WebhookTarget {
                url: url.to_string(),
                format: WebhookFormat::Slack,
                routing_key: None,
            };
            webhook_request(&target, &alert(AlertClass::Outage, None), "", private, 0).err()
        };
        for url in [
            "http://hooks.example.com/alerts",
            "https://user:pass@hooks.example.com/alerts",
            "https://127.0.0.1/alerts",
            "https://localhost/alerts",
            "https://10.0.0.5/alerts",
            "https://169.254.169.254/latest/meta-data",
            "https://hooks.example.com:8443/alerts",
        ] {
            assert_eq!(blocked(url, false), Some("webhook_url_blocked"), "{url}");
        }
        assert_eq!(blocked("not a url", false), Some("webhook_url_invalid"));
        assert_eq!(blocked("http://127.0.0.1:8080/alerts", true), None);
    }
}
