use std::sync::OnceLock;

use serde_json::{json, Value};
use uuid::Uuid;
use watchdog_core::catalog::{known_project, monitor_by_id, project_by_id, project_recipient};
use watchdog_core::clock::Clock;
use watchdog_core::crypto::{
    canonical_heartbeat, hmac_sha256_hex, secrets_equal, verify_hmac_sha256,
};
use watchdog_core::domain::{AlertClass, AlertDraft, DeliveryState, Destination, Severity};
use watchdog_core::format::format_test_message;
use watchdog_core::heartbeat::parse_heartbeat;
use watchdog_core::settings::{
    bound_route_suffix, email_route_fingerprint, route_for, telegram_route_fingerprint,
    webhook_route_fingerprint, Settings, TelegramMode,
};
use watchdog_core::status::{derive_operational_status, DestinationFlags};
use watchdog_notify::marmot_blocker;
use watchdog_store::{HeartbeatReport, OperationalStore};

use crate::cycle::Engine;
use crate::delivery::{dispatch_transport, Dispatch, DispatchKind, Notifier};

#[derive(Clone, Debug)]
pub enum ApiRequest {
    Healthz,
    Status {
        authorization: Option<String>,
        marmot_supported: bool,
    },
    Heartbeat {
        monitor_id: String,
        content_type: String,
        timestamp: String,
        nonce: String,
        signature: String,
        body: Vec<u8>,
    },
    TestAlert {
        authorization: Option<String>,
        body: Vec<u8>,
        transport: Option<String>,
    },
    MarmotDiagnostic {
        authorization: Option<String>,
        project: String,
    },
    Relays {
        authorization: Option<String>,
        project: String,
    },
    FailedOutbox {
        authorization: Option<String>,
    },
    /// Recent outbox rows and the transport-state words already stored on them.
    DeliveryEvidence {
        authorization: Option<String>,
    },
    ExportDeadLetters {
        authorization: Option<String>,
    },
    RetryOutbox {
        authorization: Option<String>,
        id: String,
    },
    Incident {
        authorization: Option<String>,
        id: String,
        action: String,
        body: Vec<u8>,
    },
    Alert {
        authorization: Option<String>,
        id: String,
    },
    AcknowledgeAlert {
        authorization: Option<String>,
        id: String,
    },
    /// A scoped acknowledgement link. `post` is the confirmation; GET never acknowledges.
    AckLink {
        token: String,
        post: bool,
    },
    Onboard {
        authorization: Option<String>,
        body: Vec<u8>,
    },
    Ready {
        marmot_supported: bool,
        startup_grace: bool,
    },
    /// The recent checks of one monitor. `query` is the raw query string.
    MonitorHistory {
        authorization: Option<String>,
        monitor_id: String,
        query: String,
    },
    MonitorUptime {
        authorization: Option<String>,
        monitor_id: String,
    },
    /// Open and closed incidents. `query` is the raw query string.
    Incidents {
        authorization: Option<String>,
        query: String,
    },
    /// The Prometheus text page.
    Metrics {
        authorization: Option<String>,
    },
    /// Every monitor with its stored state, for the dashboard. `query` is the
    /// raw query string.
    MonitorsOverview {
        authorization: Option<String>,
        query: String,
    },
    /// The maintenance windows that have not ended.
    MaintenanceList {
        authorization: Option<String>,
    },
    /// Stops the checks of one monitor for a time.
    MaintenanceStart {
        authorization: Option<String>,
        monitor_id: String,
        body: Vec<u8>,
    },
    /// Ends one maintenance window now.
    MaintenanceEnd {
        authorization: Option<String>,
        id: String,
    },
    /// The public status. It takes no token.
    PublicStatus,
    /// The dashboard or the public status page.
    Page(crate::ui::Page),
    Rejected {
        status: u16,
        error: &'static str,
    },
    NotFound,
}

#[derive(Clone, Debug)]
pub struct ApiResponse {
    pub status: u16,
    pub body: Value,
    /// Exact JSON bytes the caller must send. The status HMAC covers these bytes.
    pub body_bytes: Vec<u8>,
    pub signature: Option<String>,
    /// The `content-type` of `body_bytes`. Every route but the metrics page
    /// and the two HTML pages answers JSON.
    pub content_type: &'static str,
    /// Further response headers, by lower-case name.
    pub headers: Vec<(&'static str, String)>,
}

/// The `content-type` of a JSON answer.
pub const JSON_CONTENT_TYPE: &str = "application/json";

pub struct ApiError;

pub async fn handle<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    request: ApiRequest,
    now: i64,
) -> ApiResponse
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        settings,
        get,
        ..
    } = *engine;
    match request {
        ApiRequest::Healthz => json_response(
            200,
            json!({
                "status": "ok",
                "service": "nostr-watchdog",
                "enabled": settings.enabled,
            }),
        ),
        ApiRequest::Status {
            authorization,
            marmot_supported,
        } => {
            status(
                store,
                settings,
                get,
                authorization.as_deref(),
                marmot_supported,
                now,
            )
            .await
        }
        ApiRequest::Heartbeat {
            monitor_id,
            content_type,
            timestamp,
            nonce,
            signature,
            body,
        } => {
            heartbeat(
                store,
                settings,
                get,
                &SignedHeartbeat {
                    monitor_id: &monitor_id,
                    content_type: &content_type,
                    timestamp: &timestamp,
                    nonce: &nonce,
                    signature: &signature,
                    body: &body,
                },
                now,
            )
            .await
        }
        ApiRequest::TestAlert {
            authorization,
            body,
            transport,
        } => {
            test_alert(
                engine,
                authorization.as_deref(),
                &body,
                transport.as_deref(),
                now,
            )
            .await
        }
        ApiRequest::Relays {
            authorization,
            project,
        } => {
            relays(
                store,
                settings,
                get,
                authorization.as_deref(),
                &project,
                now,
            )
            .await
        }
        ApiRequest::MarmotDiagnostic {
            authorization,
            project,
        } => marmot_diagnostic(store, get, authorization.as_deref(), &project, now).await,
        ApiRequest::FailedOutbox { authorization } => {
            failed(store, get, authorization.as_deref()).await
        }
        ApiRequest::DeliveryEvidence { authorization } => {
            delivery_evidence(store, get, authorization.as_deref()).await
        }
        ApiRequest::ExportDeadLetters { authorization } => {
            export_dead_letters(store, get, authorization.as_deref()).await
        }
        ApiRequest::RetryOutbox { authorization, id } => {
            retry(store, get, authorization.as_deref(), &id, now).await
        }
        ApiRequest::Incident {
            authorization,
            id,
            action,
            body,
        } => {
            incident(
                store,
                get,
                authorization.as_deref(),
                &id,
                &action,
                &body,
                now,
            )
            .await
        }
        ApiRequest::Alert { authorization, id } => {
            alert_status(store, get, authorization.as_deref(), &id).await
        }
        ApiRequest::AcknowledgeAlert { authorization, id } => {
            acknowledge_alert(store, get, authorization.as_deref(), &id, now).await
        }
        ApiRequest::AckLink { token, post } => ack_link(store, get, &token, post, now).await,
        ApiRequest::Onboard {
            authorization,
            body,
        } => onboard(store, get, authorization.as_deref(), &body, now).await,
        ApiRequest::Ready {
            marmot_supported,
            startup_grace,
        } => ready(store, settings, get, marmot_supported, startup_grace, now).await,
        ApiRequest::Rejected { status, error } => json_response(status, json!({"error": error})),
        ApiRequest::MonitorHistory {
            authorization,
            monitor_id,
            query,
        } => {
            crate::history_api::history(
                store,
                settings,
                get,
                authorization.as_deref(),
                &monitor_id,
                &query,
                now,
            )
            .await
        }
        ApiRequest::MonitorUptime {
            authorization,
            monitor_id,
        } => {
            crate::history_api::uptime(
                store,
                settings,
                get,
                authorization.as_deref(),
                &monitor_id,
                now,
            )
            .await
        }
        ApiRequest::Incidents {
            authorization,
            query,
        } => crate::history_api::incidents(store, get, authorization.as_deref(), &query).await,
        ApiRequest::Metrics { authorization } => {
            crate::history_api::metrics_page(store, settings, get, authorization.as_deref(), now)
                .await
        }
        ApiRequest::MaintenanceList { authorization } => {
            crate::maintenance_api::list(store, get, authorization.as_deref(), now).await
        }
        ApiRequest::MaintenanceStart {
            authorization,
            monitor_id,
            body,
        } => {
            crate::maintenance_api::start(
                store,
                get,
                authorization.as_deref(),
                &monitor_id,
                &body,
                now,
            )
            .await
        }
        ApiRequest::MaintenanceEnd { authorization, id } => {
            crate::maintenance_api::end(store, get, authorization.as_deref(), &id, now).await
        }
        ApiRequest::MonitorsOverview {
            authorization,
            query,
        } => crate::ui::overview(store, settings, get, authorization.as_deref(), &query, now).await,
        ApiRequest::PublicStatus => crate::ui::public_status(store, settings, get, now).await,
        ApiRequest::Page(page) => crate::ui::page(settings, page),
        ApiRequest::NotFound => json_response(404, json!({"error": "not_found"})),
    }
}

pub fn monitor_diagnostics(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    observations: &[Value],
) -> Value {
    let monitors: Vec<_> = watchdog_core::catalog::monitors()
            .into_iter()
            .map(|monitor| {
                let enabled = get(&monitor.enable_var) == "true";
                let observed = observations
                    .iter()
                    .find(|row| row["monitor_id"].as_str() == Some(monitor.id.as_ref()));
                let heartbeat = (monitor.kind == watchdog_core::CheckKind::SignedHeartbeat).then(|| {
                    let value = |key| observed.and_then(|row| row[key].as_i64());
                    serde_json::json!({
                        "receivedAt": value("received_at"), "reportedAt": value("reported_at"),
                        "jobLoopAt": value("loop_at"), "progressChangedAt": value("progress_changed_at"),
                        "idle": value("idle").map(|idle| idle != 0),
                        "staleAfterSeconds": settings.stale_seconds,
                        "progressAfterSeconds": settings.progress_seconds,
                    })
                });
                serde_json::json!({
                    "id": monitor.id, "projectId": monitor.project_id, "enabled": enabled,
                    "status": if enabled {
                        observed.and_then(|row| row["status"].as_str()).unwrap_or("unverified")
                    } else { "disabled" },
                    "lastCheckedAt": observed.and_then(|row| row["last_check_at"].as_i64()),
                    "errorCode": observed.and_then(|row| row["last_error_class"].as_str()),
                    "heartbeat": heartbeat,
                })
            })
            .collect();
    json!({"monitors": monitors})
}

async fn status<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    marmot_supported: bool,
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, true) {
        return response;
    }
    let (Ok(mut snapshot), Ok(in_maintenance)) = (
        store.snapshot().await,
        store.monitors_in_maintenance(now).await,
    ) else {
        return json_response(503, json!({"error": "status_unavailable"}));
    };
    snapshot.in_maintenance = in_maintenance;
    let enabled = watchdog_core::catalog::enabled_monitors(get);
    let destinations = destination_flags(settings, get, &enabled, marmot_supported);
    let derived = derive_operational_status(settings, now, &snapshot, &enabled, destinations);
    let mut response = json_response(derived.http_status, derived.body);
    let secret = get("STATUS_SIGNING_SECRET");
    if !secret.is_empty() {
        if let Ok(body) = std::str::from_utf8(&response.body_bytes) {
            response.signature = Some(hmac_sha256_hex(&secret, body));
        }
    }
    response
}

/// The parts of a heartbeat request that the signature covers or carries.
#[derive(Clone, Copy)]
struct SignedHeartbeat<'a> {
    monitor_id: &'a str,
    content_type: &'a str,
    timestamp: &'a str,
    nonce: &'a str,
    signature: &'a str,
    body: &'a [u8],
}

async fn heartbeat<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    request: &SignedHeartbeat<'_>,
    now: i64,
) -> ApiResponse {
    let SignedHeartbeat {
        monitor_id,
        content_type,
        timestamp,
        nonce,
        signature,
        body,
    } = *request;
    let Some(monitor) = monitor_by_id(monitor_id) else {
        return json_response(404, json!({"error": "not_found"}));
    };
    if monitor.kind != watchdog_core::CheckKind::SignedHeartbeat {
        return json_response(404, json!({"error": "not_found"}));
    }
    if get("HEARTBEAT_KEYS").trim().is_empty() {
        return json_response(503, json!({"error": "not_configured"}));
    }
    if body.len() > settings.max_body as usize {
        return json_response(413, json!({"error": "payload_too_large"}));
    }
    if content_type.split(';').next().unwrap_or("").trim() != "application/json" {
        return json_response(415, json!({"error": "unsupported_media_type"}));
    }
    if timestamp.len() != 10 || !timestamp.chars().all(|ch| ch.is_ascii_digit()) || !nonce_ok(nonce)
    {
        return json_response(401, json!({"error": "unauthorized"}));
    }
    let Ok(reported) = timestamp.parse::<i64>() else {
        return json_response(401, json!({"error": "unauthorized"}));
    };
    if (now - reported * 1000).abs() > settings.skew_seconds * 1000 {
        return json_response(401, json!({"error": "unauthorized"}));
    }
    let current = key_for(&get("HEARTBEAT_KEYS"), &monitor.id);
    if current == KeyLookup::Invalid {
        return json_response(503, json!({"error": "not_configured"}));
    }
    let KeyLookup::Value(current) = current else {
        return json_response(401, json!({"error": "unauthorized"}));
    };
    let canonical = canonical_heartbeat(
        timestamp,
        nonce,
        "POST",
        &format!("/v1/heartbeats/{monitor_id}"),
        body,
    );
    let current_ok = verify_hmac_sha256(&current, &canonical, signature);
    let previous_ok = if current_ok {
        false
    } else {
        match key_for(&get("HEARTBEAT_KEYS_PREVIOUS"), &monitor.id) {
            KeyLookup::Value(previous) => verify_hmac_sha256(&previous, &canonical, signature),
            _ => false,
        }
    };
    if !current_ok && !previous_ok {
        return json_response(401, json!({"error": "unauthorized"}));
    }
    let Ok(payload) = serde_json::from_slice::<Value>(body)
        .map_err(|_| ())
        .and_then(|value| parse_heartbeat(&value))
    else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    match store
        .store_heartbeat(&HeartbeatReport {
            monitor_id: &monitor.id,
            project_id: &monitor.project_id,
            now,
            reported_at: reported * 1000,
            nonce,
            nonce_expires_at: reported * 1000 + settings.skew_seconds * 1000,
            progress: payload.progress.as_deref(),
            idle: payload.idle.unwrap_or(false),
            loop_at: payload.loop_at.map(|value| value as i64),
        })
        .await
    {
        Ok(watchdog_store::HeartbeatWrite::Stored) => {
            json_response(200, json!({"status": "ok", "applied": true}))
        }
        Ok(watchdog_store::HeartbeatWrite::Replay) => {
            json_response(401, json!({"error": "replay"}))
        }
        Ok(watchdog_store::HeartbeatWrite::Stale) => {
            json_response(409, json!({"error": "stale_observation", "applied": false}))
        }
        Err(_) => json_response(500, json!({"error": "internal_error"})),
    }
}

async fn test_alert<S, N, C, G>(
    engine: &Engine<'_, S, N, C, G>,
    authorization: Option<&str>,
    body: &[u8],
    transport: Option<&str>,
    now: i64,
) -> ApiResponse
where
    S: OperationalStore,
    N: Notifier,
    C: Clock,
    G: Fn(&str) -> String,
{
    let Engine {
        store,
        get,
        settings,
        ..
    } = *engine;
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    if body.len() > 2048 {
        return json_response(413, json!({"error": "payload_too_large"}));
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    let Some(project_id) = value.get("projectId").and_then(Value::as_str) else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    if !known_project(project_id) {
        return json_response(400, json!({"error": "bad_request"}));
    }
    // Callers that omit transport keep the TypeScript behaviour: NIP-17.
    let requested = value
        .get("transport")
        .and_then(Value::as_str)
        .or(transport)
        .unwrap_or("nip17")
        .to_string();
    let destination = match requested.as_str() {
        "marmot" => Destination::Marmot,
        "telegram" => Destination::Telegram,
        "webhook" => Destination::Webhook,
        "email" => Destination::Email,
        "secondary_webhook" => Destination::SecondaryWebhook,
        "nip17" | "nostr" => Destination::Nostr,
        _ => return json_response(400, json!({"error": "transport_invalid"})),
    };
    let Some(project) = project_by_id(project_id) else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    let recipients = if destination == Destination::Nostr {
        match crate::nip17::authorized_recipients(get, project_id) {
            Ok(recipients) => recipients,
            Err(error) => {
                return json_response(409, json!({"error": error}));
            }
        }
    } else {
        Vec::new()
    };
    let fanout = if destination == Destination::Nostr {
        recipients.len()
    } else {
        1
    };
    let prefix = format!("test:{project_id}:");
    let since = now - 3_600_000;
    let recent = match store.count_recent(&prefix, since).await {
        Ok(count) => count,
        Err(_) => return json_response(500, json!({"error": "internal_error"})),
    };
    let budget: i64 = if fanout == 1 {
        3
    } else {
        3 * i64::try_from(fanout).unwrap_or(3)
    };
    if recent.saturating_add(i64::try_from(fanout).unwrap_or(i64::MAX)) > budget {
        return json_response(429, json!({"error": "rate_limited"}));
    }
    let batch = Uuid::new_v4();
    let mut alerts = Vec::with_capacity(fanout);
    if destination == Destination::Nostr {
        for recipient in &recipients {
            let id = format!("alt_{}", Uuid::new_v4());
            alerts.push(AlertDraft {
                id: id.clone(),
                alert_class: AlertClass::Test,
                incident_id: None,
                monitor_id: format!("test-{project_id}"),
                project_id: project_id.to_string(),
                dedupe_key: format!("test:{project_id}:{batch}:nostr:{recipient}"),
                destination,
                severity: Severity::Info,
                text: format_test_message(&project.display_name, now, &id),
            });
        }
    } else {
        let tail = match destination {
            Destination::Marmot => Some("marmot".to_string()),
            Destination::Telegram => bound_route_suffix(
                "telegram",
                telegram_route_fingerprint(&get("TELEGRAM_CHAT_IDS"), project_id).as_deref(),
            ),
            Destination::Email => bound_route_suffix(
                "email",
                email_route_fingerprint(
                    &get("EMAIL_RECIPIENTS"),
                    &get("EMAIL_SUBMIT_URL"),
                    project_id,
                    settings.private_network,
                )
                .as_deref(),
            ),
            Destination::Webhook => bound_route_suffix(
                "webhook",
                webhook_route_fingerprint(&get("WEBHOOKS"), project_id).as_deref(),
            ),
            Destination::SecondaryWebhook => bound_route_suffix(
                "secondary_webhook",
                webhook_route_fingerprint(&get("SECONDARY_WEBHOOKS"), project_id).as_deref(),
            ),
            Destination::Nostr => None,
        };
        let Some(tail) = tail else {
            return json_response(409, json!({"error": "route_unbound"}));
        };
        let id = format!("alt_{}", Uuid::new_v4());
        alerts.push(AlertDraft {
            id: id.clone(),
            alert_class: AlertClass::Test,
            incident_id: None,
            monitor_id: format!("test-{project_id}"),
            project_id: project_id.to_string(),
            dedupe_key: format!("test:{project_id}:{batch}:{tail}"),
            destination,
            severity: Severity::Info,
            text: format_test_message(&project.display_name, now, &id),
        });
    }
    for alert in &alerts {
        match store
            .insert_alert_if_allowed(alert, now, &prefix, since, budget)
            .await
        {
            Ok(false) => return json_response(429, json!({"error": "rate_limited"})),
            Err(_) => return json_response(500, json!({"error": "internal_error"})),
            Ok(true) => {}
        }
    }
    let alert = alerts[0].clone();
    // Scheduled mode qualifies the ordinary outbox dispatcher without an
    // inline send hiding scheduler or claim failures.
    let scheduled = alert.destination == Destination::Marmot
        && value.get("dispatch").and_then(Value::as_str) == Some("scheduled");
    if !scheduled {
        let _ = dispatch_transport(
            engine,
            &Dispatch {
                destination: alert.destination,
                max_critical: 1,
                max_other: 1,
                deadline_ms: now.saturating_add(4_000),
                kind: DispatchKind::Delivery,
                runtime_id: "api",
            },
        )
        .await;
    }
    let state = store
        .outbox_state(&alert.id)
        .await
        .ok()
        .flatten()
        .as_deref()
        .and_then(DeliveryState::parse);
    let delivery = state.map_or("unknown", DeliveryState::as_str);
    let queued = state.map(|s| matches!(s, DeliveryState::Queued | DeliveryState::Retrying));
    json_response(
        202,
        json!({
            "queued": queued,
            "alertId": alert.id,
            "transport": requested,
            "queueStatus": delivery,
            "delivery": delivery,
            "deliveryState": delivery,
            "recipientCount": if destination == Destination::Nostr { fanout } else { 1 },
            "note": if state.is_none() {
                "The test alert was accepted. Its current outbox state could not be verified."
            } else if scheduled {
                "The scheduled dispatcher will process this alert."
            } else {
                "Omitting transport selects nip17. Queue state is read after dispatch. Relay acceptance is not phone delivery."
            }
        }),
    )
}

async fn marmot_diagnostic<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    project: &str,
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    if !known_project(project) {
        return json_response(400, json!({"error": "bad_request"}));
    }
    let row = store.marmot_project(project).await.ok().flatten();
    json_response(
        200,
        json!({
            "projectId": project,
            "checkedAt": watchdog_core::format::format_unix_ms(now),
            "engineStatus": row.as_ref().map(|item| item.engine_status.clone()).unwrap_or_else(|| "not_initialized".to_string()),
            "pubkey": row.as_ref().and_then(|item| item.pubkey.clone()),
            "conversationId": row.as_ref().and_then(|item| item.conversation_id.clone()),
            "groupId": row.as_ref().and_then(|item| item.group_id_hex.clone()),
            "peer": row.as_ref().and_then(|item| item.peer_pubkey.clone()),
            "lastSyncAt": row.as_ref().and_then(|item| item.last_sync_at).map(watchdog_core::format::format_unix_ms),
            "lastSyncError": row.as_ref().and_then(|item| item.last_sync_error.clone()),
            "accountInitialized": if row.as_ref().and_then(|item| item.pubkey.as_ref()).is_some() { "present" } else { "unknown" },
            "senderBound": if row.as_ref().and_then(|item| item.pubkey.as_ref()).is_some() { "present" } else { "unknown" },
            "recipientBound": if row.as_ref().and_then(|item| item.peer_pubkey.as_ref()).is_some() { "present" } else { "unknown" },
            "authorizedGroup": if row.as_ref().and_then(|item| item.group_id_hex.as_ref()).is_some() { "present" } else { "unknown" },
            "canonicalConvergence": "unknown",
            "lastSuccessfulSync": row.as_ref().and_then(|item| item.last_sync_at).filter(|_| row.as_ref().and_then(|item| item.last_sync_error.as_ref()).is_none()).map(watchdog_core::format::format_unix_ms),
            "keyPackageReadiness": if row.as_ref().and_then(|item| item.key_package_published_at).is_some() { "published" } else { "unknown" },
            "recipientTokenReadiness": "unknown",
            "pendingMessageOperations": "unknown",
            "pendingPushOperations": "unknown",
            "pushTokenAvailable": "unknown",
            "blocker": marmot_blocker(),
            "dependency": "Marmot synchronization, key-package publication, and push-token readiness are supplied by the native helper or the Worker Durable Object. Missing values stay unknown.",
            "note": "Relay acceptance is not phone delivery. This endpoint does not read MDK token storage or private keys.",
        }),
    )
}

fn telegram_evidence_floor(now: i64, operator_generation: Option<i64>) -> i64 {
    static FLOOR: OnceLock<i64> = OnceLock::new();
    let started = *FLOOR.get_or_init(|| now);
    operator_generation
        .map(|value| value.max(started))
        .unwrap_or(started)
}

async fn ready<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    marmot_supported: bool,
    startup_grace: bool,
    now: i64,
) -> ApiResponse {
    let last_success = store.last_check_success().await;
    let age = last_success
        .as_ref()
        .ok()
        .copied()
        .flatten()
        .map(|at| now.saturating_sub(at));
    let Ok((pending, recent)) = store.count_delivery_pressure(now).await else {
        return json_response(503, json!({"ready": false, "error": "outbox_unavailable"}));
    };
    let operator_generation = {
        let raw = get("TELEGRAM_CREDENTIAL_GENERATION").trim().to_string();
        if raw.is_empty() {
            None
        } else {
            raw.parse::<i64>().ok()
        }
    };
    // The first observation in this process is the floor. An operator
    // generation can only move it later. A stored row from before that
    // floor is not evidence for the current token or chat map.
    let not_before = telegram_evidence_floor(now, operator_generation);
    let evidence = |state: String, error: Option<String>, updated_at: i64| {
        watchdog_core::readiness::credential_evidence(
            watchdog_core::readiness::telegram_send(Some(&state), error.as_deref()),
            updated_at,
            not_before,
        )
    };
    let projects = watchdog_core::catalog::projects();
    // The peekable iterator must not be alive across a later await. Axum
    // requires the route future to be Send.
    let (marmot_requested, marmot_state) = {
        let mut marmot_projects = projects
            .iter()
            .filter(|project| {
                watchdog_core::settings::marmot_enabled_for(settings, get, &project.id)
            })
            .peekable();
        let marmot_requested = marmot_projects.peek().is_some();
        let marmot_state = if !marmot_requested {
            "disabled"
        } else if !marmot_supported {
            "unavailable"
        } else if !marmot_projects.all(|project| marmot_identity_ready(project, get)) {
            "unconfigured"
        } else {
            "unknown"
        };
        (marmot_requested, marmot_state)
    };
    let destinations = destination_flags(
        settings,
        get,
        &watchdog_core::catalog::enabled_monitors(get),
        marmot_supported,
    );
    let chats = get("TELEGRAM_CHAT_IDS");
    let mut explicit = Vec::new();
    let mut effective = Vec::new();
    for project in watchdog_core::catalog::projects() {
        let key = format!(
            "NOTIFY_{}_TELEGRAM",
            project.id.to_ascii_uppercase().replace('-', "_")
        );
        let override_value = get(&key);
        let explicitly_on = watchdog_core::readiness::telegram_notify_requests(&override_value);
        let explicitly_off = matches!(
            override_value.trim().to_ascii_lowercase().as_str(),
            "false" | "off" | "disabled"
        );
        if explicitly_on {
            explicit.push(project.id.as_ref().to_string());
        }
        if explicitly_off || settings.emergency_disable_telegram {
            continue;
        }
        let critical = route_for(settings, get, project.id.as_ref(), Severity::Critical).telegram;
        let drafted = settings.telegram_mode == TelegramMode::Dual
            && critical
            && watchdog_core::catalog::telegram_chat(&chats, project.id.as_ref()).is_some();
        // The same predicate that creates a Telegram alert. One project's
        // delivery is never applied to a project that would not receive one.
        if drafted || explicitly_on {
            effective.push(project.id.as_ref().to_string());
        }
    }
    let chat_map = if explicit.is_empty() {
        watchdog_core::readiness::classify_chat_map(&chats)
    } else {
        watchdog_core::readiness::chats_for_projects(
            &chats,
            &explicit.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    };
    let route_requested = !explicit.is_empty()
        || !effective.is_empty()
        || !matches!(chat_map, watchdog_core::readiness::ChatMap::Absent);
    let last_send = if effective.is_empty() {
        watchdog_core::readiness::TelegramSend::None
    } else {
        let mut sends = Vec::new();
        for project in &effective {
            match store.latest_project_delivery("telegram", project).await {
                Ok(Some((state, error, updated_at))) => {
                    sends.push(evidence(state, error, updated_at));
                }
                _ => sends.push(watchdog_core::readiness::TelegramSend::None),
            }
        }
        watchdog_core::readiness::combine_project_sends(&sends)
    };
    let (telegram_state, telegram_blocks) =
        watchdog_core::readiness::assess_telegram(watchdog_core::readiness::TelegramFacts {
            token_present: !get("TELEGRAM_BOT_TOKEN").is_empty(),
            chat_map,
            route_requested,
            emergency_disable: settings.emergency_disable_telegram,
            last_send,
        });
    let telegram = (telegram_state, telegram_blocks);
    let input = watchdog_core::readiness::ReadinessInput {
        database_ok: last_success.is_ok(),
        schema_ok: last_success.is_ok(),
        configuration_ok: settings.enabled || !get("OPERATOR_TOKEN").is_empty(),
        monitors_enabled: settings.enabled,
        scheduler_age_ms: age,
        scheduler_stale_after_ms: settings.scheduler_stale_seconds * 1_000,
        nip17_enabled: settings.alerts_enabled && destinations.nip17_required,
        nip17_ready: destinations.nostr_ready,
        telegram_state: telegram.0,
        telegram_blocks: telegram.1,
        marmot_enabled: marmot_requested,
        marmot_state,
        push_tokens: if marmot_requested {
            "unknown"
        } else {
            "disabled"
        },
        projects_ready: !settings.alerts_enabled || destinations.missing_critical_routes.is_empty(),
        pending_recovery: pending,
        recent_retrying: recent,
        startup_grace,
    };
    let (ok, body) = watchdog_core::readiness::evaluate_readiness(&input);
    json_response(if ok { 200 } else { 503 }, body)
}

async fn alert_status<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    id: &str,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    let Ok(Some(row)) = store.read_alert(id).await else {
        return json_response(404, json!({"error": "not_found"}));
    };
    json_response(
        200,
        json!({
            "id": row.id,
            "projectId": row.project_id,
            "transport": row.destination.as_str(),
            "status": row.state.as_str(),
            "messageState": row.message_state,
            "pushState": row.push_state,
            "attempts": row.attempt_count,
            "messageAttempts": row.message_attempts,
            "messageReconciliations": row.message_reconcile_attempts,
            "unknownAttempts": row.unknown_attempts,
            "tokenWaits": row.token_wait_attempts,
            "pushPublications": row.push_publication_attempts,
            "pushReconciliations": row.unobservable_attempts,
            "reconciliationAttempts": row.push_attempts,
            "operationId": row.operation_id,
            "preserveMessage": row.preserve_message,
            "settledAt": row.settled_at,
            "operationStartedAt": row.operation_started_at,
            "messageSubmissions": row.auth_message_submissions,
            "messagePublications": row.auth_message_publications,
            "messageReconciles": row.auth_message_reconciles,
            "ambiguousReconciles": row.auth_ambiguous_reconciles,
            "tokenWaitsAuthoritative": row.auth_token_waits,
            "pushPublicationsAuthoritative": row.auth_push_publications,
            "pushReconciles": row.auth_push_reconciles,
            "startedAt": row.started_at_ms,
            "updatedAt": row.updated_at,
            "messageUpdatedAt": row.message_updated_at,
            "pushUpdatedAt": row.push_updated_at,
            "nextAttemptAt": row.next_attempt_at,
            "error": watchdog_core::marmot_failure::public_error(row.last_error.as_deref()),
            "transportFailure": row.last_error.as_deref().and_then(watchdog_core::marmot_failure::Failure::from_stored),
            "terminalReason": watchdog_core::marmot_failure::public_error(row.terminal_reason.as_deref()),
            "eventId": row.message_event_id,
            "pushEventId": row.push_event_id,
            "evidence": row.evidence,
            "disposition": row.transport_disposition,
            "transportUpdatedAt": row.transport_updated_at,
            "logicalId": row.logical_id,
            "operatorAcknowledgedAt": row.operator_ack_at,
        }),
    )
}

async fn acknowledge_alert<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    id: &str,
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    match store.acknowledge_alert(id, now).await {
        Ok(true) => json_response(200, json!({"id": id, "acknowledged": true})),
        Ok(false) => json_response(404, json!({"error": "not_found"})),
        Err(_) => json_response(500, json!({"error": "internal_error"})),
    }
}

async fn onboard<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    body: &[u8],
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    let Some(project_id) = value.get("projectId").and_then(Value::as_str) else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    let Some(key) = value
        .get("operationId")
        .or_else(|| value.get("idempotencyKey"))
        .and_then(Value::as_str)
    else {
        return json_response(400, json!({"error": "bad_request"}));
    };
    let replace = value
        .get("replace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !known_project(project_id) || key.trim().is_empty() || key.len() > 128 {
        return json_response(400, json!({"error": "bad_request"}));
    }
    let Ok(Some(row)) = store.record_onboarding(project_id, key, replace, now).await else {
        return json_response(
            503,
            json!({"error": "unavailable", "dependency": "watchdog-marmot helper onboard operation"}),
        );
    };
    if row.idempotency_key != key {
        return json_response(
            409,
            json!({
                "error": "operation_in_progress",
                "operationId": row.idempotency_key,
                "note": "Pass replace true with a new operationId to rotate. Existing alerts stay on their original operation.",
            }),
        );
    }
    let hook = UnconnectedMarmot.onboard(project_id, key, replace);
    json_response(
        202,
        json!({
            "projectId": project_id,
            "operationId": key,
            "replace": replace,
            "status": if hook.available { "accepted" } else { "unavailable" },
            "phase": "unavailable",
            "engineStatus": row.engine_status,
            "dependency": hook.dependency,
            "connected": hook.available,
            "note": "The operation id is stored. This build does not call a Marmot transport. Group creation is not invented here.",
        }),
    )
}

/// Narrow hook Agent A’s helper or Agent B’s Durable Object implements later.
/// The standalone branch uses [`UnconnectedMarmot`], which never reports success.
pub trait MarmotControl {
    fn onboard(&self, project_id: &str, operation_id: &str, replace: bool) -> MarmotHook;
}

pub struct MarmotHook {
    pub available: bool,
    pub dependency: &'static str,
}

pub struct UnconnectedMarmot;

impl MarmotControl for UnconnectedMarmot {
    fn onboard(&self, _project_id: &str, _operation_id: &str, _replace: bool) -> MarmotHook {
        MarmotHook {
            available: false,
            dependency: "marmot transport is not connected on this build",
        }
    }
}

async fn export_dead_letters<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    match store.export_dead_letters().await {
        Ok(rows) => {
            let rows = rows
                .iter()
                .map(|row| {
                    json!({
                        "destination": row.destination,
                        "messageState": row.message_state,
                        "attemptCount": row.attempt_count,
                        "messageAttempts": row.message_attempts,
                        "pushAttempts": row.push_attempts,
                        "updatedAt": row.updated_at,
                        "errorCode": watchdog_core::marmot_failure::dead_letter_code(
                            row.last_error.as_deref()
                        ),
                    })
                })
                .collect::<Vec<_>>();
            json_response(
                200,
                watchdog_core::marmot_failure::dead_letter_document(&rows),
            )
        }
        Err(_) => json_response(503, json!({"error":"outbox_unavailable"})),
    }
}

/// Words already used for a stored transport result. A published message and an
/// accepted push trigger stay separate from a failed row, which is a dead letter.
pub(crate) fn delivery_words(
    state: &str,
    message: Option<&str>,
    push: Option<&str>,
) -> Vec<&'static str> {
    use watchdog_core::delivery::{MessageState, PushState};
    let mut words = Vec::new();
    match message.and_then(MessageState::parse) {
        Some(MessageState::RelayAccepted) => words.push("published"),
        Some(MessageState::Rejected) => words.push("failed"),
        _ => {}
    }
    if push.and_then(PushState::parse) == Some(PushState::RelayAccepted) {
        words.push("push_trigger_accepted");
    }
    if state == DeliveryState::Failed.as_str() {
        if !words.contains(&"failed") {
            words.push("failed");
        }
        words.push("dead_letter");
    }
    if words.is_empty() {
        if let Some(stored) = DeliveryState::parse(state) {
            words.push(stored.as_str());
        }
    }
    words
}

async fn delivery_evidence<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    let Ok(rows) = store.list_delivery_evidence().await else {
        return json_response(503, json!({"error": "outbox_unavailable"}));
    };
    json_response(
        200,
        json!({
            "deliveries": rows.iter().map(|row| json!({
                "id": row.id,
                "incidentId": row.incident_id,
                "monitorId": row.monitor_id,
                "destination": row.destination,
                "state": row.state,
                "messageState": row.message_state,
                "pushState": row.push_state,
                "updatedAt": row.updated_at,
                "words": delivery_words(
                    &row.state,
                    row.message_state.as_deref(),
                    row.push_state.as_deref(),
                ),
            })).collect::<Vec<_>>(),
        }),
    )
}

async fn failed<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    let Ok(alerts) = store.list_failed().await else {
        return json_response(503, json!({"error": "outbox_unavailable"}));
    };
    json_response(
        200,
        json!({
            "alerts": alerts.into_iter().map(|alert| json!({
                "id": alert.id,
                "monitorId": alert.monitor_id,
                "destination": alert.destination,
                "lastError": watchdog_core::marmot_failure::public_error(alert.last_error.as_deref()),
                "transportFailure": alert.last_error.as_deref().and_then(watchdog_core::marmot_failure::Failure::from_stored),
            })).collect::<Vec<_>>(),
        }),
    )
}

async fn retry<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    id: &str,
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    match store.retry_dead_letter(id, now).await {
        Ok(watchdog_store::RetryMode::SameOperation) => json_response(
            200,
            json!({"id": id, "status": "queued", "mode": "same_operation"}),
        ),
        Ok(watchdog_store::RetryMode::NewSubmission) => json_response(
            200,
            json!({"id": id, "status": "queued", "mode": "new_submission"}),
        ),
        Ok(watchdog_store::RetryMode::Reconcile) => json_response(
            200,
            json!({"id": id, "status": "queued", "mode": "reconcile"}),
        ),
        Ok(watchdog_store::RetryMode::Missing) => json_response(404, json!({"error": "not_found"})),
        Err(_) => json_response(500, json!({"error": "internal_error"})),
    }
}

async fn incident<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    id: &str,
    action: &str,
    body: &[u8],
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    let silence_until = if action == "ack" {
        None
    } else {
        let mut minutes = 60_i64;
        if !body.is_empty() {
            let Ok(value) = serde_json::from_slice::<Value>(body) else {
                return json_response(400, json!({"error": "bad_request"}));
            };
            if let Some(parsed) = value.get("minutes").and_then(Value::as_i64) {
                if !(1..=10_080).contains(&parsed) {
                    return json_response(400, json!({"error": "bad_request"}));
                }
                minutes = parsed;
            }
        }
        Some(now.saturating_add(minutes * 60_000))
    };
    let write = match silence_until {
        Some(until) => store.silence_incident(id, until, now).await,
        None => store.ack_incident(id, now).await,
    };
    if write.is_err() {
        return json_response(503, json!({"error": "incident_store_unavailable"}));
    }
    match store.open_incident_control(id, silence_until).await {
        Ok(Some((monitor_id, true))) => json_response(
            200,
            json!({
                "id": id, "monitorId": monitor_id,
                "status": if silence_until.is_some() { "silenced" } else { "acked" },
            }),
        ),
        Ok(None) => json_response(404, json!({"error": "not_found"})),
        Ok(Some((_, false))) => json_response(409, json!({"error": "incident_action_not_applied"})),
        Err(_) => json_response(503, json!({"error": "incident_store_unavailable"})),
    }
}

fn sender_ready(project: &watchdog_core::ProjectDefinition, get: &impl Fn(&str) -> String) -> bool {
    watchdog_notify::public_key_hex(&get(&project.sender_secret)).is_ok()
}

fn nip17_identity_ready(
    project: &watchdog_core::ProjectDefinition,
    get: &impl Fn(&str) -> String,
) -> bool {
    sender_ready(project, get) && crate::nip17::authorized_recipients(get, &project.id).is_ok()
}

fn marmot_identity_ready(
    project: &watchdog_core::ProjectDefinition,
    get: &impl Fn(&str) -> String,
) -> bool {
    sender_ready(project, get)
        && project_recipient(&get("PROJECT_RECIPIENTS"), &get("ADMIN_NPUB"), &project.id)
            .is_some_and(|recipient| watchdog_notify::recipient_pubkey(&recipient).is_ok())
}

fn destination_flags(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    enabled: &[watchdog_core::MonitorDefinition],
    marmot_supported: bool,
) -> DestinationFlags {
    let bootstrap_ready = settings
        .bootstrap
        .iter()
        .any(|url| watchdog_core::url_policy::assert_wss_url(url).is_ok());
    let chat_ids = get("TELEGRAM_CHAT_IDS");
    let telegram_enabled =
        !settings.emergency_disable_telegram && !get("TELEGRAM_BOT_TOKEN").is_empty();
    let mut flags = DestinationFlags::default();
    let mut all_nip17_configured = true;
    let projects = watchdog_core::catalog::projects();
    for project in &projects {
        if !enabled
            .iter()
            .any(|monitor| monitor.project_id == project.id)
        {
            continue;
        }
        let nip17 = !settings.emergency_disable_nip17
            && bootstrap_ready
            && nip17_identity_ready(project, get);
        let marmot = !settings.emergency_disable_marmot
            && marmot_supported
            && marmot_identity_ready(project, get);
        let telegram = telegram_enabled
            && watchdog_core::catalog::telegram_chat(&chat_ids, &project.id).is_some();
        let routes = [Severity::Info, Severity::Warning, Severity::Critical]
            .map(|severity| route_for(settings, get, &project.id, severity));
        if !settings.emergency_disable_nip17 && routes.iter().any(|route| route.nip17) {
            flags.nip17_required = true;
            all_nip17_configured &= nip17;
        }
        flags.telegram_configured |= telegram && routes.iter().any(|route| route.telegram);
        let webhook = !settings.emergency_disable_webhook
            && watchdog_core::webhook::webhook_configured(get, &project.id);
        flags.webhook_configured |= webhook && routes.iter().any(|route| route.webhook);
        let email = !settings.emergency_disable_email
            && watchdog_core::email::email_configured(get, &project.id);
        flags.email_configured |= email && routes.iter().any(|route| route.email);
        flags.marmot_configured |= marmot && routes.iter().any(|route| route.marmot);
        let [_, _, critical] = &routes;
        // In fallback mode an incident must enqueue a primary row to trigger Telegram.
        let telegram_reachable = critical.telegram
            && telegram
            && (settings.telegram_mode == TelegramMode::Dual || critical.nip17 || critical.marmot);
        if enabled.iter().any(|monitor| {
            monitor.project_id == project.id && monitor.severity == Severity::Critical
        }) && !(critical.nip17 && nip17
            || critical.marmot && marmot
            || telegram_reachable
            || critical.webhook && webhook
            || critical.email && email)
        {
            flags.missing_critical_routes.push(project.id.to_string());
        }
    }
    flags.nostr_ready = flags.nip17_required && all_nip17_configured;
    flags
}

pub(crate) fn authorize(
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    status_scope: bool,
) -> Option<ApiResponse> {
    let operator = get("OPERATOR_TOKEN");
    let reader = if status_scope {
        get("STATUS_READ_TOKEN")
    } else {
        String::new()
    };
    if operator.is_empty() && reader.is_empty() {
        return Some(json_response(503, json!({"error": "not_configured"})));
    }
    let header = authorization.unwrap_or("");
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    if !operator.is_empty() && secrets_equal(&operator, token) {
        return None;
    }
    if !reader.is_empty() && secrets_equal(&reader, token) {
        return None;
    }
    Some(json_response(401, json!({"error": "unauthorized"})))
}

#[derive(PartialEq, Eq)]
enum KeyLookup {
    Missing,
    Invalid,
    Value(String),
}

fn key_for(raw: &str, monitor_id: &str) -> KeyLookup {
    if raw.trim().is_empty() {
        return KeyLookup::Missing;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
        return KeyLookup::Invalid;
    };
    match parsed.get(monitor_id).and_then(Value::as_str) {
        Some(value) if value.len() >= 32 => KeyLookup::Value(value.to_string()),
        Some(_) => KeyLookup::Invalid,
        None => KeyLookup::Missing,
    }
}

fn nonce_ok(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

async fn relays<S: OperationalStore>(
    store: &S,
    _settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    project: &str,
    now: i64,
) -> ApiResponse {
    if let Some(response) = authorize(get, authorization, false) {
        return response;
    }
    if !known_project(project) {
        return json_response(400, json!({"error": "bad_request"}));
    }
    let recipients = match crate::nip17::authorized_recipients(get, project) {
        Ok(recipients) => recipients,
        Err(error) => {
            return json_response(
                409,
                json!({"error": error, "inboxRelays": [], "cached": false, "recipientCount": 0}),
            );
        }
    };
    let author = recipients[0].clone();
    let recipient_count = recipients.len();
    let cached = store.relay_cache(&author, now).await.ok().flatten();
    let remembered = store.remembered_inbox(&author).await.unwrap_or_default();
    match watchdog_notify::interpret_cache(cached) {
        watchdog_notify::CacheDecision::Fresh(relays) => json_response(
            200,
            json!({
                "projectId": project,
                "inboxRelays": relays,
                "cached": true,
                "fresh": true,
                "negative": false,
                "rememberedRelays": remembered,
                "recipientCount": recipient_count,
                "error": null,
            }),
        ),
        watchdog_notify::CacheDecision::Negative => json_response(
            200,
            json!({
                "projectId": project,
                "inboxRelays": [],
                "cached": true,
                "fresh": true,
                "negative": true,
                "rememberedRelays": remembered,
                "recipientCount": recipient_count,
                "error": "recipient_inbox_missing",
            }),
        ),
        watchdog_notify::CacheDecision::Discover => json_response(
            200,
            json!({
                "projectId": project,
                "inboxRelays": [],
                "cached": false,
                "fresh": false,
                "negative": false,
                "rememberedRelays": remembered,
                "recipientCount": recipient_count,
                "error": "discovery_required",
            }),
        ),
    }
}

async fn ack_link<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    token: &str,
    post: bool,
    now: i64,
) -> ApiResponse {
    use watchdog_core::ack_link::{self, PageKind};
    if ack_link::ack_base(&get("ACK_LINK_BASE")).is_none() || get("ACK_LINK_SECRET").len() < 16 {
        return json_response(404, json!({"error": "not_found"}));
    }
    let Some(grant) = ack_link::open(&get("ACK_LINK_SECRET"), token, now) else {
        return ack_page(403, PageKind::Unavailable);
    };
    let open = store
        .open_incident_control(&grant.incident_id, None)
        .await
        .ok()
        .flatten();
    if !post {
        return match open {
            Some((_, false)) => ack_page(200, PageKind::Confirm),
            Some((_, true)) => ack_page(200, PageKind::Acknowledged),
            None => ack_page(410, PageKind::Unavailable),
        };
    }
    match store.ack_incident(&grant.incident_id, now).await {
        Ok(true) => ack_page(200, PageKind::Acknowledged),
        _ => ack_page(409, PageKind::Unavailable),
    }
}

fn ack_page(status: u16, kind: watchdog_core::ack_link::PageKind) -> ApiResponse {
    let html = watchdog_core::ack_link::page(kind);
    ApiResponse {
        status,
        body: Value::Null,
        body_bytes: html.into_bytes(),
        signature: None,
        content_type: crate::ui::HTML_CONTENT_TYPE,
        headers: vec![
            (
                "content-security-policy",
                "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
                    .to_string(),
            ),
            ("x-content-type-options", "nosniff".to_string()),
            ("referrer-policy", "no-referrer".to_string()),
            ("cache-control", "no-store".to_string()),
        ],
    }
}

pub(crate) fn json_response(status: u16, body: Value) -> ApiResponse {
    let body_bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    ApiResponse {
        status,
        body,
        body_bytes,
        signature: None,
        content_type: JSON_CONTENT_TYPE,
        headers: Vec::new(),
    }
}
