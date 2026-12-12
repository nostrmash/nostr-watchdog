//! Delivery of one outbox row to its project's webhook.

use watchdog_core::catalog::{monitor_by_id, project_by_id};
use watchdog_core::settings::{route_for, Settings};
use watchdog_core::webhook::{
    webhook_configured, webhook_configured_for, webhook_map_name, webhook_request, webhook_target,
    WebhookAlert, WebhookRequest,
};
use watchdog_core::{Destination, Severity};
use watchdog_store::OutboxRow;

use crate::delivery::{DeliveryOutcome, Notifier};

/// Whether a notice of `severity` for `project_id` gets a webhook row: the
/// route allows it, the transport is not stopped, and a target exists.
pub(crate) fn webhook_wanted(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
    severity: Severity,
) -> bool {
    !settings.emergency_disable_webhook
        && route_for(settings, get, project_id, severity).webhook
        && webhook_configured(get, project_id)
}

/// Whether an unacknowledged critical incident of `project_id` has a
/// secondary webhook to page: the delay is set, the transport is not stopped,
/// and a target exists.
pub(crate) fn secondary_wanted(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
) -> bool {
    settings.secondary_page_seconds > 0
        && !settings.emergency_disable_webhook
        && webhook_configured_for(get, Destination::SecondaryWebhook, project_id)
}

fn outcome(accepted: bool, terminal: bool, error: Option<&str>) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted,
        terminal,
        hold_attempt: false,
        error: error.map(str::to_string),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

/// The request for `row`, or the reason none can be built. A reason is
/// permanent: the same row would fail the same way on every attempt.
pub(crate) fn request_for(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    row: &OutboxRow,
    now: i64,
) -> Result<WebhookRequest, &'static str> {
    let target = webhook_map_name(row.destination)
        .and_then(|name| webhook_target(&get(name), &row.project_id))
        .ok_or("webhook_unavailable")?;
    let project = project_by_id(&row.project_id);
    let monitor = monitor_by_id(&row.monitor_id);
    webhook_request(
        &target,
        &WebhookAlert {
            id: &row.id,
            alert_class: row.alert_class,
            severity: row.severity,
            project_id: &row.project_id,
            project_name: project
                .as_ref()
                .map_or(row.project_id.as_str(), |project| &project.display_name),
            monitor_id: &row.monitor_id,
            monitor_name: monitor
                .as_ref()
                .map(|monitor| monitor.display_name.as_ref()),
            incident_id: row.incident_id.as_deref(),
            dedupe_key: &row.dedupe_key,
            text: &row.payload_text,
            created_at: row.created_at,
        },
        &get("WEBHOOK_SIGNING_SECRET"),
        settings.private_network,
        now,
    )
}

/// Any 2xx answer is acceptance. Everything else is retried within the row's
/// attempt budget, because a receiver that is down or rate limited recovers.
pub(crate) async fn deliver_webhook<N: Notifier>(
    notifier: &N,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    row: &OutboxRow,
    now: i64,
) -> DeliveryOutcome {
    let kind = row.destination.as_str();
    let current = watchdog_core::webhook::webhook_map_name(row.destination).and_then(|name| {
        watchdog_core::settings::webhook_route_fingerprint(&get(name), &row.project_id)
    });
    if let Err(reason) = watchdog_core::settings::route_target_status(
        watchdog_core::settings::route_binding(&row.dedupe_key, kind),
        current.as_deref(),
    ) {
        return outcome(false, true, Some(reason));
    }
    let request = match request_for(settings, get, row, now) {
        Ok(request) => request,
        Err(reason) => return outcome(false, true, Some(reason)),
    };
    match notifier.post_webhook(request).await {
        Ok(status) if (200..300).contains(&status) => outcome(true, false, None),
        Ok(_) => outcome(false, false, Some("webhook_rejected")),
        Err(_) => outcome(false, false, Some("webhook_failed")),
    }
}
