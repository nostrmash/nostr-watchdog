//! Delivery of one outbox row as email. The runtime posts the request. This
//! module decides whether the answer is acceptance, a retry, or a permanent
//! configuration failure.

use watchdog_core::email::{email_configured, email_request, EmailMessage};
use watchdog_core::settings::{
    email_route_fingerprint, route_binding, route_for, route_target_status, Settings,
};
use watchdog_store::OutboxRow;

use crate::delivery::{DeliveryOutcome, Notifier};

/// Whether a notice of `severity` for `project_id` gets an email row.
pub(crate) fn email_wanted(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project_id: &str,
    severity: watchdog_core::Severity,
) -> bool {
    !settings.emergency_disable_email
        && route_for(settings, get, project_id, severity).email
        && email_configured(get, project_id)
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

/// Any 2xx answer is acceptance. A rejected or unreachable submission is
/// retried. A row that can no longer be built is finished, because the same
/// configuration would fail every attempt. The error names the class and not
/// the mailbox or the token.
pub(crate) async fn deliver_email<N: Notifier>(
    notifier: &N,
    get: &impl Fn(&str) -> String,
    row: &OutboxRow,
) -> DeliveryOutcome {
    let current = email_route_fingerprint(
        &get("EMAIL_RECIPIENTS"),
        &get("EMAIL_SUBMIT_URL"),
        &row.project_id,
        get("PRIVATE_NETWORK_PROFILE") == "true",
    );
    if let Err(reason) =
        route_target_status(route_binding(&row.dedupe_key, "email"), current.as_deref())
    {
        return outcome(false, true, Some(reason));
    }
    let request = match email_request(
        get,
        &row.project_id,
        &EmailMessage {
            id: &row.id,
            text: &row.payload_text,
        },
    ) {
        Ok(request) => request,
        Err(reason) => return outcome(false, true, Some(reason)),
    };
    // The notifier's own error can name a URL. Keep the stored reason static.
    match notifier.post_webhook(request).await {
        Ok(status) if (200..300).contains(&status) => outcome(true, false, None),
        Ok(_) => outcome(false, false, Some("email_rejected")),
        Err(_) => outcome(false, false, Some("email_failed")),
    }
}
