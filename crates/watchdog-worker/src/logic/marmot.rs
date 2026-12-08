//! What an answer from the Marmot sender means for a delivery. Nothing here
//! calls the sender or writes a log line.

use serde_json::Value;
use watchdog_core::marmot_failure::{Admission, Code, Failure, Stage};
use watchdog_engine::{ApiResponse, DeliveryOutcome};
use watchdog_store::OutboxRow;

pub(crate) enum MarmotCall {
    Response(u16, Value),
    Timeout,
    Invocation,
    Request,
    Malformed(Option<u16>),
}

impl MarmotCall {
    pub(crate) fn failure(&self, project: &str, operation: Option<&str>) -> Failure {
        let (code, stage, status) = match self {
            Self::Response(status, value) => {
                return Failure::from_response(*status, value, project, operation)
            }
            Self::Timeout => (Code::RuntimeDeadlineExceeded, Stage::Invoke, None),
            Self::Invocation => (Code::InvocationFailed, Stage::Invoke, None),
            Self::Request => (Code::InvalidRequest, Stage::Request, None),
            Self::Malformed(status) => {
                (Code::InvalidResponseContract, Stage::ReadResponse, *status)
            }
        };
        let mut failure = Failure::new(
            code,
            stage,
            code != Code::InvalidRequest,
            Admission::Unknown,
        );
        failure.http_status = status;
        failure
    }
}

pub(crate) fn marmot_unavailable(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: true,
        hold_attempt: false,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

pub(crate) fn marmot_hold(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: false,
        hold_attempt: true,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: Some("completion_unknown".to_owned()),
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

/// A refusal only describes this request. Earlier attempts may have been
/// admitted, so the row is held for the reconciliation window to settle.
fn held(failure: Failure) -> (DeliveryOutcome, Option<Failure>) {
    (marmot_hold(&failure.stored()), Some(failure))
}

/// Reads one answer from the Marmot sender for `operation_id`. The second
/// value is a failure the caller should log.
pub(crate) fn sender_outcome(
    status: u16,
    value: &Value,
    project: &str,
    operation_id: &str,
) -> (DeliveryOutcome, Option<Failure>) {
    if !(200..300).contains(&status) || value["ok"] != true {
        return held(Failure::from_response(
            status,
            value,
            project,
            Some(operation_id),
        ));
    }
    let mut operation = watchdog_core::delivery::operation_from_transport(
        value,
        watchdog_core::delivery::TransportOrigin::CloudflareObject,
    );
    operation.error = operation
        .error
        .filter(|error| matches!(error.as_str(), "publication_timeout" | "push_unobservable"));
    if !watchdog_core::delivery::transport_identity_matches(&operation, project, operation_id)
        || (operation.message.is_none() && value["admission"] != "absent")
    {
        let failure = Failure::new(
            Code::InvalidResponseContract,
            Stage::ReadResponse,
            true,
            Admission::Unknown,
        )
        .with_status(status);
        return held(failure);
    }
    let accepted = operation.message == Some(watchdog_core::delivery::MessageState::RelayAccepted);
    let settled = operation.disposition == watchdog_core::delivery::OperationDisposition::Settled;
    let mut reported = None;
    if let Ok(failure) = serde_json::from_value::<Failure>(value["failure"].clone()) {
        if failure.admission == Admission::Admitted && failure.http_status.is_none() {
            let failure = failure.with_status(status);
            operation.error = Some(failure.stored());
            reported = Some(failure);
        }
    }
    let outcome = DeliveryOutcome {
        accepted,
        terminal: settled && !accepted,
        hold_attempt: !settled,
        error: operation.error.clone(),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: operation
            .message
            .map(watchdog_core::delivery::MessageState::as_str)
            .map(str::to_string),
        push_phase: operation
            .push
            .map(watchdog_core::delivery::PushState::as_str)
            .map(str::to_string),
        message_event_id: operation.message_event_id.clone(),
        push_envelope: None,
        operation: Some(operation),
    };
    (outcome, reported)
}

pub(crate) fn marmot_delivery_body(
    row: &OutboxRow,
    admitted: bool,
    sender: &str,
    recipient: &str,
) -> String {
    let mut body = serde_json::json!({
        "op": watchdog_core::delivery::marmot_transport_op(admitted),
        "operationId": row.id,
        "projectId": row.project_id,
        "senderPubkey": sender,
        "recipient": recipient,
        "publish": true
    });
    if !admitted {
        body["text"] = serde_json::json!(row.payload_text);
    }
    body.to_string()
}

pub(crate) fn onboard_note(mut response: ApiResponse, error: &str, connected: bool) -> ApiResponse {
    if let Some(object) = response.body.as_object_mut() {
        object.insert("status".to_string(), serde_json::json!("unavailable"));
        object.insert("connected".to_string(), serde_json::json!(connected));
        object.insert("error".to_string(), serde_json::json!(error));
        object.insert(
            "note".to_string(),
            serde_json::json!(
                "The operation id is stored. The Marmot transport did not establish the conversation."
            ),
        );
    }
    response
}

#[cfg(test)]
mod tests;
