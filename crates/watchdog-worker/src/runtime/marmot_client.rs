//! Calls to the Marmot Durable Object and the delivery outcome each answer maps to.

use std::time::Duration;

use futures_util::{future::Either, StreamExt};
use serde_json::Value;
use watchdog_core::marmot_failure::{Admission, Code, Failure, Stage};
use watchdog_engine::DeliveryOutcome;
use worker::{console_log, Delay, Headers, Method, ObjectNamespace, Request, RequestInit};

use super::now_ms;

pub(super) enum MarmotCall {
    Response(u16, Value),
    Timeout,
    Invocation,
    Request,
    Malformed(Option<u16>),
}

impl MarmotCall {
    pub(super) fn failure(&self, project: &str, operation: Option<&str>) -> Failure {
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

pub(super) async fn post_marmot(
    namespace: &ObjectNamespace,
    token: &str,
    url: &str,
    body: String,
    timeout_ms: u64,
) -> MarmotCall {
    let project = url
        .split("sender=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default();
    let Ok(id) = namespace.id_from_name(project) else {
        return MarmotCall::Invocation;
    };
    let Ok(stub) = id.get_stub() else {
        return MarmotCall::Invocation;
    };
    let headers = Headers::new();
    if headers
        .set("authorization", &format!("Bearer {token}"))
        .is_err()
        || headers.set("content-type", "application/json").is_err()
    {
        return MarmotCall::Request;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));
    let Ok(request) = Request::new_with_init(url, &init) else {
        return MarmotCall::Request;
    };
    if timeout_ms == 0 {
        return MarmotCall::Timeout;
    }
    let call = async {
        let mut response = match stub.fetch_with_request(request).await {
            Ok(response) => response,
            Err(_) => return MarmotCall::Invocation,
        };
        let status = response.status_code();
        // The only retained non-success details are allowlisted contract fields.
        // Keep the body bounded even when an older authority sends plain text.
        let limit = if (200..300).contains(&status) {
            65_536
        } else {
            2_048
        };
        let Ok(mut stream) = response.stream() else {
            return MarmotCall::Response(status, Value::Null);
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return MarmotCall::Malformed(Some(status));
            };
            if bytes.len().saturating_add(chunk.len()) > limit {
                return MarmotCall::Malformed(Some(status));
            }
            bytes.extend_from_slice(&chunk);
        }
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) => MarmotCall::Response(status, value),
            Err(_) if !(200..300).contains(&status) => MarmotCall::Response(status, Value::Null),
            Err(_) => MarmotCall::Malformed(Some(status)),
        }
    };
    futures_util::pin_mut!(call);
    match futures_util::future::select(call, Delay::from(Duration::from_millis(timeout_ms))).await {
        Either::Left((result, _)) => result,
        Either::Right((_, _)) => MarmotCall::Timeout,
    }
}

pub(super) fn marmot_unavailable(error: &str) -> DeliveryOutcome {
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

pub(super) fn marmot_hold(error: &str) -> DeliveryOutcome {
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

pub(super) fn log_marmot_failure(project: &str, operation: Option<&str>, failure: Failure) {
    console_log!(
        "{}",
        serde_json::json!({
            "event": "marmot_transport_failure", "projectId": project, "operationId": operation,
            "failure": failure, "observedAt": now_ms()
        })
    );
}

pub(super) fn delivery_failure(
    project: &str,
    operation: &str,
    failure: Failure,
) -> DeliveryOutcome {
    log_marmot_failure(project, Some(operation), failure);
    // A refusal only describes this request. Earlier attempts may have been
    // admitted. Let the existing reconciliation window settle the operation.
    marmot_hold(&failure.stored())
}

pub(super) fn cloudflare_outcome(
    status: u16,
    value: &Value,
    project: &str,
    operation_id: &str,
) -> DeliveryOutcome {
    if !(200..300).contains(&status) || value["ok"] != true {
        return delivery_failure(
            project,
            operation_id,
            Failure::from_response(status, value, project, Some(operation_id)),
        );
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
        return delivery_failure(project, operation_id, failure);
    }
    let accepted = operation.message == Some(watchdog_core::delivery::MessageState::RelayAccepted);
    let settled = operation.disposition == watchdog_core::delivery::OperationDisposition::Settled;
    if let Ok(failure) = serde_json::from_value::<Failure>(value["failure"].clone()) {
        if failure.admission == Admission::Admitted && failure.http_status.is_none() {
            let failure = failure.with_status(status);
            log_marmot_failure(project, Some(operation_id), failure);
            operation.error = Some(failure.stored());
        }
    }
    DeliveryOutcome {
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
    }
}
