//! Calls to the Marmot Durable Object and the delivery outcome each answer maps to.

use std::time::Duration;

use futures_util::{future::Either, StreamExt};
use serde_json::Value;
use watchdog_core::marmot_failure::Failure;
use watchdog_engine::DeliveryOutcome;
use worker::{console_log, Delay, Headers, Method, ObjectNamespace, Request, RequestInit};

use super::now_ms;
use crate::logic::marmot::{marmot_hold, sender_outcome};
pub(super) use crate::logic::marmot::{marmot_unavailable, MarmotCall};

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
    let (outcome, failure) = sender_outcome(status, value, project, operation_id);
    if let Some(failure) = failure {
        log_marmot_failure(project, Some(operation_id), failure);
    }
    outcome
}
