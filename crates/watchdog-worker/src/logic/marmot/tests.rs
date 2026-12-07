use serde_json::{json, Value};
use watchdog_core::delivery::{MessageState, OperationDisposition, PushState};
use watchdog_core::domain::{AlertClass, AlertDraft, Destination, Severity};
use watchdog_store::SqliteStore;

use super::*;

const PROJECT: &str = "smartflowsocial";
const OPERATION: &str = "alt_1";

/// An answer for this project's operation, with `fields` laid over it.
fn answer(fields: Value) -> Value {
    let mut body = json!({
        "ok": true,
        "projectId": PROJECT,
        "operationId": OPERATION,
    });
    for (key, value) in fields.as_object().unwrap() {
        body[key] = value.clone();
    }
    body
}

fn read(status: u16, body: &Value) -> (DeliveryOutcome, Option<Failure>) {
    sender_outcome(status, body, PROJECT, OPERATION)
}

/// The failure a held outcome stores in the row.
fn stored(outcome: &DeliveryOutcome) -> Failure {
    Failure::from_stored(outcome.error.as_deref().unwrap()).expect("a stored failure")
}

fn assert_held(outcome: &DeliveryOutcome) {
    assert!(!outcome.accepted && !outcome.terminal && outcome.hold_attempt);
    // The request may have been admitted earlier, so the row is reconciled.
    assert_eq!(outcome.message_phase.as_deref(), Some("completion_unknown"));
    assert!(outcome.operation.is_none());
}

#[test]
fn an_accepted_message_is_held_until_the_sender_settles_the_operation() {
    let (waiting, logged) = read(
        200,
        &answer(json!({
            "messageState": "relay_accepted",
            "messageEventId": "c".repeat(64),
            "pushState": "pending",
            "disposition": "reconcile",
        })),
    );
    assert!(logged.is_none());
    assert!(waiting.accepted && waiting.hold_attempt && !waiting.terminal);
    assert_eq!(waiting.message_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(waiting.push_phase.as_deref(), Some("pending"));
    assert_eq!(waiting.message_event_id, Some("c".repeat(64)));
    assert_eq!(waiting.error, None);
    let operation = waiting.operation.unwrap();
    assert_eq!(operation.message, Some(MessageState::RelayAccepted));
    assert_eq!(operation.push, Some(PushState::Pending));
    assert_eq!(operation.disposition, OperationDisposition::Reconcile);

    let (settled, _) = read(
        200,
        &answer(json!({
            "messageState": "relay_accepted",
            "pushState": "relay_accepted",
            "disposition": "settled",
        })),
    );
    assert!(settled.accepted && !settled.hold_attempt && !settled.terminal);
}

#[test]
fn a_settled_operation_whose_message_was_not_accepted_is_terminal() {
    let (outcome, logged) = read(
        200,
        &answer(json!({"messageState": "rejected", "disposition": "settled"})),
    );

    assert!(logged.is_none());
    assert!(!outcome.accepted && outcome.terminal && !outcome.hold_attempt);
    assert_eq!(outcome.message_phase.as_deref(), Some("rejected"));
}

#[test]
fn an_error_status_or_a_refusal_holds_the_row_and_is_logged() {
    for (status, body, code) in [
        (502, json!({}), Code::AuthorityHttpError),
        (
            401,
            json!({"ok": false}),
            Code::InternalAuthenticationRejected,
        ),
        // A success status with a body that is not a success.
        (200, json!({"ok": false}), Code::InvalidResponseContract),
        (200, json!("ready"), Code::InvalidResponseContract),
    ] {
        let (outcome, logged) = read(status, &body);
        assert_held(&outcome);
        let failure = logged.expect("a failure to log");
        assert_eq!(failure.code, code, "{status} {body}");
        assert_eq!(failure.http_status, Some(status));
        assert_eq!(stored(&outcome), failure);
    }
}

#[test]
fn the_senders_own_failure_is_kept_when_it_names_this_operation() {
    let failure = json!({
        "code": "recipient_token_unavailable",
        "stage": "prepare_push",
        "retryable": true,
        "admission": "not_attempted",
    });
    let mut body = answer(json!({"ok": false, "failure": failure}));

    let (outcome, logged) = read(409, &body);
    assert_held(&outcome);
    let named = logged.unwrap();
    assert_eq!(named.code, Code::RecipientTokenUnavailable);
    assert_eq!(named.stage, Stage::PreparePush);
    assert_eq!(named.admission, Admission::NotAttempted);
    assert_eq!(named.http_status, Some(409));

    // The same body for another operation says nothing about this one.
    body["operationId"] = json!("alt_2");
    let (_, logged) = read(409, &body);
    assert_eq!(logged.unwrap().code, Code::AuthorityHttpError);
}

#[test]
fn an_answer_for_another_operation_or_project_is_not_believed() {
    for body in [
        answer(json!({"operationId": "alt_2", "messageState": "relay_accepted"})),
        answer(json!({"projectId": "nostrmash", "messageState": "relay_accepted"})),
        json!({"ok": true, "messageState": "relay_accepted"}),
    ] {
        let (outcome, logged) = read(200, &body);
        assert_held(&outcome);
        let failure = logged.unwrap();
        assert_eq!(failure.code, Code::InvalidResponseContract);
        assert_eq!(failure.stage, Stage::ReadResponse);
        assert!(failure.retryable);
    }
}

#[test]
fn an_answer_without_a_message_state_counts_only_when_nothing_was_admitted() {
    let (outcome, logged) = read(200, &answer(json!({"disposition": "reconcile"})));
    assert_held(&outcome);
    assert_eq!(logged.unwrap().code, Code::InvalidResponseContract);
    // A message state the Worker does not know is treated the same way.
    let (outcome, _) = read(200, &answer(json!({"messageState": "teleported"})));
    assert_held(&outcome);

    let (absent, logged) = read(
        200,
        &answer(json!({"admission": "absent", "disposition": "reconcile"})),
    );
    assert!(logged.is_none());
    assert!(!absent.accepted && absent.hold_attempt && !absent.terminal);
    assert_eq!(absent.message_phase, None);
    assert!(absent.operation.is_some());
}

#[test]
fn only_the_two_push_uncertainties_are_stored_as_the_rows_error() {
    let with_error = |error: &str| {
        read(
            200,
            &answer(json!({
                "messageState": "relay_accepted",
                "pushState": "unobservable",
                "disposition": "reconcile",
                "error": error,
            })),
        )
        .0
        .error
    };

    for kept in ["publication_timeout", "push_unobservable"] {
        assert_eq!(with_error(kept).as_deref(), Some(kept));
    }
    // Anything else the sender writes there is not copied into the outbox.
    assert_eq!(with_error("relay wss://relay.example said no"), None);
}

#[test]
fn a_failure_after_admission_is_stored_with_the_accepted_state() {
    let (outcome, logged) = read(
        200,
        &answer(json!({
            "messageState": "accepted_pending",
            "disposition": "reconcile",
            "failure": {
                "code": "relay_publication_timed_out",
                "stage": "publish_message",
                "retryable": true,
                "admission": "admitted",
            },
        })),
    );

    let failure = logged.expect("the admitted failure is logged");
    assert_eq!(failure.code, Code::RelayPublicationTimedOut);
    assert_eq!(failure.http_status, Some(200));
    assert_eq!(stored(&outcome), failure);
    // The operation itself is kept: the message is admitted and pending.
    assert_eq!(outcome.message_phase.as_deref(), Some("accepted_pending"));
    assert!(outcome.hold_attempt && !outcome.terminal && !outcome.accepted);

    // A failure that was not admitted does not replace the operation's state.
    let (outcome, logged) = read(
        200,
        &answer(json!({
            "messageState": "relay_accepted",
            "disposition": "settled",
            "failure": {
                "code": "recipient_token_unavailable",
                "stage": "prepare_push",
                "retryable": true,
                "admission": "not_attempted",
            },
        })),
    );
    assert!(logged.is_none());
    assert_eq!(outcome.error, None);
    assert!(outcome.accepted);
}

#[test]
fn a_call_that_never_produced_an_answer_is_classified_by_how_it_failed() {
    let failure = |call: MarmotCall| call.failure(PROJECT, Some(OPERATION));

    let timeout = failure(MarmotCall::Timeout);
    assert_eq!(
        (timeout.code, timeout.stage, timeout.retryable),
        (Code::RuntimeDeadlineExceeded, Stage::Invoke, true)
    );
    let invocation = failure(MarmotCall::Invocation);
    assert_eq!(
        (invocation.code, invocation.stage, invocation.retryable),
        (Code::InvocationFailed, Stage::Invoke, true)
    );
    // A request the Worker could not build will not work on a retry either.
    let request = failure(MarmotCall::Request);
    assert_eq!(
        (request.code, request.stage, request.retryable),
        (Code::InvalidRequest, Stage::Request, false)
    );
    let malformed = failure(MarmotCall::Malformed(Some(502)));
    assert_eq!(malformed.code, Code::InvalidResponseContract);
    assert_eq!(malformed.http_status, Some(502));
    for unanswered in [timeout, invocation, request] {
        assert_eq!(unanswered.http_status, None);
        assert_eq!(unanswered.admission, Admission::Unknown);
    }
    let answered = failure(MarmotCall::Response(503, json!({})));
    assert_eq!(answered.code, Code::AuthorityHttpError);
    assert_eq!(answered.http_status, Some(503));
}

#[test]
fn an_unavailable_transport_fails_the_row_and_a_hold_keeps_it() {
    let unavailable = marmot_unavailable("invalid_project");
    assert!(unavailable.terminal && !unavailable.hold_attempt && !unavailable.accepted);
    assert_eq!(unavailable.error.as_deref(), Some("invalid_project"));
    assert_eq!(unavailable.message_phase, None);

    let hold = marmot_hold("marmot_failure:{}");
    assert_held(&hold);
    assert_eq!(hold.error.as_deref(), Some("marmot_failure:{}"));
}

fn row() -> OutboxRow {
    let store = SqliteStore::memory().unwrap();
    store
        .insert_alert(
            &AlertDraft {
                id: OPERATION.to_string(),
                alert_class: AlertClass::Outage,
                incident_id: None,
                monitor_id: "sfs-web".to_string(),
                project_id: PROJECT.to_string(),
                dedupe_key: "incident:inc_1:open:marmot".to_string(),
                destination: Destination::Marmot,
                severity: Severity::Critical,
                text: "🔴 Critical outage · SmartFlowSocial app readiness".to_string(),
            },
            1_700_000_000_000,
        )
        .unwrap();
    store.read_outbox_row(OPERATION).unwrap().unwrap()
}

#[test]
fn the_alert_text_is_sent_once_and_a_reconciliation_sends_none() {
    let row = row();

    let first: Value =
        serde_json::from_str(&marmot_delivery_body(&row, false, "sender", "recipient")).unwrap();
    assert_eq!(
        first,
        json!({
            "op": "deliver",
            "operationId": OPERATION,
            "projectId": PROJECT,
            "senderPubkey": "sender",
            "recipient": "recipient",
            "publish": true,
            "text": "🔴 Critical outage · SmartFlowSocial app readiness",
        })
    );

    // An admitted operation is polled. Sending its text again could encrypt
    // a second message.
    let again: Value =
        serde_json::from_str(&marmot_delivery_body(&row, true, "sender", "recipient")).unwrap();
    assert_eq!(again["op"], "reconcile");
    assert_eq!(again["operationId"], OPERATION);
    assert!(again.get("text").is_none());
}

#[test]
fn an_onboarding_that_did_not_connect_says_so_and_keeps_the_operation_id() {
    let response = ApiResponse {
        status: 200,
        body: json!({"operationId": "onb_1", "status": "pending"}),
        body_bytes: Vec::new(),
        signature: None,
        content_type: watchdog_engine::JSON_CONTENT_TYPE,
        headers: Vec::new(),
    };

    let noted = onboard_note(response, "marmot_timeout", false);

    assert_eq!(noted.status, 200);
    assert_eq!(noted.body["operationId"], "onb_1");
    assert_eq!(noted.body["status"], "unavailable");
    assert_eq!(noted.body["connected"], false);
    assert_eq!(noted.body["error"], "marmot_timeout");
    assert!(noted.body["note"]
        .as_str()
        .unwrap()
        .starts_with("The operation id is stored."));

    // A body that is not an object is passed through.
    let plain = onboard_note(
        ApiResponse {
            status: 400,
            body: json!("invalid"),
            body_bytes: Vec::new(),
            signature: None,
            content_type: watchdog_engine::JSON_CONTENT_TYPE,
            headers: Vec::new(),
        },
        "marmot_timeout",
        false,
    );
    assert_eq!(plain.body, json!("invalid"));
}
