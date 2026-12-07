use serde_json::json;
use watchdog_core::clock::ManualClock;
use watchdog_core::delivery::{operation_from_transport, TransportOrigin};
use watchdog_core::domain::Severity;
use watchdog_core::settings::load_settings;
use watchdog_store::SqliteStore;

use super::*;

const CREATED: i64 = 1_700_000_000_000;

struct Unused;

impl Notifier for Unused {
    async fn deliver_nostr(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!("these tests never send")
    }
    async fn deliver_marmot(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!("these tests never send")
    }
    async fn deliver_telegram(&self, _: &OutboxRow) -> DeliveryOutcome {
        unreachable!("these tests never send")
    }
}

fn queued(store: &SqliteStore, destination: Destination) -> OutboxRow {
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_1".to_string(),
                alert_class: AlertClass::Outage,
                incident_id: Some("inc_1".to_string()),
                monitor_id: "sfs-web".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: format!("incident:inc_1:open:{}", destination.as_str()),
                destination,
                severity: Severity::Critical,
                text: "down".to_string(),
            },
            CREATED,
        )
        .unwrap();
    store.read_outbox_row("alt_1").unwrap().unwrap()
}

fn row(destination: Destination) -> OutboxRow {
    queued(&SqliteStore::memory().unwrap(), destination)
}

fn outcome(accepted: bool) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted,
        terminal: false,
        hold_attempt: false,
        error: None,
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

/// A Marmot answer as the Cloudflare sender reports it.
fn answered(body: serde_json::Value) -> DeliveryOutcome {
    let operation = operation_from_transport(&body, TransportOrigin::CloudflareObject);
    DeliveryOutcome {
        accepted: operation.message == Some(MessageState::RelayAccepted),
        message_event_id: operation.message_event_id.clone(),
        operation: Some(operation),
        ..outcome(false)
    }
}

#[test]
fn an_accepted_ordinary_delivery_is_finished_at_once() {
    let plan = plan_finish(&row(Destination::Nostr), &outcome(true), CREATED + 5);

    assert_eq!(plan.state, DeliveryState::RelayAccepted);
    assert_eq!(plan.attempt_count, 1);
    assert_eq!(plan.next_attempt_at, CREATED + 5);
    assert_eq!(plan.error, None);
    assert!(plan.accepted);
}

#[test]
fn an_ordinary_failure_backs_off_and_fails_when_the_attempts_are_spent() {
    let mut row = row(Destination::Telegram);
    for (attempts, wait) in [(0, 30_000), (1, 60_000), (2, 120_000), (6, 1_920_000)] {
        row.attempt_count = attempts;
        let plan = plan_finish(
            &row,
            &DeliveryOutcome {
                error: Some("telegram_failed".to_string()),
                ..outcome(false)
            },
            CREATED + 1_000,
        );
        assert_eq!(plan.state, DeliveryState::Retrying, "attempt {attempts}");
        assert_eq!(plan.attempt_count, attempts + 1);
        assert_eq!(plan.next_attempt_at, CREATED + 1_000 + wait);
        assert_eq!(plan.error.as_deref(), Some("telegram_failed"));
        assert!(!plan.accepted);
    }

    row.attempt_count = 7;
    let spent = plan_finish(&row, &outcome(false), CREATED + 1_000);
    assert_eq!(spent.state, DeliveryState::Failed);
    assert_eq!(spent.attempt_count, 8);
    // A failure the transport did not explain is named after the window.
    assert_eq!(spent.error.as_deref(), Some("reconciliation_window"));
}

#[test]
fn a_terminal_answer_fails_without_using_the_remaining_attempts() {
    let plan = plan_finish(
        &row(Destination::Nostr),
        &DeliveryOutcome {
            terminal: true,
            error: Some("recipient_invalid".to_string()),
            ..outcome(false)
        },
        CREATED + 1,
    );

    assert_eq!(plan.state, DeliveryState::Failed);
    assert_eq!(plan.attempt_count, 1);
    assert_eq!(plan.next_attempt_at, CREATED + 1);
    assert_eq!(plan.error.as_deref(), Some("recipient_invalid"));
}

#[test]
fn a_row_older_than_a_day_fails_and_its_age_starts_at_the_earliest_known_time() {
    let mut row = row(Destination::Nostr);
    let day = 86_400_000;

    assert_eq!(
        plan_finish(&row, &outcome(false), CREATED + day - 1).state,
        DeliveryState::Retrying
    );
    assert_eq!(
        plan_finish(&row, &outcome(false), CREATED + day).state,
        DeliveryState::Failed
    );

    // An operation that started before the row was written ages from its start.
    row.operation_started_at = Some(CREATED - day);
    assert_eq!(
        plan_finish(&row, &outcome(false), CREATED).state,
        DeliveryState::Failed
    );
    // A later start does not make the row younger than it is.
    row.operation_started_at = Some(CREATED + day);
    assert_eq!(
        plan_finish(&row, &outcome(false), CREATED + day).state,
        DeliveryState::Failed
    );
}

#[test]
fn a_phase_name_the_engine_does_not_know_is_polled_again_and_not_stored() {
    let mut row = row(Destination::Marmot);
    row.attempt_count = 3;

    let plan = plan_finish(
        &row,
        &DeliveryOutcome {
            message_phase: Some("teleported".to_string()),
            push_phase: Some("relay_accepted".to_string()),
            ..outcome(true)
        },
        CREATED + 10,
    );

    assert_eq!(plan.state, DeliveryState::Retrying);
    assert_eq!(plan.attempt_count, 3, "a poll is not an attempt");
    assert_eq!(plan.next_attempt_at, CREATED + 10 + 60_000);
    assert_eq!(plan.error.as_deref(), Some("unknown_transport_state"));
    assert_eq!((plan.message_phase, plan.push_phase), (None, None));
    assert_eq!(plan.counters, AuthoritativeCounters::unknown());
    assert!(!plan.accepted);
}

#[test]
fn an_accepted_marmot_message_waits_for_its_push_unless_the_row_is_settled() {
    let mut row = row(Destination::Marmot);
    let accepted = DeliveryOutcome {
        message_phase: Some("relay_accepted".to_string()),
        ..outcome(true)
    };

    let waiting = plan_finish(&row, &accepted, CREATED + 10);
    assert_eq!(waiting.state, DeliveryState::Retrying);
    assert_eq!(waiting.attempt_count, 0);
    assert_eq!(waiting.next_attempt_at, CREATED + 10 + 15_000);
    assert_eq!(waiting.message_phase, Some("relay_accepted"));
    assert!(!waiting.accepted);

    row.transport_disposition = Some("settled".to_string());
    let settled = plan_finish(&row, &accepted, CREATED + 10);
    assert_eq!(settled.state, DeliveryState::RelayAccepted);
    assert_eq!(settled.attempt_count, 1);
    assert!(settled.accepted);

    // After fifteen minutes the push is no longer waited for.
    row.transport_disposition = None;
    let aged = plan_finish(&row, &accepted, CREATED + 900_000);
    assert_eq!(aged.state, DeliveryState::RelayAccepted);
}

#[test]
fn a_marmot_operation_decides_the_retry_from_its_own_counters() {
    let row = row(Destination::Marmot);
    let pending = |reconciles: i64, retry_after: Option<i64>| {
        answered(json!({
            "operationId": "alt_1",
            "projectId": "smartflowsocial",
            "messageState": "accepted_pending",
            "disposition": "reconcile",
            "messageReconcileAttempts": reconciles,
            "retryAfterMs": retry_after,
        }))
    };

    let third = plan_finish(&row, &pending(3, None), CREATED + 10);
    assert_eq!(third.state, DeliveryState::Retrying);
    assert_eq!(third.attempt_count, 0);
    assert_eq!(third.next_attempt_at, CREATED + 10 + 120_000);
    assert_eq!(third.message_phase, Some("accepted_pending"));
    assert_eq!(third.counters.message_reconciles, Some(3));

    // The sender's own delay is used when it gives one.
    let asked = plan_finish(&row, &pending(3, Some(20_000)), CREATED + 10);
    assert_eq!(asked.next_attempt_at, CREATED + 10 + 20_000);

    let spent = plan_finish(&row, &pending(8, None), CREATED + 10);
    assert_eq!(spent.state, DeliveryState::Failed);
    assert_eq!(spent.error.as_deref(), Some("reconciliation_window"));
}

#[test]
fn a_settled_marmot_operation_is_accepted_only_when_the_message_was() {
    let row = row(Destination::Marmot);
    let settled = |message: &str, push: &str| {
        answered(json!({
            "operationId": "alt_1",
            "projectId": "smartflowsocial",
            "messageState": message,
            "pushState": push,
            "disposition": "settled",
        }))
    };

    let delivered = plan_finish(&row, &settled("relay_accepted", "relay_accepted"), CREATED);
    assert_eq!(delivered.state, DeliveryState::RelayAccepted);
    assert_eq!(delivered.push_phase, Some("relay_accepted"));
    assert!(delivered.accepted);

    // A push that failed for good does not undo an accepted message.
    let unpushed = plan_finish(
        &row,
        &settled("relay_accepted", "terminal_failure"),
        CREATED,
    );
    assert_eq!(unpushed.state, DeliveryState::RelayAccepted);
    assert_eq!(unpushed.push_phase, Some("terminal_failure"));

    let rejected = plan_finish(&row, &settled("rejected", "not_attempted"), CREATED);
    assert_eq!(rejected.state, DeliveryState::Failed);
    assert!(!rejected.accepted);
}

#[test]
fn a_marmot_answer_for_another_message_is_replaced_by_the_stored_evidence() {
    let mut row = row(Destination::Marmot);
    row.message_event_id = Some("a".repeat(64));
    row.message_state = Some("relay_accepted".to_string());
    row.push_state = Some("pending".to_string());
    let mut incoming = answered(json!({
        "operationId": "alt_1",
        "projectId": "smartflowsocial",
        "messageState": "relay_accepted",
        "messageEventId": "b".repeat(64),
        "pushState": "relay_accepted",
        "disposition": "settled",
    }));
    incoming.terminal = true;

    merge_marmot_observation(&row, &mut incoming);

    assert!(incoming.operation.is_none());
    assert_eq!(
        incoming.error.as_deref(),
        Some("message_event_identity_conflict")
    );
    assert_eq!(incoming.message_event_id, row.message_event_id);
    assert_eq!(incoming.message_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(incoming.push_phase.as_deref(), Some("pending"));
    assert!(incoming.accepted, "the stored message was accepted");
    assert!(!incoming.terminal);
}

#[test]
fn an_older_or_weaker_marmot_answer_does_not_replace_what_is_stored() {
    let mut row = row(Destination::Marmot);
    row.message_state = Some("relay_accepted".to_string());
    row.push_state = Some("relay_accepted".to_string());
    row.transport_updated_at = Some(CREATED + 500);

    // Older than the stored observation.
    let mut stale = answered(json!({
        "messageState": "relay_accepted",
        "pushState": "pending",
        "updatedAtMs": CREATED + 499,
    }));
    merge_marmot_observation(&row, &mut stale);
    assert!(stale.operation.is_none());
    assert_eq!(stale.push_phase.as_deref(), Some("relay_accepted"));
    assert_eq!(stale.error, None);

    // Newer, but it no longer reports the message as accepted.
    let mut weaker = answered(json!({
        "messageState": "accepted_pending",
        "updatedAtMs": CREATED + 501,
    }));
    merge_marmot_observation(&row, &mut weaker);
    assert!(weaker.operation.is_none());
    assert!(weaker.accepted);
    assert_eq!(weaker.message_phase.as_deref(), Some("relay_accepted"));

    // Newer and consistent: used as it is.
    let mut fresh = answered(json!({
        "messageState": "relay_accepted",
        "pushState": "relay_accepted",
        "updatedAtMs": CREATED + 501,
    }));
    merge_marmot_observation(&row, &mut fresh);
    assert!(fresh.operation.is_some());
}

#[test]
fn a_suppressed_row_keeps_an_accepted_message_as_accepted() {
    let mut row = row(Destination::Marmot);
    assert_eq!(terminal_delivery_state(&row), DeliveryState::Failed);

    row.message_phase = Some("relay_accepted".to_string());
    assert_eq!(terminal_delivery_state(&row), DeliveryState::RelayAccepted);

    // The normalized state wins over the phase the transport last reported.
    row.message_state = Some("accepted_pending".to_string());
    assert_eq!(terminal_delivery_state(&row), DeliveryState::Failed);
}

#[test]
fn telegram_is_not_configured_without_a_bot_token() {
    let none = |_: &str| String::new();
    let token = |key: &str| {
        if key == "TELEGRAM_BOT_TOKEN" {
            "token".to_string()
        } else {
            String::new()
        }
    };

    assert_eq!(
        availability_for(&none, Destination::Telegram, "orders"),
        TransportAvailability::NotConfigured
    );
    assert_eq!(
        availability_for(&token, Destination::Telegram, "orders"),
        TransportAvailability::Ready
    );
    for destination in [Destination::Nostr, Destination::Marmot] {
        assert_eq!(
            availability_for(&none, destination, "orders"),
            TransportAvailability::Ready
        );
    }
}

#[test]
fn a_webhook_is_configured_per_project() {
    let get = |key: &str| {
        if key == "WEBHOOKS" {
            r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#
                .to_string()
        } else {
            String::new()
        }
    };

    assert_eq!(
        availability_for(&get, Destination::Webhook, "orders"),
        TransportAvailability::Ready
    );
    assert_eq!(
        availability_for(&get, Destination::Webhook, "billing"),
        TransportAvailability::NotConfigured
    );
}

/// Claims the one queued row and applies `policy` to it.
async fn applied(
    store: &SqliteStore,
    policy: QueuedTransport,
    token_override: Option<&str>,
) -> bool {
    let get = |_: &str| String::new();
    let settings = load_settings(get);
    let clock = ManualClock::new(CREATED + 100);
    let claimed = store
        .claim_outbox(&OutboxClaim {
            now: CREATED + 100,
            claim_until: CREATED + 10_000,
            destination: None,
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap()
        .pop()
        .expect("a claimed row");
    let token = token_override
        .map(str::to_string)
        .or_else(|| claimed.claim_token.clone())
        .unwrap();
    apply_policy(
        &Engine {
            store,
            settings: &settings,
            get: &get,
            notifier: &Unused,
            clock: &clock,
        },
        &claimed,
        &token,
        CREATED + 100,
        policy,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_deferred_row_is_released_for_a_minute_without_using_an_attempt() {
    let store = SqliteStore::memory().unwrap();
    queued(&store, Destination::Nostr);

    assert!(!applied(&store, QueuedTransport::Defer, None).await);

    let row = store.read_outbox_row("alt_1").unwrap().unwrap();
    assert_eq!(row.state, DeliveryState::Retrying);
    assert_eq!(row.attempt_count, 0);
    assert_eq!(row.next_attempt_at, CREATED + 100 + 60_000);
    assert_eq!(row.last_error.as_deref(), Some("transport_unavailable"));
    assert_eq!(row.claim_token, None);
}

#[tokio::test]
async fn a_suppressed_row_is_failed_without_being_sent() {
    let store = SqliteStore::memory().unwrap();
    queued(&store, Destination::Nostr);

    assert!(!applied(&store, QueuedTransport::Suppress, None).await);

    let row = store.read_outbox_row("alt_1").unwrap().unwrap();
    assert_eq!(row.state, DeliveryState::Failed);
    assert_eq!(row.attempt_count, 0);
    assert_eq!(row.last_error.as_deref(), Some("transport_disabled"));
}

#[tokio::test]
async fn a_row_is_sent_only_while_its_claim_is_still_held() {
    let store = SqliteStore::memory().unwrap();
    queued(&store, Destination::Nostr);
    assert!(applied(&store, QueuedTransport::Deliver, None).await);
    let held = store.read_outbox_row("alt_1").unwrap().unwrap();
    // The claim now lasts for the send, not only for the pass that took it.
    assert_eq!(held.claim_until, Some(CREATED + 100 + 120_000));

    let store = SqliteStore::memory().unwrap();
    queued(&store, Destination::Nostr);
    assert!(!applied(&store, QueuedTransport::Deliver, Some("another-claim")).await);
    let lost = store.read_outbox_row("alt_1").unwrap().unwrap();
    // Nothing is written for a row another runtime now holds.
    assert_eq!(lost.claim_until, Some(CREATED + 10_000));
    assert_eq!(lost.attempt_count, 0);
    assert_eq!(lost.last_error, None);
}
