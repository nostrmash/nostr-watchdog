//! Alert delivery through the public dispatch entry points, with a scripted
//! transport and a real SQLite store.

use std::collections::VecDeque;
use std::sync::Mutex;

use rusqlite::Connection;
use serde_json::json;
use watchdog_core::clock::{Clock, ManualClock};
use watchdog_core::delivery::{operation_from_transport, TransportOrigin};
use watchdog_core::domain::{AlertClass, AlertDraft, DeliveryState, Destination, Severity};
use watchdog_core::settings::load_settings;
use watchdog_engine::{
    dispatch_due, dispatch_transport, settle_due, DeliveryOutcome, Dispatch, DispatchKind, Engine,
    Notifier,
};
use watchdog_store::{OutboxRow, SqliteStore};

const NOW: i64 = 1_700_000_000_000;
const DAY: i64 = 86_400_000;

type Vars<'a> = &'a [(&'a str, &'a str)];

const TELEGRAM: [(&str, &str); 2] = [
    ("TELEGRAM_BOT_TOKEN", "fixture"),
    ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"1"}"#),
];

/// Critical Nostr and Marmot pages fall back to Telegram.
const FALLBACK: [(&str, &str); 4] = [
    ("TELEGRAM_BOT_TOKEN", "fixture"),
    ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"1"}"#),
    ("TELEGRAM_CRITICAL_MODE", "nostr_fallback"),
    ("ENABLE_MARMOT", "true"),
];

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

fn refused(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        error: Some(error.to_string()),
        failed_relays: vec!["wss://relay.example".to_string()],
        ..outcome(false)
    }
}

fn terminal(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        terminal: true,
        ..refused(error)
    }
}

/// A Marmot answer as the Cloudflare sender reports it.
fn marmot(body: serde_json::Value) -> DeliveryOutcome {
    let operation = operation_from_transport(&body, TransportOrigin::CloudflareObject);
    DeliveryOutcome {
        accepted: operation.message.map(|state| state.as_str()) == Some("relay_accepted"),
        message_event_id: operation.message_event_id.clone(),
        operation: Some(operation),
        ..outcome(false)
    }
}

/// A store on disk, a second connection for rows the API cannot write, a
/// clock, and a transport that answers from a script.
struct Fixture {
    dir: std::path::PathBuf,
    store: SqliteStore,
    sql: Connection,
    clock: ManualClock,
    replies: Mutex<VecDeque<DeliveryOutcome>>,
    sent: Mutex<Vec<(Destination, String)>>,
    /// How long each send takes on the clock.
    send_ms: i64,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
        let file = dir.join("test.sqlite");
        let store = SqliteStore::open(&file).unwrap();
        let sql = Connection::open(&file).unwrap();
        Self {
            dir,
            store,
            sql,
            clock: ManualClock::new(NOW),
            replies: Mutex::default(),
            sent: Mutex::default(),
            send_ms: 0,
        }
    }

    fn reply(&self, outcome: DeliveryOutcome) {
        self.replies.lock().unwrap().push_back(outcome);
    }

    fn answer(&self, destination: Destination, row: &OutboxRow) -> DeliveryOutcome {
        self.sent
            .lock()
            .unwrap()
            .push((destination, row.id.clone()));
        self.clock.advance(self.send_ms);
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("an unscripted send of {}", row.id))
    }

    fn sent(&self) -> Vec<(Destination, String)> {
        self.sent.lock().unwrap().clone()
    }

    fn queue(&self, id: &str, destination: Destination, severity: Severity) {
        self.queue_as(id, destination, severity, AlertClass::Outage, self.now());
    }

    fn queue_as(
        &self,
        id: &str,
        destination: Destination,
        severity: Severity,
        alert_class: AlertClass,
        created: i64,
    ) {
        self.store
            .insert_alert(
                &AlertDraft {
                    id: id.to_string(),
                    alert_class,
                    incident_id: Some(format!("inc_{id}")),
                    monitor_id: "sfs-web".to_string(),
                    project_id: "smartflowsocial".to_string(),
                    dedupe_key: bound_dedupe(&format!("incident:inc_{id}:open"), destination),
                    destination,
                    severity,
                    text: format!("🔴 Critical outage · SmartFlowSocial app readiness\n{id}"),
                },
                created,
            )
            .unwrap();
    }

    fn row(&self, id: &str) -> OutboxRow {
        self.store.read_outbox_row(id).unwrap().expect("the row")
    }

    /// Every row as `(id, destination, state)`, oldest first.
    fn rows(&self) -> Vec<(String, String, String)> {
        let mut statement = self
            .sql
            .prepare("SELECT id, destination, state FROM alert_outbox ORDER BY created_at, rowid")
            .unwrap();
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    /// The Telegram fallback rows as `(id, dedupe key, state)`.
    fn fallbacks(&self) -> Vec<(String, String, String)> {
        let mut statement = self
            .sql
            .prepare(
                "SELECT id, dedupe_key, state FROM alert_outbox
                 WHERE destination = 'telegram' AND dedupe_key LIKE 'fallback:%' ORDER BY rowid",
            )
            .unwrap();
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn now(&self) -> i64 {
        self.clock.unix_ms()
    }

    /// One pass over every transport, as the Worker's scheduled run makes it.
    async fn pass(&self, vars: Vars<'_>) {
        let get = |key: &str| get(vars, key);
        dispatch_due(
            &Engine {
                store: &self.store,
                settings: &load_settings(get),
                get: &get,
                notifier: self,
                clock: &self.clock,
            },
            "test",
        )
        .await
        .unwrap();
    }

    /// One pass for one transport, as a native delivery loop makes it.
    async fn transport(&self, vars: Vars<'_>, dispatch: Dispatch<'_>) {
        let get = |key: &str| get(vars, key);
        dispatch_transport(
            &Engine {
                store: &self.store,
                settings: &load_settings(get),
                get: &get,
                notifier: self,
                clock: &self.clock,
            },
            &dispatch,
        )
        .await
        .unwrap();
    }

    async fn settle(&self, vars: Vars<'_>) {
        let get = |key: &str| get(vars, key);
        settle_due(&self.store, &load_settings(get), &get, &self.clock)
            .await
            .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Notifier for Fixture {
    async fn deliver_nostr(&self, row: &OutboxRow, _: &str) -> DeliveryOutcome {
        self.answer(Destination::Nostr, row)
    }
    async fn deliver_marmot(&self, row: &OutboxRow, _: &str) -> DeliveryOutcome {
        self.answer(Destination::Marmot, row)
    }
    async fn deliver_telegram(&self, row: &OutboxRow) -> DeliveryOutcome {
        self.answer(Destination::Telegram, row)
    }
}

fn bound_dedupe(head: &str, destination: Destination) -> String {
    if destination == Destination::Telegram {
        let fingerprint = watchdog_core::settings::telegram_route_fingerprint(
            r#"{"smartflowsocial":"1"}"#,
            "smartflowsocial",
        )
        .expect("chat");
        return format!("{head}:telegram:{fingerprint}");
    }
    format!("{head}:{}", destination.as_str())
}

fn telegram_fallback(logical: &str) -> String {
    bound_dedupe(&format!("fallback:{logical}"), Destination::Telegram)
}

fn get(vars: Vars<'_>, key: &str) -> String {
    vars.iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
        .unwrap_or_default()
        .into()
}

fn nostr(max_critical: usize, max_other: usize, deadline_ms: i64) -> Dispatch<'static> {
    Dispatch {
        destination: Destination::Nostr,
        max_critical,
        max_other,
        deadline_ms,
        kind: DispatchKind::Delivery,
        runtime_id: "test",
    }
}

#[tokio::test]
async fn an_accepted_page_is_sent_once() {
    let fixture = Fixture::new();
    fixture.queue("page", Destination::Telegram, Severity::Critical);
    fixture.reply(outcome(true));

    fixture.pass(&TELEGRAM).await;
    fixture.pass(&TELEGRAM).await;

    assert_eq!(
        fixture.sent(),
        [(Destination::Telegram, "page".to_string())]
    );
    let row = fixture.row("page");
    assert_eq!(row.state, DeliveryState::RelayAccepted);
    assert_eq!(row.attempt_count, 1);
    assert_eq!(row.last_error, None);
    assert_eq!(row.claim_token, None);
}

#[tokio::test]
async fn a_refused_send_is_retried_after_its_backoff_and_not_before() {
    let fixture = Fixture::new();
    fixture.queue("notice", Destination::Nostr, Severity::Warning);
    fixture.reply(refused("relay_timeout"));

    fixture.pass(&[]).await;

    let waiting = fixture.row("notice");
    assert_eq!(waiting.state, DeliveryState::Retrying);
    assert_eq!(waiting.attempt_count, 1);
    assert_eq!(waiting.next_attempt_at, NOW + 30_000);
    assert_eq!(waiting.last_error.as_deref(), Some("relay_timeout"));
    assert_eq!(
        waiting.failed_relays.as_deref(),
        Some(r#"["wss://relay.example"]"#)
    );
    // A warning has no Telegram fallback.
    assert!(fixture.fallbacks().is_empty());

    fixture.clock.set(NOW + 29_999);
    fixture.pass(&[]).await;
    assert_eq!(
        fixture.sent().len(),
        1,
        "sent again before the backoff ended"
    );

    fixture.clock.set(NOW + 30_000);
    fixture.reply(DeliveryOutcome {
        accepted_relays: vec!["wss://relay.example".to_string()],
        ..outcome(true)
    });
    fixture.pass(&[]).await;

    let delivered = fixture.row("notice");
    assert_eq!(delivered.state, DeliveryState::RelayAccepted);
    assert_eq!(delivered.attempt_count, 2);
    assert_eq!(delivered.last_error, None);
    assert_eq!(
        delivered.accepted_relays.as_deref(),
        Some(r#"["wss://relay.example"]"#)
    );
}

#[tokio::test]
async fn a_send_that_keeps_failing_stops_at_the_attempt_budget() {
    let fixture = Fixture::new();
    fixture.queue("notice", Destination::Nostr, Severity::Warning);

    for _ in 0..8 {
        fixture.reply(refused("relay_timeout"));
        fixture.pass(&[]).await;
        fixture.clock.advance(3_600_000);
    }
    // Nothing is scripted for a ninth send: a failed row is not claimed again.
    fixture.pass(&[]).await;

    let row = fixture.row("notice");
    assert_eq!(row.state, DeliveryState::Failed);
    assert_eq!(row.attempt_count, 8);
    assert_eq!(fixture.sent().len(), 8);
}

#[tokio::test]
async fn critical_rows_go_first_and_a_pass_sends_no_more_than_it_was_given() {
    let fixture = Fixture::new();
    for (id, severity) in [
        ("warning-1", Severity::Warning),
        ("critical-1", Severity::Critical),
        ("warning-2", Severity::Warning),
        ("critical-2", Severity::Critical),
        ("critical-3", Severity::Critical),
    ] {
        fixture.queue(id, Destination::Nostr, severity);
        fixture.clock.advance(1);
    }
    for _ in 0..3 {
        fixture.reply(outcome(true));
    }

    fixture
        .transport(&[], nostr(2, 1, fixture.now() + 15_000))
        .await;

    let sent: Vec<String> = fixture.sent().into_iter().map(|(_, id)| id).collect();
    assert_eq!(sent, ["critical-1", "critical-2", "warning-1"]);
    assert_eq!(fixture.row("critical-3").state, DeliveryState::Queued);
    assert_eq!(fixture.row("warning-2").state, DeliveryState::Queued);
}

#[tokio::test]
async fn a_route_that_is_switched_off_fails_the_row_without_sending_it() {
    let fixture = Fixture::new();
    fixture.queue("notice", Destination::Nostr, Severity::Warning);
    fixture.queue("page", Destination::Telegram, Severity::Critical);

    // The project's NIP-17 route is off, and Telegram has no bot token.
    fixture
        .pass(&[("NOTIFY_SMARTFLOWSOCIAL_NIP17", "off")])
        .await;

    assert!(fixture.sent().is_empty());
    for id in ["notice", "page"] {
        let row = fixture.row(id);
        assert_eq!(row.state, DeliveryState::Failed, "{id}");
        assert_eq!(row.attempt_count, 0, "{id}");
        assert_eq!(
            row.last_error.as_deref(),
            Some("transport_disabled"),
            "{id}"
        );
    }
    assert_eq!(fixture.rows().len(), 2, "a fallback was queued");
}

#[tokio::test]
async fn a_critical_page_on_a_disabled_transport_moves_to_telegram() {
    let fixture = Fixture::new();
    fixture.queue("page", Destination::Nostr, Severity::Critical);
    fixture.queue_as(
        "probe",
        Destination::Nostr,
        Severity::Critical,
        AlertClass::Test,
        NOW,
    );
    let mut vars = FALLBACK.to_vec();
    vars.push(("EMERGENCY_DISABLE_NIP17", "true"));

    fixture.pass(&vars).await;

    assert!(fixture.sent().is_empty(), "the disabled transport was used");
    assert_eq!(fixture.row("page").state, DeliveryState::Failed);
    assert_eq!(
        fixture.row("page").last_error.as_deref(),
        Some("transport_disabled")
    );
    // A test alert is reported as failed. It never pages another transport.
    assert_eq!(fixture.row("probe").state, DeliveryState::Failed);
    let fallbacks = fixture.fallbacks();
    assert_eq!(fallbacks.len(), 1, "{fallbacks:?}");
    let (id, dedupe, state) = &fallbacks[0];
    assert_eq!(dedupe, &telegram_fallback("incident:inc_page:open"));
    assert_eq!(state, "queued");
    let fallback = fixture.row(id);
    assert_eq!(fallback.severity, Severity::Critical);
    assert_eq!(fallback.incident_id.as_deref(), Some("inc_page"));
    assert_eq!(
        fallback.payload_text,
        "🔴 Critical outage · SmartFlowSocial app readiness\nSmartFlowSocial\nIncident · inc_page"
    );

    fixture.reply(outcome(true));
    fixture.pass(&vars).await;
    assert_eq!(fixture.sent(), [(Destination::Telegram, id.clone())]);
    assert_eq!(fixture.row(id).state, DeliveryState::RelayAccepted);
}

#[tokio::test]
async fn an_emergency_switch_ends_a_waiting_retry_at_once() {
    let fixture = Fixture::new();
    fixture.queue("notice", Destination::Nostr, Severity::Warning);
    fixture.reply(refused("relay_timeout"));
    fixture.pass(&[]).await;
    assert_eq!(fixture.row("notice").next_attempt_at, NOW + 30_000);

    // One second later the operator disables the transport.
    fixture.clock.set(NOW + 1_000);
    fixture.pass(&[("EMERGENCY_DISABLE_NIP17", "true")]).await;

    let row = fixture.row("notice");
    assert_eq!(row.state, DeliveryState::Failed);
    assert_eq!(row.last_error.as_deref(), Some("transport_disabled"));
    assert_eq!(fixture.sent().len(), 1);
}

#[tokio::test]
async fn a_critical_page_that_is_not_delivered_queues_one_telegram_fallback() {
    let fixture = Fixture::new();
    fixture.queue("page", Destination::Nostr, Severity::Critical);

    // The first refusal already leaves the page undelivered.
    fixture.reply(refused("relay_timeout"));
    fixture
        .transport(&FALLBACK, nostr(1, 0, NOW + 15_000))
        .await;
    assert_eq!(fixture.row("page").state, DeliveryState::Retrying);
    assert_eq!(fixture.fallbacks().len(), 1);

    // A later failure of the same page does not page Telegram again.
    fixture.clock.set(NOW + 30_000);
    fixture.reply(terminal("recipient_invalid"));
    fixture
        .transport(&FALLBACK, nostr(1, 0, fixture.now() + 15_000))
        .await;
    assert_eq!(fixture.row("page").state, DeliveryState::Failed);
    assert_eq!(fixture.fallbacks().len(), 1);
}

#[tokio::test]
async fn two_transports_failing_for_one_incident_share_one_fallback() {
    let fixture = Fixture::new();
    for destination in [Destination::Nostr, Destination::Marmot] {
        fixture
            .store
            .insert_alert(
                &AlertDraft {
                    id: format!("page-{}", destination.as_str()),
                    alert_class: AlertClass::Outage,
                    incident_id: Some("inc_1".to_string()),
                    monitor_id: "sfs-web".to_string(),
                    project_id: "smartflowsocial".to_string(),
                    dedupe_key: format!("incident:inc_1:open:{}", destination.as_str()),
                    destination,
                    severity: Severity::Critical,
                    text: "🔴 Critical outage · SmartFlowSocial app readiness".to_string(),
                },
                NOW,
            )
            .unwrap();
    }
    fixture.reply(terminal("recipient_invalid"));
    fixture.reply(terminal("group_missing"));

    fixture.pass(&FALLBACK).await;

    assert_eq!(
        fixture.sent(),
        [
            (Destination::Nostr, "page-nostr".to_string()),
            (Destination::Marmot, "page-marmot".to_string()),
        ]
    );
    let fallbacks = fixture.fallbacks();
    assert_eq!(fallbacks.len(), 1, "{fallbacks:?}");
    assert_eq!(fallbacks[0].1, telegram_fallback("incident:inc_1:open"));
}

#[tokio::test]
async fn a_delivered_critical_page_queues_no_fallback() {
    let fixture = Fixture::new();
    fixture.queue("page", Destination::Nostr, Severity::Critical);
    fixture.reply(outcome(true));

    fixture
        .transport(&FALLBACK, nostr(1, 0, NOW + 15_000))
        .await;

    assert_eq!(fixture.row("page").state, DeliveryState::RelayAccepted);
    assert!(fixture.fallbacks().is_empty());
}

#[tokio::test]
async fn an_accepted_marmot_message_is_reconciled_by_the_push_pass_until_it_settles() {
    let fixture = Fixture::new();
    let vars: Vars = &[("ENABLE_MARMOT", "true")];
    let event = "c".repeat(64);
    fixture.queue("page", Destination::Marmot, Severity::Critical);
    let answer = |push: &str, disposition: &str| {
        marmot(json!({
            "operationId": "page",
            "projectId": "smartflowsocial",
            "messageState": "relay_accepted",
            "messageEventId": event,
            "pushState": push,
            "disposition": disposition,
            "updatedAtMs": fixture.now(),
        }))
    };

    fixture.reply(answer("pending", "reconcile"));
    fixture.pass(vars).await;

    let waiting = fixture.row("page");
    assert_eq!(waiting.state, DeliveryState::Retrying);
    assert_eq!(waiting.attempt_count, 0, "a poll used an attempt");
    assert_eq!(waiting.next_attempt_at, NOW + 15_000);
    assert_eq!(waiting.message_state.as_deref(), Some("relay_accepted"));
    assert_eq!(waiting.push_state.as_deref(), Some("pending"));
    assert_eq!(waiting.message_event_id.as_deref(), Some(event.as_str()));
    assert_eq!(waiting.transport_disposition.as_deref(), Some("reconcile"));

    // Before the retry is due neither pass touches the row.
    fixture.clock.set(NOW + 14_999);
    fixture.pass(vars).await;
    assert_eq!(fixture.sent().len(), 1);

    fixture.clock.set(NOW + 15_000);
    fixture.reply(answer("relay_accepted", "settled"));
    fixture.pass(vars).await;

    assert_eq!(fixture.sent().len(), 2);
    let settled = fixture.row("page");
    assert_eq!(settled.state, DeliveryState::RelayAccepted);
    assert_eq!(settled.push_state.as_deref(), Some("relay_accepted"));
    assert_eq!(settled.message_event_id.as_deref(), Some(event.as_str()));
    assert_eq!(settled.transport_disposition.as_deref(), Some("settled"));
}

#[tokio::test]
async fn a_marmot_answer_naming_another_message_is_not_recorded() {
    let fixture = Fixture::new();
    let vars: Vars = &[("ENABLE_MARMOT", "true")];
    fixture.queue("page", Destination::Marmot, Severity::Critical);
    let answer = |event: String| {
        marmot(json!({
            "operationId": "page",
            "projectId": "smartflowsocial",
            "messageState": "relay_accepted",
            "messageEventId": event,
            "pushState": "pending",
            "disposition": "reconcile",
        }))
    };
    fixture.reply(answer("c".repeat(64)));
    fixture.pass(vars).await;

    fixture.clock.set(NOW + 15_000);
    let mut conflicting = answer("d".repeat(64));
    conflicting.operation.as_mut().unwrap().push =
        watchdog_core::delivery::PushState::parse("relay_accepted");
    fixture.reply(conflicting);
    fixture.pass(vars).await;

    let row = fixture.row("page");
    assert_eq!(row.message_event_id, Some("c".repeat(64)));
    assert_eq!(
        row.last_error.as_deref(),
        Some("message_event_identity_conflict")
    );
    // The conflicting answer's push result is not believed either.
    assert_eq!(row.push_state.as_deref(), Some("pending"));
    assert_eq!(row.state, DeliveryState::Retrying);
}

#[tokio::test]
async fn a_pass_with_too_little_time_or_with_alerts_off_sends_nothing() {
    let fixture = Fixture::new();
    fixture.queue("page", Destination::Nostr, Severity::Critical);

    fixture.transport(&[], nostr(2, 1, NOW + 1_499)).await;
    fixture
        .transport(&[("ALERTS_ENABLED", "false")], nostr(2, 1, NOW + 15_000))
        .await;
    fixture.pass(&[("ALERTS_ENABLED", "false")]).await;

    assert!(fixture.sent().is_empty());
    let row = fixture.row("page");
    assert_eq!(row.state, DeliveryState::Queued);
    assert_eq!(row.claim_token, None);
}

#[tokio::test]
async fn a_row_claimed_too_late_to_start_is_released_unused() {
    let mut fixture = Fixture::new();
    fixture.send_ms = 800;
    fixture.queue("page", Destination::Nostr, Severity::Critical);
    fixture.queue("warning-1", Destination::Nostr, Severity::Warning);
    fixture.clock.advance(1);
    fixture.queue("warning-2", Destination::Nostr, Severity::Warning);
    let started = fixture.now();
    fixture.reply(outcome(true));
    fixture.reply(outcome(true));

    // Two sends of 800 ms end after the 1.5 s the pass was given.
    fixture.transport(&[], nostr(1, 2, started + 1_500)).await;

    let sent: Vec<String> = fixture.sent().into_iter().map(|(_, id)| id).collect();
    assert_eq!(sent, ["page", "warning-1"]);
    let released = fixture.row("warning-2");
    assert_eq!(released.state, DeliveryState::Queued);
    assert_eq!(released.attempt_count, 0);
    assert_eq!(released.claim_token, None);
    assert_eq!(released.next_attempt_at, started + 1_600);
}

#[tokio::test]
async fn a_row_left_behind_by_a_send_that_overran_the_pass_is_sent_by_the_next_one() {
    let mut fixture = Fixture::new();
    fixture.send_ms = 10_000;
    fixture.queue("first", Destination::Nostr, Severity::Critical);
    fixture.clock.advance(1);
    fixture.queue("second", Destination::Nostr, Severity::Critical);
    fixture.queue("warning", Destination::Nostr, Severity::Warning);
    fixture.reply(outcome(true));

    fixture
        .transport(&[], nostr(2, 1, fixture.now() + 5_000))
        .await;

    assert_eq!(fixture.sent().len(), 1);
    assert_eq!(fixture.row("first").state, DeliveryState::RelayAccepted);
    // The claim on the second row ended with the pass, so nothing was
    // written for it and no attempt was used.
    let waiting = fixture.row("second");
    assert_eq!(waiting.attempt_count, 0);
    assert_eq!(waiting.last_error, None);
    // The pass did not go on to claim other rows.
    assert_eq!(fixture.row("warning").state, DeliveryState::Queued);
    assert_eq!(fixture.row("warning").claim_token, None);

    fixture.send_ms = 0;
    fixture.reply(outcome(true));
    fixture.reply(outcome(true));
    fixture
        .transport(&[], nostr(2, 1, fixture.now() + 15_000))
        .await;
    assert_eq!(fixture.row("second").state, DeliveryState::RelayAccepted);
    assert_eq!(fixture.row("second").attempt_count, 1);
    assert_eq!(fixture.row("warning").state, DeliveryState::RelayAccepted);
}

#[tokio::test]
async fn a_row_older_than_a_day_is_settled_with_a_fallback_and_a_fresh_row_is_left() {
    let fixture = Fixture::new();
    fixture.queue_as(
        "old",
        Destination::Nostr,
        Severity::Critical,
        AlertClass::Outage,
        NOW - DAY - 1,
    );
    fixture.queue_as(
        "old-warning",
        Destination::Nostr,
        Severity::Warning,
        AlertClass::Outage,
        NOW - DAY - 1,
    );
    fixture.queue_as(
        "fresh",
        Destination::Nostr,
        Severity::Critical,
        AlertClass::Outage,
        NOW - DAY,
    );

    fixture.settle(&FALLBACK).await;

    let old = fixture.row("old");
    assert_eq!(old.state, DeliveryState::Failed);
    assert_eq!(old.settled_at, Some(NOW));
    assert_eq!(
        old.terminal_reason.as_deref(),
        Some("reconciliation_window")
    );
    assert_eq!(fixture.row("old-warning").state, DeliveryState::Failed);
    let fresh = fixture.row("fresh");
    assert_eq!(fresh.state, DeliveryState::Queued);
    assert_eq!(fresh.settled_at, None);
    // Only the critical page reaches Telegram.
    let fallbacks = fixture.fallbacks();
    assert_eq!(fallbacks.len(), 1, "{fallbacks:?}");
    assert_eq!(fallbacks[0].1, telegram_fallback("incident:inc_old:open"));

    // Settling again changes nothing.
    fixture.settle(&FALLBACK).await;
    assert_eq!(fixture.row("old").settled_at, Some(NOW));
    assert_eq!(fixture.fallbacks().len(), 1);
}

#[tokio::test]
async fn a_settled_row_is_not_sent_by_a_later_pass() {
    let fixture = Fixture::new();
    fixture.queue_as(
        "old",
        Destination::Nostr,
        Severity::Warning,
        AlertClass::Outage,
        NOW - DAY - 1,
    );

    // A dispatch pass settles before it claims.
    fixture.pass(&[]).await;

    assert!(fixture.sent().is_empty());
    assert_eq!(fixture.row("old").state, DeliveryState::Failed);
}

#[tokio::test]
async fn a_row_with_an_unknown_name_is_settled_without_a_fallback_and_blocks_nothing() {
    let fixture = Fixture::new();
    for id in ["broken", "old"] {
        fixture.queue_as(
            id,
            Destination::Nostr,
            Severity::Critical,
            AlertClass::Outage,
            NOW - DAY - 2,
        );
    }
    fixture
        .sql
        .execute(
            "UPDATE alert_outbox SET severity = 'urgent', created_at = created_at - 1
             WHERE id = 'broken'",
            [],
        )
        .unwrap();

    fixture.settle(&FALLBACK).await;

    let rows = fixture.rows();
    let state = |id: &str| {
        rows.iter()
            .find(|(row, _, _)| row == id)
            .map(|(_, _, state)| state.as_str())
            .unwrap()
            .to_string()
    };
    assert_eq!(state("broken"), "failed");
    assert_eq!(state("old"), "failed");
    // The fallback belongs to the readable row behind the broken one.
    let fallbacks = fixture.fallbacks();
    assert_eq!(fallbacks.len(), 1, "{fallbacks:?}");
    assert_eq!(fallbacks[0].1, telegram_fallback("incident:inc_old:open"));
}

#[tokio::test]
async fn an_accepted_marmot_message_whose_push_never_resolves_settles_as_delivered() {
    let fixture = Fixture::new();
    let vars: Vars = &[("ENABLE_MARMOT", "true")];
    fixture.queue("page", Destination::Marmot, Severity::Critical);
    fixture.reply(marmot(json!({
        "operationId": "page",
        "projectId": "smartflowsocial",
        "messageState": "relay_accepted",
        "messageEventId": "c".repeat(64),
        "pushState": "pending",
        "disposition": "reconcile",
    })));
    fixture.pass(vars).await;

    // Fifteen minutes after the operation started the push is given up on.
    fixture.clock.set(NOW + 900_001);
    fixture.settle(vars).await;

    let row = fixture.row("page");
    assert_eq!(row.state, DeliveryState::RelayAccepted);
    assert_eq!(row.settled_at, Some(NOW + 900_001));
    assert_eq!(row.push_state.as_deref(), Some("unobservable"));
    assert_eq!(fixture.sent().len(), 1);
}
