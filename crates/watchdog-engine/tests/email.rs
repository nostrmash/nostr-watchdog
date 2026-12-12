//! Email stays off until a project opts in, then one outbox row is submitted
//! and retried without storing the mailbox list or the submission token.

use std::cell::RefCell;
use std::collections::VecDeque;

use serde_json::{json, Value};
use watchdog_core::catalog::Runtime;
use watchdog_core::domain::Destination;
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    dispatch_due, run_check_cycle, DeliveryOutcome, Engine, HttpClient, Notifier, ProbeRequest,
    ProbeResponse, WebhookRequest,
};
use watchdog_store::{OutboxRow, SqliteStore};

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");
const START: i64 = 1_780_000_000_000;
const TOKEN: &str = "email-submit-token-not-in-the-alert";
const MAILBOX: &str = "ops@example.com";

struct World {
    ready: RefCell<bool>,
    answers: RefCell<VecDeque<Result<u16, String>>>,
    posts: RefCell<Vec<WebhookRequest>>,
}

impl World {
    fn new() -> Self {
        Self {
            ready: RefCell::new(true),
            answers: RefCell::default(),
            posts: RefCell::default(),
        }
    }
}

impl HttpClient for World {
    async fn send(&self, _: ProbeRequest) -> Result<ProbeResponse, String> {
        let status = if *self.ready.borrow() {
            "ready"
        } else {
            "down"
        };
        Ok(ProbeResponse {
            status: 200,
            headers: Default::default(),
            body: json!({"status": status}).to_string().into_bytes(),
            too_large: false,
        })
    }
}

impl Notifier for World {
    async fn deliver_nostr(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_marmot(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_telegram(&self, _: &OutboxRow) -> DeliveryOutcome {
        unreachable!()
    }
    async fn post_webhook(&self, request: WebhookRequest) -> Result<u16, String> {
        self.posts.borrow_mut().push(request);
        self.answers.borrow_mut().pop_front().unwrap_or(Ok(202))
    }
}

type Vars<'a> = &'a [(&'a str, &'a str)];

fn get(vars: Vars<'_>, key: &str) -> String {
    if let Some((_, value)) = vars.iter().find(|(name, _)| *name == key) {
        return (*value).to_string();
    }
    match key {
        "ENABLE_ORDERS_API" => "true",
        "ENABLE_NIP17" => "false",
        "ORDERS_READY_URL" => "https://orders.example/ready",
        "OPERATOR_TOKEN" => "operator-token-for-email-tests-0001",
        _ => "",
    }
    .to_string()
}

fn configure() {
    catalog::configure(Some(EXAMPLE), Runtime::Native).unwrap();
}

async fn run(store: &SqliteStore, world: &World, vars: Vars<'_>, from: i64, cycles: i64) -> i64 {
    let get = |key: &str| get(vars, key);
    let settings = load_settings(get);
    let mut now = from;
    for _ in 0..cycles {
        now += 61_000;
        run_check_cycle(
            &Engine {
                store,
                settings: &settings,
                get: &get,
                notifier: world,
                clock: &ManualClock::new(now),
            },
            world,
            now,
            now + 30_000,
        )
        .await
        .unwrap();
    }
    dispatch(store, world, vars, now + 1_000).await;
    now
}

async fn dispatch(store: &SqliteStore, world: &World, vars: Vars<'_>, now: i64) {
    let get = |key: &str| get(vars, key);
    dispatch_due(
        &Engine {
            store,
            settings: &load_settings(get),
            get: &get,
            notifier: world,
            clock: &ManualClock::new(now),
        },
        "test",
    )
    .await
    .unwrap();
}

fn header<'a>(request: &'a WebhookRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.as_str())
}

fn configured() -> Vec<(&'static str, &'static str)> {
    vec![
        ("EMAIL_FROM", "watchdog@example.com"),
        (
            "EMAIL_RECIPIENTS",
            r#"{"orders": ["ops@example.com", "oncall@example.com"]}"#,
        ),
        ("EMAIL_SUBMIT_URL", "https://mail.example/submit"),
        ("EMAIL_SUBMIT_TOKEN", TOKEN),
        ("NOTIFY_ORDERS_EMAIL", "critical"),
    ]
}

#[tokio::test]
async fn an_outage_is_submitted_retried_and_accepted_without_leaking_the_token() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::new();
    let vars = configured();

    let healthy = run(&store, &world, &vars, START, 1).await;
    assert!(world.posts.borrow().is_empty());

    *world.ready.borrow_mut() = false;
    world.answers.borrow_mut().push_back(Ok(503));
    let opened = run(&store, &world, &vars, healthy, 2).await;

    assert_eq!(world.posts.borrow().len(), 1);
    let first = world.posts.borrow()[0].clone();
    assert_eq!(first.url, "https://mail.example/submit");
    let expected_auth = format!("Bearer {TOKEN}");
    assert_eq!(
        header(&first, "authorization"),
        Some(expected_auth.as_str())
    );
    assert!(!first.body.contains(TOKEN));
    let sent: Value = serde_json::from_str(&first.body).unwrap();
    assert_eq!(sent["to"], json!(["ops@example.com", "oncall@example.com"]));
    assert_eq!(sent["from"], "watchdog@example.com");
    let alert_id = sent["id"].as_str().unwrap();
    assert_eq!(header(&first, "x-watchdog-delivery"), Some(alert_id));
    let row = store.read_outbox_row(alert_id).unwrap().unwrap();
    assert_eq!(row.destination, Destination::Email);
    let error = row.last_error.clone().unwrap();
    assert_eq!(error, "email_rejected");
    assert!(!error.contains(MAILBOX));
    assert!(!error.contains(TOKEN));
    assert!(!row.payload_text.contains(MAILBOX));
    assert!(!row.payload_text.contains(TOKEN));
    assert_eq!(
        store.outbox_state(alert_id).unwrap().as_deref(),
        Some("retrying")
    );

    world.answers.borrow_mut().push_back(Ok(202));
    dispatch(&store, &world, &vars, opened + 3_600_000).await;
    assert_eq!(world.posts.borrow().len(), 2);
    assert_eq!(
        store.outbox_state(alert_id).unwrap().as_deref(),
        Some("relay_accepted")
    );
    let settled = store.read_outbox_row(alert_id).unwrap().unwrap();
    assert!(settled.last_error.is_none());
}

#[tokio::test]
async fn email_is_not_queued_until_it_is_configured_and_not_stopped() {
    configure();
    for extra in [
        vec![("EMAIL_FROM", "")],
        vec![("EMERGENCY_DISABLE_EMAIL", "true")],
    ] {
        let store = SqliteStore::memory().unwrap();
        let world = World::new();
        let mut vars = configured();
        if extra[0].0 == "EMAIL_FROM" {
            vars.retain(|(name, _)| *name != "EMAIL_FROM");
        } else {
            vars.extend(extra);
        }
        let healthy = run(&store, &world, &vars, START, 1).await;
        *world.ready.borrow_mut() = false;
        run(&store, &world, &vars, healthy, 2).await;
        assert!(world.posts.borrow().is_empty());
    }
}
