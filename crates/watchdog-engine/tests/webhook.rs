//! The webhook transport, from an incident to the request a receiver gets.

use std::cell::RefCell;
use std::collections::VecDeque;

use serde_json::{json, Value};
use watchdog_core::catalog::Runtime;
use watchdog_core::crypto::verify_hmac_sha256;
use watchdog_core::domain::Destination;
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    dispatch_due, handle, run_check_cycle, ApiRequest, DeliveryOutcome, Engine, HttpClient,
    Notifier, ProbeRequest, ProbeResponse, WebhookRequest,
};
use watchdog_store::{ClaimKind, OutboxClaim, OutboxRow, SqliteStore};

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");
const SECRET: &str = "public-webhook-test-vector-key-0001";
const START: i64 = 1_780_000_000_000;

/// The readiness endpoint, and the receiver the webhook posts to.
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
        self.answers.borrow_mut().pop_front().unwrap_or(Ok(204))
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
        "OPERATOR_TOKEN" => "operator-token-for-webhook-tests-0001",
        _ => "",
    }
    .to_string()
}

fn configure() {
    catalog::configure(Some(EXAMPLE), Runtime::Native).unwrap();
}

/// Runs `cycles` check cycles a minute apart, then one dispatch pass.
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

fn body(request: &WebhookRequest) -> Value {
    serde_json::from_str(&request.body).unwrap()
}

/// The webhook rows still waiting to be delivered.
fn waiting(store: &SqliteStore, now: i64) -> Vec<OutboxRow> {
    store
        .claim_outbox(&OutboxClaim {
            now,
            claim_until: now + 1,
            destination: Some(Destination::Webhook),
            limit: 10,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "inspect",
        })
        .unwrap()
}

#[tokio::test]
async fn an_incident_and_its_recovery_are_posted_signed_to_the_project_webhook() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::new();
    let vars: Vars = &[
        (
            "WEBHOOKS",
            r#"{"orders": "https://hooks.example.com/alerts"}"#,
        ),
        ("WEBHOOK_SIGNING_SECRET", SECRET),
    ];

    let healthy = run(&store, &world, vars, START, 1).await;
    assert!(world.posts.borrow().is_empty());

    // The receiver is down for the first attempt.
    *world.ready.borrow_mut() = false;
    world
        .answers
        .borrow_mut()
        .extend([Ok(503), Err("webhook_timeout".to_string())]);
    let opened = run(&store, &world, vars, healthy, 2).await;

    let first = world.posts.borrow()[0].clone();
    assert_eq!(world.posts.borrow().len(), 1);
    assert_eq!(first.url, "https://hooks.example.com/alerts");
    let sent = body(&first);
    let alert_id = sent["id"].as_str().unwrap().to_string();
    assert_eq!(
        store.outbox_state(&alert_id).unwrap().as_deref(),
        Some("retrying")
    );
    assert_eq!(
        store
            .read_outbox_row(&alert_id)
            .unwrap()
            .unwrap()
            .last_error
            .as_deref(),
        Some("webhook_rejected")
    );
    assert_eq!(sent["version"], 1);
    assert_eq!(sent["event"], "outage");
    assert_eq!(sent["severity"], "critical");
    assert_eq!(sent["project"], json!({"id": "orders", "name": "Orders"}));
    assert_eq!(
        sent["monitor"],
        json!({"id": "orders-api", "name": "Orders API readiness"})
    );
    let incident = sent["incidentId"].as_str().unwrap().to_string();
    assert!(sent["text"]
        .as_str()
        .unwrap()
        .contains("Orders API readiness"));
    let timestamp = header(&first, "x-watchdog-timestamp").unwrap();
    let signature = header(&first, "x-watchdog-signature")
        .unwrap()
        .strip_prefix("sha256=")
        .unwrap();
    assert!(verify_hmac_sha256(
        SECRET,
        &format!("{timestamp}.{}", first.body),
        signature
    ));
    assert_eq!(
        header(&first, "x-watchdog-delivery"),
        Some(alert_id.as_str())
    );

    // The row is retried with the same id until the receiver accepts it.
    dispatch(&store, &world, vars, opened + 3_600_000).await;
    assert_eq!(
        store
            .read_outbox_row(&alert_id)
            .unwrap()
            .unwrap()
            .last_error
            .as_deref(),
        Some("webhook_failed")
    );
    dispatch(&store, &world, vars, opened + 7_200_000).await;
    assert_eq!(world.posts.borrow().len(), 3);
    assert!(world
        .posts
        .borrow()
        .iter()
        .all(|post| body(post)["id"] == alert_id.as_str()));
    assert_eq!(
        store.outbox_state(&alert_id).unwrap().as_deref(),
        Some("relay_accepted")
    );

    *world.ready.borrow_mut() = true;
    run(&store, &world, vars, opened + 7_200_000, 2).await;

    let recovery = body(world.posts.borrow().last().unwrap());
    assert_eq!(world.posts.borrow().len(), 4);
    assert_eq!(recovery["event"], "recovery");
    assert_eq!(recovery["incidentId"], incident.as_str());
    assert_ne!(recovery["id"], alert_id.as_str());
}

#[tokio::test]
async fn a_webhook_row_exists_only_when_the_project_has_a_usable_routed_target() {
    configure();
    let slack =
        r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#;
    let generic = r#"{"orders": "https://hooks.example.com/alerts"}"#;
    for (vars, expected) in [
        (&[("WEBHOOKS", slack)][..], 1),
        (
            &[("WEBHOOKS", generic), ("WEBHOOK_SIGNING_SECRET", SECRET)],
            1,
        ),
        // The watchdog's own payload is never sent unsigned.
        (&[("WEBHOOKS", generic)], 0),
        (
            &[("WEBHOOKS", generic), ("WEBHOOK_SIGNING_SECRET", "short")],
            0,
        ),
        (&[], 0),
        (
            &[(
                "WEBHOOKS",
                r#"{"billing": "https://hooks.example.com/alerts"}"#,
            )],
            0,
        ),
        (
            &[("WEBHOOKS", slack), ("NOTIFY_ORDERS_WEBHOOK", "false")],
            0,
        ),
        (&[("WEBHOOKS", slack), ("NOTIFY_ORDERS_WEBHOOK", "info")], 0),
        (
            &[("WEBHOOKS", slack), ("NOTIFY_ORDERS_WEBHOOK", "critical")],
            1,
        ),
        (
            &[("WEBHOOKS", slack), ("EMERGENCY_DISABLE_WEBHOOK", "true")],
            0,
        ),
    ] {
        let store = SqliteStore::memory().unwrap();
        let world = World::new();
        *world.ready.borrow_mut() = false;
        let stopped: Vec<(&str, &str)> = vars
            .iter()
            .copied()
            .chain([("ALERTS_ENABLED", "false")])
            .collect();

        let now = run(&store, &world, &stopped, START, 2).await;

        let rows = waiting(&store, now + 2_000);
        assert_eq!(rows.len(), expected, "{vars:?}");
        assert!(world.posts.borrow().is_empty());
    }
}

#[tokio::test]
async fn a_slack_target_gets_the_alert_text() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::new();
    *world.ready.borrow_mut() = false;
    let vars: Vars = &[(
        "WEBHOOKS",
        r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/x", "format": "slack"}}"#,
    )];

    run(&store, &world, vars, START, 2).await;

    let posts = world.posts.borrow();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].url, "https://hooks.slack.com/services/T/B/x");
    let sent = body(&posts[0]);
    assert_eq!(sent.as_object().unwrap().len(), 1);
    assert!(sent["text"]
        .as_str()
        .unwrap()
        .contains("Orders API readiness"));
    assert_eq!(header(&posts[0], "x-watchdog-signature"), None);
}

#[tokio::test]
async fn a_target_that_fails_the_outbound_policy_is_never_contacted() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::new();
    *world.ready.borrow_mut() = false;
    let vars: Vars = &[(
        "WEBHOOKS",
        r#"{"orders": {"url": "https://169.254.169.254/latest/meta-data", "format": "slack"}}"#,
    )];

    let now = run(&store, &world, vars, START, 2).await;

    assert!(world.posts.borrow().is_empty());
    assert!(waiting(&store, now + 86_400_000).is_empty());
    let failed = handle(
        &Engine {
            store: &store,
            settings: &load_settings(|key: &str| get(vars, key)),
            get: &|key: &str| get(vars, key),
            notifier: &world,
            clock: &ManualClock::new(now),
        },
        ApiRequest::FailedOutbox {
            authorization: Some("Bearer operator-token-for-webhook-tests-0001".into()),
        },
        now,
    )
    .await;
    assert_eq!(failed.status, 200, "{}", failed.body);
    let text = failed.body.to_string();
    assert!(text.contains("webhook_url_blocked"), "{text}");
}

#[tokio::test]
async fn an_operator_can_send_a_test_alert_to_the_webhook() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::new();
    let send = |vars: Vars<'static>| {
        let store = &store;
        let world = &world;
        async move {
            handle(
                &Engine {
                    store,
                    settings: &load_settings(|key: &str| get(vars, key)),
                    get: &|key: &str| get(vars, key),
                    notifier: world,
                    clock: &ManualClock::new(START),
                },
                ApiRequest::TestAlert {
                    authorization: Some("Bearer operator-token-for-webhook-tests-0001".into()),
                    body: br#"{"projectId": "orders", "transport": "webhook"}"#.to_vec(),
                    transport: None,
                },
                START,
            )
            .await
        }
    };

    let sent = send(&[
        (
            "WEBHOOKS",
            r#"{"orders": "https://hooks.example.com/alerts"}"#,
        ),
        ("WEBHOOK_SIGNING_SECRET", SECRET),
    ])
    .await;

    assert_eq!(sent.status, 202, "{}", sent.body);
    assert_eq!(sent.body["transport"], "webhook");
    assert_eq!(sent.body["delivery"], "relay_accepted");
    assert_eq!(world.posts.borrow().len(), 1);
    let post = body(&world.posts.borrow()[0]);
    assert_eq!(post["event"], "test");
    assert_eq!(post["id"], sent.body["alertId"]);
    assert_eq!(post["incidentId"], Value::Null);

    // Without a target the test alert is not queued. An unbound row would
    // have to guess a later webhook.
    let unconfigured = send(&[]).await;
    assert_eq!(unconfigured.status, 409, "{}", unconfigured.body);
    assert_eq!(unconfigured.body["error"], "route_unbound");
    assert_eq!(world.posts.borrow().len(), 1);
}
