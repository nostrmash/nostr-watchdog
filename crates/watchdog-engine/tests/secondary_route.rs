//! The secondary route: a second webhook that is paged when nobody
//! acknowledges a critical incident.

use std::cell::RefCell;

use serde_json::{json, Value};
use watchdog_core::catalog::Runtime;
use watchdog_core::{catalog, clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    dispatch_due, handle, run_check_cycle, ApiRequest, DeliveryOutcome, Engine, HttpClient,
    Notifier, ProbeRequest, ProbeResponse, WebhookRequest,
};
use watchdog_store::{IncidentFilter, OutboxRow, SqliteStore};

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");
const START: i64 = 1_780_000_000_000;
const PRIMARY: &str = "https://hooks.slack.com/services/T/B/first";
const SECONDARY: &str = "https://events.pagerduty.com/v2/enqueue";
const OPERATOR: &str = "Bearer operator-token-for-secondary-tests-01";

struct World {
    ready: RefCell<bool>,
    posts: RefCell<Vec<WebhookRequest>>,
}

impl World {
    fn down() -> Self {
        Self {
            ready: RefCell::new(false),
            posts: RefCell::default(),
        }
    }

    /// The bodies posted to `url`, in order.
    fn sent_to(&self, url: &str) -> Vec<Value> {
        self.posts
            .borrow()
            .iter()
            .filter(|post| post.url == url)
            .map(|post| serde_json::from_str(&post.body).unwrap())
            .collect()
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
        Ok(202)
    }
}

type Vars<'a> = &'a [(&'a str, &'a str)];

const ROUTES: [(&str, &str); 3] = [
    (
        "WEBHOOKS",
        r#"{"orders": {"url": "https://hooks.slack.com/services/T/B/first", "format": "slack"}}"#,
    ),
    (
        "SECONDARY_WEBHOOKS",
        r#"{"orders": {"format": "pagerduty", "routingKey": "SECONDROUTE"}}"#,
    ),
    ("SECONDARY_PAGE_SECONDS", "300"),
];

fn get(vars: Vars<'_>, key: &str) -> String {
    if let Some((_, value)) = vars.iter().find(|(name, _)| *name == key) {
        return (*value).to_string();
    }
    match key {
        "ENABLE_ORDERS_API" => "true",
        "ENABLE_NIP17" => "false",
        "ORDERS_READY_URL" => "https://orders.example/ready",
        "OPERATOR_TOKEN" => "operator-token-for-secondary-tests-01",
        _ => "",
    }
    .to_string()
}

fn configure() {
    catalog::configure(Some(EXAMPLE), Runtime::Native).unwrap();
}

/// Runs `cycles` check cycles a minute apart, each followed by a dispatch pass.
async fn run(store: &SqliteStore, world: &World, vars: Vars<'_>, from: i64, cycles: i64) -> i64 {
    let get = |key: &str| get(vars, key);
    let settings = load_settings(get);
    let mut now = from;
    for _ in 0..cycles {
        now += 61_000;
        for (at, dispatch) in [(now, false), (now + 1_000, true)] {
            let engine = Engine {
                store,
                settings: &settings,
                get: &get,
                notifier: world,
                clock: &ManualClock::new(at),
            };
            if dispatch {
                dispatch_due(&engine, "test").await.unwrap();
            } else {
                run_check_cycle(&engine, world, at, at + 30_000)
                    .await
                    .unwrap();
            }
        }
    }
    now
}

fn open_incident(store: &SqliteStore) -> watchdog_store::IncidentRecord {
    let mut open = store
        .list_incidents(&IncidentFilter {
            status: Some("open"),
            monitor_id: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(open.len(), 1);
    open.remove(0)
}

#[tokio::test]
async fn an_unacknowledged_critical_incident_pages_the_secondary_route_once_and_resolves_it() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::down();
    let vars: Vars = &ROUTES;

    // The incident opens on the second failure. Only the first route hears of it.
    let opened = run(&store, &world, vars, START, 2).await;
    assert_eq!(world.sent_to(PRIMARY).len(), 1);
    assert!(world.sent_to(SECONDARY).is_empty());
    let incident = open_incident(&store);
    assert_eq!(incident.secondary_paged_at, None);

    // Four minutes later nobody has acknowledged it, and the delay is five.
    let waiting = run(&store, &world, vars, opened, 4).await;
    assert!(world.sent_to(SECONDARY).is_empty());

    let paged = run(&store, &world, vars, waiting, 1).await;
    let pages = world.sent_to(SECONDARY);
    assert_eq!(pages.len(), 1, "{pages:?}");
    assert_eq!(pages[0]["event_action"], "trigger");
    assert_eq!(pages[0]["routing_key"], "SECONDROUTE");
    assert_eq!(pages[0]["dedup_key"], incident.id.as_str());
    assert_eq!(pages[0]["payload"]["severity"], "critical");
    assert!(pages[0]["payload"]["summary"]
        .as_str()
        .unwrap()
        .contains("Not acknowledged"));
    assert_eq!(world.sent_to(PRIMARY).len(), 1);
    assert_eq!(open_incident(&store).secondary_paged_at, Some(paged));

    // It is paged once, however long the incident stays open.
    let later = run(&store, &world, vars, paged, 20).await;
    assert_eq!(world.sent_to(SECONDARY).len(), 1);

    // Both routes hear of the recovery, so the page resolves.
    *world.ready.borrow_mut() = true;
    run(&store, &world, vars, later, 2).await;
    let pages = world.sent_to(SECONDARY);
    assert_eq!(pages.len(), 2, "{pages:?}");
    assert_eq!(pages[1]["event_action"], "resolve");
    assert_eq!(pages[1]["dedup_key"], incident.id.as_str());
    assert_eq!(world.sent_to(PRIMARY).len(), 2);
}

#[tokio::test]
async fn an_acknowledged_incident_is_not_paged_and_its_recovery_stays_on_the_first_route() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::down();
    let vars: Vars = &ROUTES;

    let opened = run(&store, &world, vars, START, 2).await;
    let incident = open_incident(&store);
    assert!(store.ack_incident(&incident.id, opened + 5_000).unwrap());

    let later = run(&store, &world, vars, opened, 30).await;
    assert!(world.sent_to(SECONDARY).is_empty());
    assert_eq!(open_incident(&store).secondary_paged_at, None);

    *world.ready.borrow_mut() = true;
    run(&store, &world, vars, later, 2).await;
    assert!(world.sent_to(SECONDARY).is_empty());
    assert_eq!(world.sent_to(PRIMARY).len(), 2);
}

#[tokio::test]
async fn a_silenced_incident_is_paged_when_the_silence_ends() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::down();
    let vars: Vars = &ROUTES;

    let opened = run(&store, &world, vars, START, 2).await;
    let incident = open_incident(&store);
    let until = opened + 20 * 61_000;
    assert!(store
        .silence_incident(&incident.id, until, opened + 5_000)
        .unwrap());

    let quiet = run(&store, &world, vars, opened, 19).await;
    assert!(world.sent_to(SECONDARY).is_empty());

    run(&store, &world, vars, quiet, 1).await;
    assert_eq!(world.sent_to(SECONDARY).len(), 1);
}

#[tokio::test]
async fn the_secondary_route_needs_a_delay_a_target_and_a_running_transport() {
    configure();
    let [primary, secondary, delay] = ROUTES;
    for vars in [
        &[primary, secondary][..],
        &[primary, secondary, ("SECONDARY_PAGE_SECONDS", "0")],
        &[primary, delay],
        &[
            primary,
            delay,
            (
                "SECONDARY_WEBHOOKS",
                r#"{"billing": {"format": "pagerduty", "routingKey": "SECONDROUTE"}}"#,
            ),
        ],
        // The watchdog's own payload is never sent unsigned.
        &[
            primary,
            delay,
            (
                "SECONDARY_WEBHOOKS",
                r#"{"orders": "https://hooks.example.com/second"}"#,
            ),
        ],
        &[
            primary,
            secondary,
            delay,
            ("EMERGENCY_DISABLE_WEBHOOK", "true"),
        ],
    ] {
        let store = SqliteStore::memory().unwrap();
        let world = World::down();

        run(&store, &world, vars, START, 12).await;

        assert_eq!(world.posts.borrow().len(), world.sent_to(PRIMARY).len());
        assert_eq!(open_incident(&store).secondary_paged_at, None, "{vars:?}");
    }
}

#[tokio::test]
async fn the_first_route_setting_does_not_switch_the_secondary_route_off() {
    configure();
    let [primary, secondary, delay] = ROUTES;
    let store = SqliteStore::memory().unwrap();
    let world = World::down();
    let vars: Vars = &[
        primary,
        secondary,
        delay,
        ("NOTIFY_ORDERS_WEBHOOK", "false"),
    ];

    run(&store, &world, vars, START, 8).await;

    assert!(world.sent_to(PRIMARY).is_empty());
    assert_eq!(world.sent_to(SECONDARY).len(), 1);
}

#[tokio::test]
async fn an_operator_can_send_a_test_alert_to_the_secondary_route() {
    configure();
    let store = SqliteStore::memory().unwrap();
    let world = World::down();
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
                    authorization: Some(OPERATOR.into()),
                    body: br#"{"projectId": "orders", "transport": "secondary_webhook"}"#.to_vec(),
                    transport: None,
                },
                START,
            )
            .await
        }
    };

    let sent = send(&ROUTES).await;

    assert_eq!(sent.status, 202, "{}", sent.body);
    assert_eq!(sent.body["transport"], "secondary_webhook");
    assert_eq!(sent.body["delivery"], "relay_accepted");
    assert!(world.sent_to(PRIMARY).is_empty());
    let pages = world.sent_to(SECONDARY);
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0]["routing_key"], "SECONDROUTE");

    // Without a target the test alert is not queued. An unbound row would
    // have to guess a later webhook.
    let unconfigured = send(&[ROUTES[0]]).await;
    assert_eq!(unconfigured.status, 409, "{}", unconfigured.body);
    assert_eq!(unconfigured.body["error"], "route_unbound");
    assert_eq!(world.posts.borrow().len(), 1);
}
