//! A check that fails here is repeated from other locations before it
//! counts, and one instance answers when a peer asks it to check.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};
use watchdog_core::catalog::{self, Runtime};
use watchdog_core::domain::MonitorStatus;
use watchdog_core::{clock::ManualClock, settings::load_settings};
use watchdog_engine::{
    peer_probe, run_check_cycle_with, DeliveryOutcome, Engine, HttpClient, Notifier, PeerLocations,
    ProbeLocations, ProbeRequest, ProbeResponse,
};
use watchdog_store::{CheckSample, IncidentFilter, IncidentRecord, OutboxRow, SqliteStore};

const MINUTE: i64 = 60_000;
const NOW: i64 = 1_780_000_000_000;
const PEER_TOKEN: &str = "peer-token-for-location-tests-00001";

const CATALOG: &str = r#"{
  "version": 1,
  "projects": [
    {"id": "shop", "name": "Shop", "senderSecret": "SHOP_BOT_NSEC"}
  ],
  "monitors": [
    {"id": "shop-page", "project": "shop", "name": "Shop front page", "kind": "http",
     "enableVar": "ENABLE_SHOP_PAGE", "severity": "critical",
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_PAGE_URL", "path": "/"}},
    {"id": "shop-api", "project": "shop", "name": "Shop API", "kind": "http",
     "enableVar": "ENABLE_SHOP_API", "severity": "critical",
     "failureThreshold": 1, "recoveryThreshold": 1,
     "http": {"urlVar": "SHOP_API_URL", "path": "/"}},
    {"id": "shop-jobs", "project": "shop", "name": "Shop job loop",
     "kind": "signed_heartbeat", "enableVar": "ENABLE_SHOP_JOBS", "severity": "critical",
     "failureThreshold": 1, "recoveryThreshold": 1}
  ]
}"#;

const PAGE: &str = "https://shop.example/";
const API: &str = "https://api.shop.example/";

/// What one instance is configured with.
#[derive(Clone, Copy, Default)]
struct Config {
    quorum: &'static str,
    peers: &'static str,
    peer_token: &'static str,
    api: bool,
    jobs: bool,
}

impl Config {
    fn get(self) -> impl Fn(&str) -> String {
        move |key: &str| {
            match key {
                "ENABLE_SHOP_PAGE" => "true",
                "ENABLE_SHOP_API" if self.api => "true",
                "ENABLE_SHOP_JOBS" if self.jobs => "true",
                "SHOP_PAGE_URL" => PAGE,
                "SHOP_API_URL" => API,
                "ALERTS_ENABLED" => "false",
                "PROBE_QUORUM" => self.quorum,
                "PROBE_PEERS" => self.peers,
                "PROBE_PEER_TOKEN" => self.peer_token,
                _ => "",
            }
            .to_string()
        }
    }
}

/// Answers each scripted URL with a status. A probe of any other URL fails
/// the test.
struct Scripted(HashMap<&'static str, u16>);

impl Scripted {
    fn new(answers: &[(&'static str, u16)]) -> Self {
        Self(answers.iter().copied().collect())
    }
}

impl HttpClient for Scripted {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        let status = *self
            .0
            .get(request.url.as_str())
            .unwrap_or_else(|| panic!("an unexpected probe of {}", request.url));
        Ok(ProbeResponse {
            status,
            headers: Default::default(),
            body: b"ok".to_vec(),
            too_large: false,
        })
    }
}

struct Silent;

impl Notifier for Silent {
    async fn deliver_nostr(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_marmot(&self, _: &OutboxRow, _: &str) -> DeliveryOutcome {
        unreachable!()
    }
    async fn deliver_telegram(&self, _: &OutboxRow) -> DeliveryOutcome {
        unreachable!()
    }
}

/// Other locations with fixed answers. It records what it was asked.
struct Others {
    answers: Vec<Option<MonitorStatus>>,
    asked: RefCell<Vec<String>>,
    timeout: Cell<Duration>,
}

impl Others {
    fn answering(answers: &[Option<MonitorStatus>]) -> Self {
        Self {
            answers: answers.to_vec(),
            asked: RefCell::new(Vec::new()),
            timeout: Cell::new(Duration::ZERO),
        }
    }
}

impl ProbeLocations for Others {
    fn count(&self) -> usize {
        self.answers.len()
    }

    async fn confirm(&self, monitor_id: &str, timeout: Duration) -> Vec<Option<MonitorStatus>> {
        self.asked.borrow_mut().push(monitor_id.to_string());
        self.timeout.set(timeout);
        self.answers.clone()
    }
}

fn store() -> SqliteStore {
    catalog::configure(Some(CATALOG), Runtime::Native).unwrap();
    SqliteStore::memory().unwrap()
}

async fn check_with<H: HttpClient, L: ProbeLocations>(
    store: &SqliteStore,
    config: Config,
    http: &H,
    locations: &L,
    now: i64,
    deadline: i64,
) {
    let get = config.get();
    run_check_cycle_with(
        &Engine {
            store,
            settings: &load_settings(&get),
            get: &get,
            notifier: &Silent,
            clock: &ManualClock::new(now),
        },
        http,
        locations,
        now,
        deadline,
    )
    .await
    .unwrap();
}

/// One cycle at `now` in which the front page answers `page`.
async fn check(store: &SqliteStore, config: Config, page: u16, others: &Others, now: i64) {
    check_with(
        store,
        config,
        &Scripted::new(&[(PAGE, page)]),
        others,
        now,
        now + 30_000,
    )
    .await;
}

fn open_incidents(store: &SqliteStore) -> Vec<IncidentRecord> {
    store
        .list_incidents(&IncidentFilter {
            status: Some("open"),
            monitor_id: None,
            limit: 10,
        })
        .unwrap()
}

/// The checks of the front page, newest first.
fn page_checks(store: &SqliteStore) -> Vec<CheckSample> {
    store.recent_checks("shop-page", i64::MAX, 100).unwrap()
}

const DOWN: Option<MonitorStatus> = Some(MonitorStatus::Down);
const HEALTHY: Option<MonitorStatus> = Some(MonitorStatus::Healthy);

#[tokio::test]
async fn a_failure_that_only_this_location_sees_opens_no_incident() {
    let store = store();
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check(&store, Config::default(), 503, &others, NOW).await;

    assert_eq!(*others.asked.borrow(), ["shop-page"]);
    assert!(open_incidents(&store).is_empty());
    let checks = page_checks(&store);
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, "degraded");
    assert_eq!(checks[0].error_class.as_deref(), Some("location_regional"));
    // The time this location measured belongs to a request that failed.
    assert_eq!(checks[0].latency_ms, None);
}

#[tokio::test]
async fn a_failure_that_enough_locations_see_opens_the_incident_and_says_so() {
    let store = store();
    let others = Others::answering(&[DOWN, HEALTHY]);
    check(&store, Config::default(), 503, &others, NOW).await;

    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].monitor_id, "shop-page");
    assert!(
        open[0]
            .open_reason
            .ends_with("Other locations: 1 failed, 1 passed, 0 gave no answer."),
        "{}",
        open[0].open_reason
    );
    assert_eq!(page_checks(&store)[0].status, "down");
}

#[tokio::test]
async fn locations_that_give_no_answer_stay_unconfirmed_until_the_hold_elapses() {
    let store = store();
    let others = Others::answering(&[None, None]);
    check(&store, Config::default(), 503, &others, NOW).await;
    assert!(open_incidents(&store).is_empty());
    assert_eq!(page_checks(&store)[0].status, "unknown");
    check(&store, Config::default(), 503, &others, NOW + 60_000).await;
    assert!(open_incidents(&store).is_empty());
    check(&store, Config::default(), 503, &others, NOW + 120_000).await;
    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert!(open[0].open_reason.contains("location_unconfirmed"));
}

#[tokio::test]
async fn a_check_that_passes_here_is_not_repeated_elsewhere() {
    let store = store();
    let others = Others::answering(&[DOWN, DOWN]);
    check(&store, Config::default(), 200, &others, NOW).await;

    assert!(others.asked.borrow().is_empty());
    assert!(open_incidents(&store).is_empty());
    let checks = page_checks(&store);
    assert_eq!(checks[0].status, "healthy");
    assert_eq!(checks[0].error_class, None);
}

#[tokio::test]
async fn an_open_incident_closes_when_only_this_location_still_fails() {
    let store = store();
    check(
        &store,
        Config::default(),
        503,
        &Others::answering(&[DOWN, DOWN]),
        NOW,
    )
    .await;
    assert_eq!(open_incidents(&store).len(), 1);

    // The service is back for everyone except this location.
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check(&store, Config::default(), 503, &others, NOW + MINUTE).await;
    assert_eq!(*others.asked.borrow(), ["shop-page"]);
    assert!(open_incidents(&store).is_empty());
}

#[tokio::test]
async fn a_quorum_of_one_lets_this_location_decide_alone() {
    let store = store();
    let config = Config {
        quorum: "1",
        ..Config::default()
    };
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check(&store, config, 503, &others, NOW).await;

    assert!(others.asked.borrow().is_empty());
    assert_eq!(open_incidents(&store).len(), 1);
}

#[tokio::test]
async fn a_stricter_quorum_needs_every_location_to_fail() {
    let config = Config {
        quorum: "3",
        ..Config::default()
    };
    let store = store();
    check(
        &store,
        config,
        503,
        &Others::answering(&[DOWN, HEALTHY]),
        NOW,
    )
    .await;
    assert!(open_incidents(&store).is_empty());

    check(
        &store,
        config,
        503,
        &Others::answering(&[DOWN, DOWN]),
        NOW + MINUTE,
    )
    .await;
    assert_eq!(open_incidents(&store).len(), 1);
}

#[tokio::test]
async fn a_missing_heartbeat_is_not_something_another_location_can_judge() {
    let store = store();
    let config = Config {
        jobs: true,
        ..Config::default()
    };
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check(&store, config, 200, &others, NOW).await;

    assert!(others.asked.borrow().is_empty());
    let open = open_incidents(&store);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].monitor_id, "shop-jobs");
}

#[tokio::test]
async fn with_too_little_of_the_cycle_left_the_failure_stands() {
    let store = store();
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check_with(
        &store,
        Config::default(),
        &Scripted::new(&[(PAGE, 503)]),
        &others,
        NOW,
        NOW + 1_000,
    )
    .await;

    assert!(others.asked.borrow().is_empty());
    assert_eq!(open_incidents(&store).len(), 1);
}

#[tokio::test]
async fn the_other_locations_get_no_longer_than_the_cycle_has_left() {
    let store = store();
    let others = Others::answering(&[HEALTHY, HEALTHY]);
    check_with(
        &store,
        Config::default(),
        &Scripted::new(&[(PAGE, 503)]),
        &others,
        NOW,
        NOW + 3_000,
    )
    .await;
    assert_eq!(others.timeout.get(), Duration::from_millis(2_500));

    // With room to spare they get the timeout of one check.
    check(&store, Config::default(), 503, &others, NOW + MINUTE).await;
    assert_eq!(others.timeout.get(), Duration::from_millis(5_000));
}

async fn ask_peer(config: Config, http: &Scripted, token: Option<&str>, id: &str) -> (u16, Value) {
    catalog::configure(Some(CATALOG), Runtime::Native).unwrap();
    let get = config.get();
    let header = token.map(|token| format!("Bearer {token}"));
    let response = peer_probe(&load_settings(&get), &get, http, header.as_deref(), id, NOW).await;
    (response.status, response.body)
}

#[tokio::test]
async fn a_peer_answers_only_with_the_shared_token_and_only_for_its_own_monitors() {
    let peer = Config {
        peer_token: PEER_TOKEN,
        ..Config::default()
    };
    let failing = Scripted::new(&[(PAGE, 503)]);

    let (status, body) = ask_peer(peer, &failing, Some(PEER_TOKEN), "shop-page").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({
            "monitorId": "shop-page",
            "status": "down",
            "errorClass": body["errorClass"],
            "latencyMs": body["latencyMs"],
            "checkedAt": NOW,
        })
    );
    assert!(body["errorClass"].is_string());

    // Without a token of its own, an instance has no such route.
    let unset = Config::default();
    assert_eq!(
        ask_peer(unset, &failing, Some(PEER_TOKEN), "shop-page")
            .await
            .0,
        404
    );
    let short = Config {
        peer_token: "short",
        ..Config::default()
    };
    assert_eq!(
        ask_peer(short, &failing, Some("short"), "shop-page")
            .await
            .0,
        404
    );

    for wrong in [None, Some(""), Some("peer-token-for-location-tests-00002")] {
        let (status, body) = ask_peer(peer, &failing, wrong, "shop-page").await;
        assert_eq!(status, 401, "{wrong:?}");
        assert_eq!(body, json!({"error": "unauthorized"}));
    }

    // A monitor that is unknown, switched off, or a heartbeat is not checked:
    // the scripted client would fail the test on any probe but the page.
    for id in ["nope", "shop-api", "shop-jobs", "https://evil.example/"] {
        let (status, _) = ask_peer(peer, &failing, Some(PEER_TOKEN), id).await;
        assert_eq!(status, 404, "{id}");
    }
}

#[tokio::test]
async fn a_peer_probe_stores_nothing() {
    let store = store();
    let peer = Config {
        peer_token: PEER_TOKEN,
        ..Config::default()
    };
    let (status, _) = ask_peer(
        peer,
        &Scripted::new(&[(PAGE, 503)]),
        Some(PEER_TOKEN),
        "shop-page",
    )
    .await;
    assert_eq!(status, 200);
    assert!(page_checks(&store).is_empty());
    assert!(open_incidents(&store).is_empty());
}

/// The network between instances: a request to a peer's probe route is
/// answered by that peer, which sees the front page as `page`. `None` is a
/// peer that cannot be reached.
struct Network {
    local_page: u16,
    peers: HashMap<&'static str, Option<u16>>,
    peer_config: Config,
    requests: RefCell<Vec<(String, Option<String>)>>,
}

impl HttpClient for Network {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        if request.url == PAGE {
            return Ok(ProbeResponse {
                status: self.local_page,
                headers: Default::default(),
                body: b"ok".to_vec(),
                too_large: false,
            });
        }
        let (base, monitor_id) = request
            .url
            .split_once("/v1/probe/")
            .unwrap_or_else(|| panic!("an unexpected request to {}", request.url));
        assert_eq!(request.method, "POST");
        let authorization = request.headers.get("authorization").cloned();
        self.requests
            .borrow_mut()
            .push((request.url.clone(), authorization.clone()));
        let page = self.peers[base].ok_or_else(|| "probe_failed".to_string())?;
        let get = self.peer_config.get();
        let response = peer_probe(
            &load_settings(&get),
            &get,
            &Scripted::new(&[(PAGE, page)]),
            authorization.as_deref(),
            monitor_id,
            NOW,
        )
        .await;
        Ok(ProbeResponse {
            status: response.status,
            headers: Default::default(),
            body: response.body.to_string().into_bytes(),
            too_large: false,
        })
    }
}

const PEERS: &str = "https://watch-eu.example.com,https://watch-us.example.com/";

fn network(local_page: u16, eu: Option<u16>, us: Option<u16>) -> Network {
    Network {
        local_page,
        peers: [
            ("https://watch-eu.example.com", eu),
            ("https://watch-us.example.com", us),
        ]
        .into(),
        peer_config: Config {
            peer_token: PEER_TOKEN,
            ..Config::default()
        },
        requests: RefCell::new(Vec::new()),
    }
}

async fn check_with_peers(store: &SqliteStore, config: Config, network: &Network, now: i64) {
    let get = config.get();
    let peers = PeerLocations::from_config(network, &load_settings(&get), &get);
    check_with(store, config, network, &peers, now, now + 30_000).await;
}

#[tokio::test]
async fn peers_are_asked_by_monitor_id_with_the_token_and_outvote_a_local_fault() {
    let store = store();
    let config = Config {
        peers: PEERS,
        peer_token: PEER_TOKEN,
        ..Config::default()
    };
    let network = network(503, Some(200), Some(200));
    check_with_peers(&store, config, &network, NOW).await;

    let bearer = Some(format!("Bearer {PEER_TOKEN}"));
    assert_eq!(
        *network.requests.borrow(),
        [
            (
                "https://watch-eu.example.com/v1/probe/shop-page".to_string(),
                bearer.clone()
            ),
            (
                "https://watch-us.example.com/v1/probe/shop-page".to_string(),
                bearer
            ),
        ]
    );
    assert!(open_incidents(&store).is_empty());
    assert_eq!(
        page_checks(&store)[0].error_class.as_deref(),
        Some("location_regional")
    );
}

#[tokio::test]
async fn a_second_failure_confirms_and_a_missing_peer_does_not() {
    let config = Config {
        peers: PEERS,
        peer_token: PEER_TOKEN,
        ..Config::default()
    };
    let confirmed = store();
    check_with_peers(&confirmed, config, &network(503, Some(503), Some(200)), NOW).await;
    assert_eq!(open_incidents(&confirmed).len(), 1);
    let regional = store();
    check_with_peers(&regional, config, &network(503, None, Some(200)), NOW).await;
    assert!(open_incidents(&regional).is_empty());
    assert_eq!(
        page_checks(&regional)[0].error_class.as_deref(),
        Some("location_regional")
    );
    let store = store();
    check_with_peers(&store, config, &network(503, None, None), NOW).await;
    assert!(open_incidents(&store).is_empty());
    assert_eq!(
        page_checks(&store)[0].error_class.as_deref(),
        Some("location_unconfirmed")
    );
}

#[tokio::test]
async fn a_peer_that_refuses_the_token_counts_as_no_answer() {
    let store = store();
    let config = Config {
        peers: PEERS,
        peer_token: "another-token-that-the-peers-refuse-01",
        ..Config::default()
    };
    let network = network(503, Some(200), Some(200));
    check_with_peers(&store, config, &network, NOW).await;

    assert_eq!(network.requests.borrow().len(), 2);
    assert!(open_incidents(&store).is_empty());
    assert_eq!(
        page_checks(&store)[0].error_class.as_deref(),
        Some("location_unconfirmed")
    );
}

#[tokio::test]
async fn without_a_token_no_peer_is_asked() {
    let store = store();
    let config = Config {
        peers: PEERS,
        ..Config::default()
    };
    let network = network(503, Some(200), Some(200));
    check_with_peers(&store, config, &network, NOW).await;

    assert!(network.requests.borrow().is_empty());
    assert_eq!(open_incidents(&store).len(), 1);
}
