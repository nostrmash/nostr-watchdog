//! Two native instances over real HTTP: one asks the other to repeat a check
//! that failed, through the pinned probe client and the peer route.
//!
//! The private-network profile is on only so the instances and the fixture
//! sites can live on loopback ports.

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use watchdog_core::clock::SystemClock;
use watchdog_core::settings::load_settings;
use watchdog_engine::{run_check_cycle_with, DeliveryOutcome, Engine, Notifier, PeerLocations};
use watchdog_native::http_client::ReqwestClient;
use watchdog_native::{now_ms, routes, AppState};
use watchdog_store::{OutboxRow, SqliteStore};

const PEER_TOKEN: &str = "peer-token-for-native-peer-tests-01";

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

/// A site whose readiness route answers as the monitored app does.
async fn site(up: bool) -> String {
    serve(Router::new().route(
        "/healthcheck",
        get(move || async move {
            if up {
                (StatusCode::OK, Json(json!({"status": "ok"})))
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"status": "starting"})),
                )
            }
        }),
    ))
    .await
}

fn vars(site: &str, extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut vars = HashMap::from([
        ("ENABLE_SFS_WEB".to_string(), "true".to_string()),
        (
            "SFS_WEB_READY_URL".to_string(),
            format!("{site}/healthcheck"),
        ),
        ("PRIVATE_NETWORK_PROFILE".to_string(), "true".to_string()),
        ("ALERTS_ENABLED".to_string(), "false".to_string()),
    ]);
    for (key, value) in extra {
        vars.insert((*key).to_string(), (*value).to_string());
    }
    vars
}

/// An instance that sees `site` and serves the native routes.
async fn instance(site: &str, extra: &[(&str, &str)]) -> String {
    let state = Arc::new(AppState {
        store: SqliteStore::memory().unwrap(),
        vars: vars(site, extra),
        http: ReqwestClient,
        public_status: Default::default(),
    });
    serve(routes::router(state)).await
}

async fn ask(base: &str, monitor_id: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{base}/v1/probe/{monitor_id}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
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

/// One check cycle of an instance that sees `site` and has `peers`. Returns
/// the status and error class it stored for the monitor.
async fn cycle(site: &str, peers: &str) -> (String, Option<String>) {
    let vars = vars(
        site,
        &[("PROBE_PEERS", peers), ("PROBE_PEER_TOKEN", PEER_TOKEN)],
    );
    let get = |key: &str| vars.get(key).cloned().unwrap_or_default();
    let settings = load_settings(get);
    let store = SqliteStore::memory().unwrap();
    let http = ReqwestClient;
    let locations = PeerLocations::from_config(&http, &settings, &get);
    let now = now_ms();
    run_check_cycle_with(
        &Engine {
            store: &store,
            settings: &settings,
            get: &get,
            notifier: &Silent,
            clock: &SystemClock,
        },
        &http,
        &locations,
        now,
        now + 30_000,
    )
    .await
    .unwrap();
    let checks = store.recent_checks("sfs-web", i64::MAX, 10).unwrap();
    assert_eq!(checks.len(), 1);
    (checks[0].status.clone(), checks[0].error_class.clone())
}

#[tokio::test]
async fn the_peer_route_checks_a_monitor_of_this_instance_for_the_peer_token_only() {
    let up = site(true).await;
    let down = site(false).await;
    let token = [("PROBE_PEER_TOKEN", PEER_TOKEN)];
    let healthy = instance(&up, &token).await;
    let failing = instance(&down, &token).await;

    let (status, answer) = ask(&healthy, "sfs-web", Some(PEER_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["monitorId"], "sfs-web");
    assert_eq!(answer["status"], "healthy");
    assert!(answer["latencyMs"].is_i64());
    assert!(answer["checkedAt"].is_i64());
    assert_eq!(
        answer.as_object().unwrap().len(),
        5,
        "the answer carries the outcome and nothing of the response: {answer}"
    );

    let (status, answer) = ask(&failing, "sfs-web", Some(PEER_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["status"], "down");

    for (monitor_id, token, expected) in [
        ("sfs-web", None, StatusCode::UNAUTHORIZED),
        (
            "sfs-web",
            Some("peer-token-for-native-peer-tests-02"),
            StatusCode::UNAUTHORIZED,
        ),
        // Known, but not switched on here.
        ("sfs-alby", Some(PEER_TOKEN), StatusCode::NOT_FOUND),
        ("no-such-monitor", Some(PEER_TOKEN), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            ask(&healthy, monitor_id, token).await.0,
            expected,
            "{monitor_id} {token:?}"
        );
    }

    // An instance without a peer token has no such route, whatever is sent.
    let closed = instance(&up, &[]).await;
    assert_eq!(
        ask(&closed, "sfs-web", Some(PEER_TOKEN)).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_failure_is_weighed_against_what_the_peers_find() {
    let up = site(true).await;
    let down = site(false).await;
    let token = [("PROBE_PEER_TOKEN", PEER_TOKEN)];
    let healthy_a = instance(&up, &token).await;
    let healthy_b = instance(&up, &token).await;
    let failing = instance(&down, &token).await;

    // Only this instance fails: two peers pass, and the failure does not count.
    assert_eq!(
        cycle(&down, &format!("{healthy_a},{healthy_b}")).await,
        (
            "degraded".to_string(),
            Some("location_regional".to_string())
        )
    );

    // One peer fails too: two of three, and the failure counts.
    let (status, error_class) = cycle(&down, &format!("{healthy_a},{failing}")).await;
    assert_eq!(status, "down");
    assert_ne!(error_class.as_deref(), Some("location_disagreement"));

    // A peer that is not there is not a confirmed failure.
    let gone = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let (status, error_class) = cycle(&down, &format!("{healthy_a},{gone}")).await;
    assert_eq!(status, "degraded");
    assert_eq!(error_class.as_deref(), Some("location_regional"));

    // A check that passes here asks nobody: the peers named do not exist.
    assert_eq!(
        cycle(&up, &format!("{gone},{gone}/other")).await,
        ("healthy".to_string(), None)
    );
}
