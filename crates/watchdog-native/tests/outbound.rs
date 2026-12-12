//! Outbound HTTP from the native runtime: the probe client and Telegram
//! delivery, each against a local server, and the background check loop.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use watchdog_core::domain::{AlertClass, AlertDraft, DeliveryState, Destination, Severity};
use watchdog_engine::{HttpClient, ProbeRequest, ProbeResponse, WebhookRequest};
use watchdog_native::http_client::ReqwestClient;
use watchdog_native::notifier::{deliver_telegram, post_webhook};
use watchdog_native::{loops, AppState};
use watchdog_store::{ClaimKind, OperationalStore, OutboxClaim, OutboxRow, SqliteStore};

/// Serves `app` on a loopback port and returns its base URL.
async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

fn probe(url: String, max_bytes: usize, allow_private: bool) -> ProbeRequest {
    ProbeRequest {
        method: "GET",
        url,
        headers: HashMap::from([("accept".to_string(), "application/json".to_string())]),
        timeout: Duration::from_secs(5),
        max_bytes,
        allow_private,
    }
}

async fn send(request: ProbeRequest) -> Result<ProbeResponse, String> {
    ReqwestClient.send(request).await
}

fn target_app() -> Router {
    Router::new()
        .route(
            "/ready",
            get(|| async {
                (
                    [
                        (header::ETAG, "\"v1\""),
                        (header::RETRY_AFTER, "30"),
                        (header::SET_COOKIE, "session=secret"),
                        (header::SERVER, "fixture"),
                    ],
                    Json(json!({"status": "ready"})),
                )
            }),
        )
        .route(
            "/moved",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/ready")]) }),
        )
        .route("/large", get(|| async { "x".repeat(4096) }))
        .route(
            "/stream",
            get(|| async {
                // No content length: the limit must hold while reading.
                let chunks = (0..8).map(|_| Ok::<_, std::io::Error>("x".repeat(1024)));
                Response::new(Body::from_stream(futures_util::stream::iter(chunks)))
            }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        )
}

#[tokio::test]
async fn a_probe_returns_the_status_the_body_and_only_the_headers_checks_use() {
    let base = serve(target_app()).await;

    let response = send(probe(format!("{base}/ready"), 1024, true))
        .await
        .unwrap();

    assert_eq!(response.status, 200);
    assert!(!response.too_large);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.body).unwrap(),
        json!({"status": "ready"})
    );
    assert_eq!(
        response.headers.get("etag").map(String::as_str),
        Some("\"v1\"")
    );
    assert_eq!(
        response.headers.get("retry-after").map(String::as_str),
        Some("30")
    );
    assert!(!response.headers.contains_key("set-cookie"));
    assert!(!response.headers.contains_key("server"));
}

#[tokio::test]
async fn a_probe_reports_a_redirect_and_does_not_follow_it() {
    let base = serve(target_app()).await;

    let response = send(probe(format!("{base}/moved"), 1024, true))
        .await
        .unwrap();

    assert_eq!(response.status, 302);
    assert_eq!(
        response.headers.get("location").map(String::as_str),
        Some("/ready")
    );
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn a_probe_discards_a_body_above_the_limit_whether_or_not_its_length_is_declared() {
    let base = serve(target_app()).await;
    for path in ["/large", "/stream"] {
        let response = send(probe(format!("{base}{path}"), 1024, true))
            .await
            .unwrap();
        assert_eq!(response.status, 200, "{path}");
        assert!(response.too_large, "{path}");
        assert!(response.body.is_empty(), "{path}");
    }
    // A body exactly at the limit is kept.
    let response = send(probe(format!("{base}/large"), 4096, true))
        .await
        .unwrap();
    assert!(!response.too_large);
    assert_eq!(response.body.len(), 4096);
}

#[tokio::test]
async fn a_probe_refuses_a_private_address_unless_private_networks_are_allowed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let base = serve(Router::new().route(
        "/ready",
        get(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { "ok" }
        }),
    ))
    .await;

    let refused = send(probe(format!("{base}/ready"), 1024, false)).await;

    assert_eq!(refused.unwrap_err(), "destination_blocked");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the request was sent");
    assert!(send(probe(format!("{base}/ready"), 1024, true))
        .await
        .is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_probe_names_timeouts_refused_connections_and_invalid_requests() {
    let base = serve(target_app()).await;

    let mut slow = probe(format!("{base}/slow"), 1024, true);
    slow.timeout = Duration::from_millis(200);
    let started = std::time::Instant::now();
    assert_eq!(send(slow).await.unwrap_err(), "probe_timeout");
    assert!(started.elapsed() < Duration::from_secs(3));

    // A port that was just released refuses the connection.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert_eq!(
        send(probe(format!("http://{address}/ready"), 1024, true))
            .await
            .unwrap_err(),
        "probe_connect_failed"
    );

    assert_eq!(
        send(probe("not a url".to_string(), 1024, true))
            .await
            .unwrap_err(),
        "probe_url_invalid"
    );
    let mut expired = probe(format!("{base}/ready"), 1024, true);
    expired.timeout = Duration::ZERO;
    assert!(send(expired).await.is_err());
}

/// One claimed Telegram alert, as the delivery loop would hand it over.
fn telegram_alert() -> OutboxRow {
    let store = SqliteStore::memory().unwrap();
    let now = watchdog_native::now_ms();
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_telegram".to_string(),
                alert_class: AlertClass::Test,
                incident_id: None,
                monitor_id: "acceptance".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: "telegram".to_string(),
                destination: Destination::Telegram,
                severity: Severity::Critical,
                text: "The service is down.".to_string(),
            },
            now,
        )
        .unwrap();
    let mut rows = store
        .claim_outbox(&OutboxClaim {
            now,
            claim_until: now + 60_000,
            destination: Some(Destination::Telegram),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        })
        .unwrap();
    rows.pop().expect("claimed row")
}

type Seen = Arc<Mutex<Vec<Value>>>;

/// A Telegram stand-in that records each request and answers with `reply`.
async fn telegram(status: StatusCode, reply: Value) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route(
            "/telegram",
            post(
                move |State(seen): State<Seen>, Json(request): Json<Value>| async move {
                    seen.lock().unwrap().push(request);
                    (status, Json(reply)).into_response()
                },
            ),
        )
        .with_state(seen.clone());
    (format!("{}/telegram", serve(app).await), seen)
}

fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

fn configured(endpoint: &str, chats: &str) -> HashMap<String, String> {
    vars(&[
        ("ENVIRONMENT", "test"),
        ("WATCHDOG_TEST_TELEGRAM_ENDPOINT", endpoint),
        ("TELEGRAM_BOT_TOKEN", "bot-token"),
        ("TELEGRAM_CHAT_IDS", chats),
    ])
}

#[tokio::test]
async fn a_telegram_page_is_accepted_only_when_the_api_confirms_it() {
    let row = telegram_alert();
    let chats = json!({"smartflowsocial": "-100123"}).to_string();

    let (endpoint, seen) = telegram(StatusCode::OK, json!({"ok": true})).await;
    let outcome = deliver_telegram(
        &SqliteStore::memory().unwrap(),
        &configured(&endpoint, &chats),
        &row,
        5_000,
    )
    .await;
    assert!(outcome.accepted, "{:?}", outcome.error);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [json!({
            "chat_id": "-100123",
            "text": "The service is down.",
            "disable_web_page_preview": true
        })]
    );

    for (status, reply) in [
        (
            StatusCode::OK,
            json!({"ok": false, "description": "chat not found"}),
        ),
        (StatusCode::TOO_MANY_REQUESTS, json!({"ok": false})),
        (StatusCode::OK, json!(["unexpected"])),
    ] {
        let (endpoint, _) = telegram(status, reply).await;
        let outcome = deliver_telegram(
            &SqliteStore::memory().unwrap(),
            &configured(&endpoint, &chats),
            &row,
            5_000,
        )
        .await;
        // The page may be retried: Telegram did not confirm it.
        assert!(!outcome.accepted && !outcome.terminal);
        assert_eq!(outcome.error.as_deref(), Some("telegram_failed"));
    }
}

#[tokio::test]
async fn a_telegram_page_without_a_token_a_chat_or_a_valid_fixture_is_terminal() {
    let row = telegram_alert();
    let chats = json!({"smartflowsocial": "-100123"}).to_string();
    let (endpoint, seen) = telegram(StatusCode::OK, json!({"ok": true})).await;
    // Outside the test environment the fixture endpoint is ignored, and a
    // misconfigured page must not fall through to it.
    let ignored = ("WATCHDOG_TEST_TELEGRAM_ENDPOINT", endpoint.as_str());

    for (pairs, error) in [
        (
            vec![ignored, ("TELEGRAM_CHAT_IDS", chats.as_str())],
            "telegram_unavailable",
        ),
        (
            vec![ignored, ("TELEGRAM_BOT_TOKEN", "bot-token")],
            "telegram_unavailable",
        ),
        (
            vec![
                ignored,
                ("TELEGRAM_BOT_TOKEN", "bot-token"),
                ("TELEGRAM_CHAT_IDS", r#"{"nostrmash": "-100999"}"#),
            ],
            "telegram_unavailable",
        ),
        (
            // The fixture must be a loopback /telegram URL.
            vec![
                ("ENVIRONMENT", "test"),
                (
                    "WATCHDOG_TEST_TELEGRAM_ENDPOINT",
                    "http://example.com/telegram",
                ),
                ("TELEGRAM_BOT_TOKEN", "bot-token"),
                ("TELEGRAM_CHAT_IDS", chats.as_str()),
            ],
            "telegram_fixture_unavailable",
        ),
    ] {
        let outcome =
            deliver_telegram(&SqliteStore::memory().unwrap(), &vars(&pairs), &row, 5_000).await;
        assert!(!outcome.accepted && outcome.terminal, "{error}");
        assert_eq!(outcome.error.as_deref(), Some(error));
    }
    assert!(seen.lock().unwrap().is_empty());
}

fn idle_state() -> Arc<AppState> {
    Arc::new(AppState {
        store: SqliteStore::memory().unwrap(),
        vars: HashMap::new(),
        http: ReqwestClient,
        public_status: Default::default(),
    })
}

#[tokio::test(start_paused = true)]
async fn the_check_loop_runs_a_cycle_at_startup_and_stops_at_the_next_tick() {
    let state = idle_state();
    let stop = Arc::new(AtomicBool::new(false));
    assert_eq!(state.store.last_check_success().await.unwrap(), None);

    let job = tokio::spawn(loops::check_loop(state.clone(), stop.clone()));
    // The first tick fires at once, so the cycle runs without waiting a minute.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(state.store.last_check_success().await.unwrap().is_some());
    assert!(!job.is_finished());

    stop.store(true, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(61), job)
        .await
        .expect("the loop outlived its next tick")
        .unwrap();
}

#[tokio::test]
async fn a_webhook_post_carries_the_body_and_headers_and_reports_the_status() {
    type Received = Arc<Mutex<Vec<(HashMap<String, String>, String)>>>;
    let received: Received = Arc::default();
    let hits = Arc::new(AtomicUsize::new(0));
    let landed = hits.clone();
    let base = serve(
        Router::new()
            .route(
                "/hook",
                post(
                    |State(received): State<Received>,
                     headers: axum::http::HeaderMap,
                     body: String| async move {
                        let headers = headers
                            .iter()
                            .map(|(name, value)| {
                                (name.to_string(), value.to_str().unwrap().to_string())
                            })
                            .collect();
                        received.lock().unwrap().push((headers, body));
                        StatusCode::ACCEPTED
                    },
                ),
            )
            .route(
                "/moved",
                post(|| async { (StatusCode::FOUND, [(header::LOCATION, "/landed")]) }),
            )
            .route(
                "/landed",
                post(move || {
                    landed.fetch_add(1, Ordering::SeqCst);
                    async { StatusCode::OK }
                }),
            )
            .route("/broken", post(|| async { StatusCode::BAD_GATEWAY }))
            .with_state(received.clone()),
    )
    .await;
    let request = |path: &str| WebhookRequest {
        url: format!("{base}{path}"),
        headers: vec![
            ("content-type", "application/json".to_string()),
            ("x-watchdog-signature", "sha256=abc".to_string()),
        ],
        body: r#"{"text":"Outage"}"#.to_string(),
    };

    let accepted = post_webhook(request("/hook"), true, 5_000).await;

    assert_eq!(accepted, Ok(202));
    let (headers, body) = received.lock().unwrap()[0].clone();
    assert_eq!(body, r#"{"text":"Outage"}"#);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["x-watchdog-signature"], "sha256=abc");
    assert_eq!(post_webhook(request("/broken"), true, 5_000).await, Ok(502));
    // A redirect is reported, not followed.
    assert_eq!(post_webhook(request("/moved"), true, 5_000).await, Ok(302));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // A private address is refused before any request is sent.
    assert_eq!(
        post_webhook(request("/hook"), false, 5_000).await,
        Err("destination_blocked".to_string())
    );
    assert_eq!(received.lock().unwrap().len(), 1);
    let mut invalid = request("/hook");
    invalid.url = "not a url".to_string();
    assert_eq!(
        post_webhook(invalid, true, 5_000).await,
        Err("webhook_url_invalid".to_string())
    );
}

#[tokio::test]
async fn a_webhook_post_names_a_receiver_that_is_down_or_too_slow() {
    // 127.0.0.1 is shared with the other servers in this file. Releasing a
    // port there lets a parallel test accept the connection and answer 404.
    let closed = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let refused = format!("http://{}/hook", closed.local_addr().unwrap());
    drop(closed);
    let base = serve(Router::new().route(
        "/slow",
        post(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            StatusCode::OK
        }),
    ))
    .await;
    let request = |url: String| WebhookRequest {
        url,
        headers: Vec::new(),
        body: "{}".to_string(),
    };

    assert_eq!(
        post_webhook(request(refused), true, 5_000).await,
        Err("webhook_failed".to_string())
    );
    assert_eq!(
        post_webhook(request(format!("{base}/slow")), true, 200).await,
        Err("webhook_timeout".to_string())
    );
}

#[test]
fn the_check_loop_wakes_more_often_only_for_a_sub_minute_monitor() {
    assert_eq!(loops::check_period([60, 300]), Duration::from_secs(60));
    assert_eq!(loops::check_period([]), Duration::from_secs(60));
    assert_eq!(loops::check_period([60, 59]), Duration::from_secs(10));
    assert_eq!(loops::check_period([5]), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn a_check_loop_that_is_already_stopped_never_runs_a_cycle() {
    let state = idle_state();
    let stop = Arc::new(AtomicBool::new(true));

    tokio::time::timeout(
        Duration::from_secs(1),
        loops::check_loop(state.clone(), stop),
    )
    .await
    .expect("a stopped loop kept running");

    assert_eq!(state.store.last_check_success().await.unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn every_background_loop_stops_within_one_of_its_own_ticks() {
    let state = idle_state();
    let stop = Arc::new(AtomicBool::new(false));

    let mut jobs = loops::spawn_all(&state, &stop, &Arc::new("test-runtime".to_string()));
    // Checks, vendor updates, six transports, push, sync and catalog reload.
    assert_eq!(jobs.len(), 11);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(state.store.last_check_success().await.unwrap().is_some());

    stop.store(true, Ordering::Relaxed);
    // The slowest loop, vendor updates, wakes once an hour.
    tokio::time::timeout(Duration::from_secs(3_601), async {
        while let Some(job) = jobs.join_next().await {
            job.expect("a loop panicked");
        }
    })
    .await
    .expect("a loop outlived its tick");
}

#[tokio::test]
async fn the_telegram_loop_delivers_a_queued_page_and_records_it() {
    let (endpoint, seen) = telegram(StatusCode::OK, json!({"ok": true})).await;
    let store = SqliteStore::memory().unwrap();
    let now = watchdog_native::now_ms();
    store
        .insert_alert(
            &AlertDraft {
                id: "alt_page".to_string(),
                alert_class: AlertClass::Outage,
                incident_id: Some("inc_1".to_string()),
                monitor_id: "sfs-web".to_string(),
                project_id: "smartflowsocial".to_string(),
                dedupe_key: "incident:inc_1:open:telegram:bc8203a21ab8b782157c2b1cda5125af12cbb635638586b3b5fc67b2bb688863".to_string(),
                destination: Destination::Telegram,
                severity: Severity::Critical,
                text: "The service is down.".to_string(),
            },
            now,
        )
        .unwrap();
    let chats = json!({"smartflowsocial": "-100123"}).to_string();
    let state = Arc::new(AppState {
        store: store.clone(),
        vars: configured(&endpoint, &chats),
        http: ReqwestClient,
        public_status: Default::default(),
    });
    let stop = Arc::new(AtomicBool::new(false));

    let job = tokio::spawn(loops::transport_loop(
        state,
        stop.clone(),
        Arc::new("test-runtime".to_string()),
        Destination::Telegram,
        15,
        2,
        1,
    ));
    let started = std::time::Instant::now();
    let delivered = loop {
        let row = store.read_outbox_row("alt_page").unwrap().unwrap();
        if row.state == DeliveryState::RelayAccepted {
            break row;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the page was not delivered: {:?} {:?}",
            row.state,
            row.last_error
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    stop.store(true, Ordering::Relaxed);
    job.abort();

    assert_eq!(delivered.attempt_count, 1);
    assert_eq!(delivered.claim_token, None);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [json!({
            "chat_id": "-100123",
            "text": "The service is down.",
            "disable_web_page_preview": true
        })]
    );
}
