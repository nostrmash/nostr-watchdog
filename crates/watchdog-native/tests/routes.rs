//! The native HTTP routes, served on a loopback port and called over HTTP.
//!
//! These use the built-in catalog and an in-memory store. No monitor is
//! enabled, so nothing here probes or delivers.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use watchdog_core::crypto::{canonical_heartbeat, hmac_sha256_hex, verify_hmac_sha256};
use watchdog_core::domain::{
    check_result, AlertClass, AlertDraft, DeliveryState, Destination, MonitorStatus, Severity,
};
use watchdog_native::http_client::ReqwestClient;
use watchdog_native::{routes, AppState};
use watchdog_store::{CatalogFence, CheckCommit, DeliveryFinish, SqliteStore, TransportReport};

const OPERATOR: &str = "operator-token-for-route-tests";
const HEARTBEAT_KEY: &str = "heartbeat-key-for-route-tests-0001";
const STATUS_KEY: &str = "status-signing-key-for-route-tests";

struct Server {
    base: String,
    store: SqliteStore,
    client: Client,
    task: tokio::task::JoinHandle<()>,
    _lock: RouteGuard,
}

struct RouteGuard {
    unlock: Option<MutexGuard<'static, ()>>,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        DEPTH.with(|depth| {
            let next = depth.get() - 1;
            depth.set(next);
            if next == 0 {
                self.unlock.take();
            }
        });
    }
}

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

fn route_lock() -> RouteGuard {
    DEPTH.with(|depth| {
        if depth.get() == 0 {
            let unlock = LOCK.lock().unwrap_or_else(|error| error.into_inner());
            depth.set(1);
            RouteGuard {
                unlock: Some(unlock),
            }
        } else {
            depth.set(depth.get() + 1);
            RouteGuard { unlock: None }
        }
    })
}

static LOCK: Mutex<()> = Mutex::new(());

impl Server {
    async fn start(extra: &[(&str, &str)]) -> Self {
        let mut vars: HashMap<String, String> = HashMap::from([
            ("OPERATOR_TOKEN".to_string(), OPERATOR.to_string()),
            (
                "HEARTBEAT_KEYS".to_string(),
                json!({"sfs-worker": HEARTBEAT_KEY}).to_string(),
            ),
        ]);
        for (key, value) in extra {
            vars.insert((*key).to_string(), (*value).to_string());
        }
        vars.retain(|_, value| !value.is_empty());
        let lock = route_lock();
        let store = SqliteStore::memory().unwrap();
        let state = Arc::new(AppState {
            store: store.clone(),
            vars,
            http: ReqwestClient,
            public_status: Default::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = routes::router(state);
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base,
            store,
            client: Client::builder().no_proxy().build().unwrap(),
            task,
            _lock: lock,
        }
    }

    async fn get(&self, path: &str, token: Option<&str>) -> Response {
        let mut request = self.client.get(format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.unwrap()
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Response {
        let mut request = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.unwrap()
    }

    async fn heartbeat(&self, monitor: &str, key: &str, nonce: &str, body: &str) -> Response {
        let timestamp = (watchdog_native::now_ms() / 1000).to_string();
        let path = format!("/v1/heartbeats/{monitor}");
        let canonical = canonical_heartbeat(&timestamp, nonce, "POST", &path, body.as_bytes());
        self.client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header("x-watchdog-timestamp", timestamp)
            .header("x-watchdog-nonce", nonce)
            .header("x-watchdog-signature", hmac_sha256_hex(key, &canonical))
            .body(body.to_string())
            .send()
            .await
            .unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn body(response: Response) -> Value {
    response.json().await.unwrap()
}

#[tokio::test]
async fn liveness_answers_without_credentials_and_unknown_paths_are_not_found() {
    let server = Server::start(&[]).await;

    let health = server.get("/healthz", None).await;
    assert_eq!(health.status(), StatusCode::OK);
    assert!(body(health).await.is_object());

    assert_eq!(
        server.get("/v1/nothing", None).await.status(),
        StatusCode::NOT_FOUND
    );
    // A route answers only the method it is registered for.
    assert_eq!(
        server.post("/healthz", None, json!({})).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn readiness_is_unavailable_until_a_check_cycle_has_run() {
    let server = Server::start(&[]).await;

    let ready = server.get("/readyz", None).await;

    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let view = body(ready).await;
    assert_eq!(view["ready"], false, "{view}");
}

const TELEGRAM_TOKEN: &str = "telegram-bot-token-must-not-leak";
const CHAT_SFS: &str = "-100424242";
const CHAT_NM: &str = "-100434343";

fn both_chats() -> String {
    json!({ "smartflowsocial": CHAT_SFS, "nostrmash": CHAT_NM }).to_string()
}

async fn expect_telegram(extra: &[(&str, &str)], state: &str, blocks: bool) {
    let mut vars = vec![("WATCHDOG_ENABLED", "false"), ("ALERTS_ENABLED", "false")];
    vars.extend_from_slice(extra);
    let server = Server::start(&vars).await;
    let response = server.get("/readyz", None).await;
    let status = response.status();
    let view = body(response).await;
    let text = view.to_string();
    assert_eq!(view["transports"]["telegram"], state, "{view}");
    assert_eq!(view["ready"], !blocks, "{view}");
    assert_eq!(
        status,
        if blocks {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        "{view}"
    );
    for secret in [TELEGRAM_TOKEN, CHAT_SFS, CHAT_NM, "front-desk"] {
        assert!(!text.contains(secret), "{text}");
    }
}

fn record_telegram(
    store: &SqliteStore,
    id: &str,
    project: &str,
    state: DeliveryState,
    error: Option<&str>,
    at: i64,
) {
    store
        .insert_alert(
            &AlertDraft {
                id: id.to_string(),
                alert_class: AlertClass::Outage,
                incident_id: None,
                monitor_id: "sfs-web".to_string(),
                project_id: project.to_string(),
                dedupe_key: id.to_string(),
                destination: Destination::Telegram,
                severity: Severity::Critical,
                text: "down".to_string(),
            },
            1,
        )
        .unwrap();
    let token = store.claim_row(id, 2, at).unwrap().expect("claim");
    assert!(store
        .finish_delivery(&DeliveryFinish {
            id,
            token: &token,
            state,
            attempt_count: 1,
            next_attempt_at: at,
            now: at,
            report: TransportReport {
                error,
                ..TransportReport::default()
            },
        })
        .unwrap());
}

#[tokio::test]
async fn readyz_names_the_telegram_states_without_printing_a_secret() {
    expect_telegram(
        &[("TELEGRAM_CRITICAL_MODE", "dual")],
        "intentionally_disabled",
        false,
    )
    .await;
    let chats = both_chats();
    expect_telegram(
        &[("TELEGRAM_CHAT_IDS", &chats)],
        "requested_but_unconfigured",
        true,
    )
    .await;
    expect_telegram(
        &[("NOTIFY_SMARTFLOWSOCIAL_TELEGRAM", "true")],
        "requested_but_unconfigured",
        true,
    )
    .await;
    expect_telegram(
        &[
            ("NOTIFY_SMARTFLOWSOCIAL_TELEGRAM", "true"),
            ("TELEGRAM_CHAT_IDS", "{"),
        ],
        "requested_but_unconfigured",
        true,
    )
    .await;
    expect_telegram(
        &[
            ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
            ("TELEGRAM_CHAT_IDS", "{"),
        ],
        "invalid_configuration",
        true,
    )
    .await;
    expect_telegram(
        &[
            ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
            ("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"front-desk"}"#),
        ],
        "invalid_configuration",
        true,
    )
    .await;
    let missing_chat = chats.replace(CHAT_SFS, "");
    expect_telegram(
        &[
            ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
            ("NOTIFY_SMARTFLOWSOCIAL_TELEGRAM", "true"),
            ("TELEGRAM_CHAT_IDS", &missing_chat),
        ],
        "invalid_configuration",
        true,
    )
    .await;
    expect_telegram(
        &[
            ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
            ("TELEGRAM_CHAT_IDS", &chats),
        ],
        "configured_unverified",
        false,
    )
    .await;
    expect_telegram(
        &[
            ("EMERGENCY_DISABLE_TELEGRAM", "true"),
            ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
            ("TELEGRAM_CHAT_IDS", &chats),
        ],
        "unavailable",
        true,
    )
    .await;

    let server = Server::start(&[
        ("WATCHDOG_ENABLED", "false"),
        ("ALERTS_ENABLED", "false"),
        ("TELEGRAM_BOT_TOKEN", TELEGRAM_TOKEN),
        ("TELEGRAM_CHAT_IDS", &chats),
    ])
    .await;
    let at = watchdog_native::now_ms() + 120_000;
    record_telegram(
        &server.store,
        "tg-sfs-accepted",
        "smartflowsocial",
        DeliveryState::RelayAccepted,
        None,
        at,
    );
    let (status, view) = {
        let response = server.get("/readyz", None).await;
        (response.status(), body(response).await)
    };
    assert_eq!(
        view["transports"]["telegram"], "configured_unverified",
        "{view}"
    );
    assert_eq!(status, StatusCode::OK, "{view}");
    record_telegram(
        &server.store,
        "tg-nm-accepted",
        "nostrmash",
        DeliveryState::RelayAccepted,
        None,
        at + 1,
    );
    let (status, view) = {
        let response = server.get("/readyz", None).await;
        (response.status(), body(response).await)
    };
    assert_eq!(view["transports"]["telegram"], "healthy", "{view}");
    assert_eq!(status, StatusCode::OK, "{view}");
    record_telegram(
        &server.store,
        "tg-sfs-failed",
        "smartflowsocial",
        DeliveryState::Failed,
        Some("timeout"),
        at + 2,
    );
    let (status, view) = {
        let response = server.get("/readyz", None).await;
        (response.status(), body(response).await)
    };
    assert_eq!(view["transports"]["telegram"], "degraded", "{view}");
    assert_eq!(view["ready"], true, "{view}");
    assert_eq!(status, StatusCode::OK, "{view}");
    record_telegram(
        &server.store,
        "tg-nm-rejected",
        "nostrmash",
        DeliveryState::Failed,
        Some("unauthorized"),
        at + 3,
    );
    let response = server.get("/readyz", None).await;
    let status = response.status();
    let view = body(response).await;
    let text = view.to_string();
    assert_eq!(view["transports"]["telegram"], "unavailable", "{view}");
    assert_eq!(view["ready"], false, "{view}");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{view}");
    for secret in [TELEGRAM_TOKEN, CHAT_SFS, CHAT_NM] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[tokio::test]
async fn operator_routes_require_the_operator_token() {
    let server = Server::start(&[]).await;
    let reads = [
        "/v1/diagnostics/monitors",
        "/v1/status/transports",
        "/v1/outbox/failed",
        "/v1/outbox/alt_missing",
        "/v1/diagnostics/relays?project=smartflowsocial",
        "/v1/diagnostics/marmot?project=smartflowsocial",
        "/v1/incidents",
        "/v1/monitors/sfs-web/history",
        "/v1/monitors/sfs-web/uptime",
        "/v1/monitors",
        "/v1/monitors?days=90",
        "/v1/maintenance",
        "/metrics",
    ];
    for path in reads {
        for token in [None, Some("wrong-token")] {
            assert_eq!(
                server.get(path, token).await.status(),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }
    let writes = [
        "/v1/diagnostics/test-alert",
        "/v1/outbox/alt_missing/ack",
        "/v1/outbox/alt_missing/retry",
        "/v1/incidents/inc_missing/ack",
        "/v1/diagnostics/marmot/onboard",
        "/v1/monitors/sfs-web/maintenance",
        "/v1/maintenance/mw_missing/end",
        "/v1/catalog",
        "/v1/catalog/rollback",
    ];
    for path in writes {
        assert_eq!(
            server
                .post(path, None, json!({"projectId": "smartflowsocial"}))
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
    // A migration request is refused before its action is even read.
    assert_eq!(
        server
            .post(
                "/v1/diagnostics/marmot/onboard",
                Some("wrong-token"),
                json!({"migration": "commit", "projectId": "smartflowsocial"}),
            )
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn operator_routes_are_closed_when_no_token_is_configured() {
    let server = Server::start(&[("OPERATOR_TOKEN", "")]).await;

    let failed = server.get("/v1/outbox/failed", Some("anything")).await;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body(failed).await["error"], "not_configured");

    // An empty configured token never equals an empty presented one.
    assert_eq!(
        server
            .get("/v1/diagnostics/monitors", Some(""))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_operator_can_read_diagnostics_and_the_outbox() {
    let server = Server::start(&[]).await;

    let monitors = server.get("/v1/diagnostics/monitors", Some(OPERATOR)).await;
    assert_eq!(monitors.status(), StatusCode::OK);
    assert!(body(monitors).await.is_object());

    let transports = server.get("/v1/status/transports", Some(OPERATOR)).await;
    assert_eq!(transports.status(), StatusCode::OK);

    let failed = server.get("/v1/outbox/failed", Some(OPERATOR)).await;
    assert_eq!(failed.status(), StatusCode::OK);

    assert_eq!(
        server
            .get("/v1/outbox/alt_missing", Some(OPERATOR))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn history_uptime_incidents_and_metrics_are_served_over_http() {
    let server = Server::start(&[("ENABLE_SFS_WEB", "true")]).await;
    let now = watchdog_native::now_ms();
    for (age_ms, status, latency_ms) in [
        (120_000, MonitorStatus::Healthy, Some(80)),
        (60_000, MonitorStatus::Down, None),
    ] {
        let mut loaded = server.store.load_memory("sfs-web").unwrap();
        loaded.memory.status = status;
        let check = check_result(status, None, "summary", latency_ms, None);
        let committed = server
            .store
            .commit_check(&CheckCommit {
                monitor_id: "sfs-web",
                project_id: "smartflowsocial",
                previous_generation: loaded.generation,
                memory: &loaded.memory,
                check: &check,
                now: now - age_ms,
                notices: &[],
                alerts: &[],
                record_history: true,
                catalog: CatalogFence::NONE,
            })
            .unwrap()
            .committed;
        assert!(committed);
    }

    let history = server
        .get("/v1/monitors/sfs-web/history?limit=1", Some(OPERATOR))
        .await;
    assert_eq!(history.status(), StatusCode::OK);
    assert_eq!(history.headers()["content-type"], "application/json");
    let history = body(history).await;
    assert_eq!(history["checks"].as_array().unwrap().len(), 1);
    assert_eq!(history["checks"][0]["status"], "down");
    assert_eq!(history["nextBefore"], json!(now - 60_000));

    let refused = server
        .get("/v1/monitors/sfs-web/history?limit=0", Some(OPERATOR))
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let unknown = server
        .get("/v1/monitors/no-such-monitor/uptime", Some(OPERATOR))
        .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let uptime = body(
        server
            .get("/v1/monitors/sfs-web/uptime", Some(OPERATOR))
            .await,
    )
    .await;
    assert_eq!(uptime["windows"]["24h"]["checks"], 2);
    assert_eq!(uptime["windows"]["24h"]["uptime"], json!(0.5));
    assert_eq!(uptime["windows"]["90d"]["averageLatencyMs"], 80);

    let incidents = server
        .get("/v1/incidents?status=open", Some(OPERATOR))
        .await;
    assert_eq!(incidents.status(), StatusCode::OK);
    assert_eq!(body(incidents).await["incidents"], json!([]));

    let metrics = server.get("/metrics", Some(OPERATOR)).await;
    assert_eq!(metrics.status(), StatusCode::OK);
    assert_eq!(
        metrics.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let text = metrics.text().await.unwrap();
    assert!(text.starts_with("# HELP watchdog_build_info "));
    assert!(text.contains(
        "watchdog_monitor_status{project=\"smartflowsocial\",monitor=\"sfs-web\",status=\"down\"} 1\n"
    ));
}

/// Commits one check of `sfs-web` that ended in `status`.
fn commit(server: &Server, status: MonitorStatus, now: i64) {
    let mut loaded = server.store.load_memory("sfs-web").unwrap();
    loaded.memory.status = status;
    let check = check_result(status, None, "summary", Some(50), None);
    let committed = server
        .store
        .commit_check(&CheckCommit {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check,
            now,
            notices: &[],
            alerts: &[],
            record_history: true,
            catalog: CatalogFence::NONE,
        })
        .unwrap()
        .committed;
    assert!(committed);
}

#[tokio::test]
async fn the_dashboard_is_served_with_a_policy_and_the_overview_behind_a_token() {
    let server = Server::start(&[("ENABLE_SFS_WEB", "true")]).await;
    commit(&server, MonitorStatus::Healthy, watchdog_native::now_ms());

    // The page itself holds no data, so it needs no token.
    let root = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{}/", server.base))
        .send()
        .await
        .unwrap();
    assert_eq!(root.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(root.headers()["location"], "/dashboard");

    let page = server.get("/dashboard", None).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()["content-type"], "text/html; charset=utf-8");
    let policy = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(policy.starts_with("default-src 'none'; script-src 'sha256-"));
    assert!(policy.contains("connect-src 'self'"));
    assert_eq!(page.headers()["x-content-type-options"], "nosniff");
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    assert_eq!(page.headers()["referrer-policy"], "no-referrer");
    assert_eq!(page.headers()["cache-control"], "no-cache");
    let html = page.text().await.unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<body data-view=\"operator\">"));
    assert!(!html.contains(OPERATOR));

    let overview = server.get("/v1/monitors?days=90", Some(OPERATOR)).await;
    assert_eq!(overview.status(), StatusCode::OK);
    assert_eq!(overview.headers()["content-type"], "application/json");
    assert_eq!(overview.headers()["cache-control"], "no-store");
    let overview = body(overview).await;
    assert_eq!(overview["operator"], true);
    let web = &overview["monitors"][0];
    assert_eq!(web["id"], "sfs-web");
    assert_eq!(web["status"], "healthy");
    assert_eq!(web["dailyUptime"].as_array().unwrap().len(), 90);
    assert_eq!(web["dailyUptime"][89], json!(1.0));
    // Every other bundled monitor is listed and is off.
    let monitors = overview["monitors"].as_array().unwrap();
    assert!(monitors.len() > 1);
    assert!(monitors[1..]
        .iter()
        .all(|monitor| monitor["status"] == "disabled"));

    let refused = server.get("/v1/monitors?days=7", Some(OPERATOR)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

    let off = Server::start(&[("DASHBOARD_ENABLED", "false")]).await;
    assert_eq!(off.get("/", None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        off.get("/dashboard", None).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_dashboard_accepts_its_two_tokens_and_rejects_any_other() {
    const READER: &str = "status-reader-token-0001";
    let server = Server::start(&[("STATUS_READ_TOKEN", READER)]).await;

    // The page reads these with either token. A prefix of a real token is not that token.
    let shared = [
        "/v1/monitors",
        "/v1/monitors?days=90",
        "/v1/monitors/sfs-web/history?limit=20",
        "/v1/monitors/sfs-web/uptime",
        "/v1/maintenance",
        "/metrics",
    ];
    for path in shared {
        for token in [OPERATOR, READER] {
            assert_eq!(
                server.get(path, Some(token)).await.status(),
                StatusCode::OK,
                "{path} {token}"
            );
        }
        for token in [
            None,
            Some("wrong-token"),
            Some("operator-token-for-route-test"),
            Some("status-reader-token-000"),
        ] {
            assert_eq!(
                server.get(path, token).await.status(),
                StatusCode::UNAUTHORIZED,
                "{path} {token:?}"
            );
        }
    }

    let operator_view = body(server.get("/v1/monitors", Some(OPERATOR)).await).await;
    assert_eq!(operator_view["operator"], true);
    let reader_view = body(server.get("/v1/monitors", Some(READER)).await).await;
    assert_eq!(reader_view["operator"], false);
    assert!(reader_view["monitors"].as_array().unwrap().len() > 1);

    // Incidents and failed alerts can quote a service. The read token does not see them.
    let operator_only = [
        "/v1/incidents?status=open&limit=100",
        "/v1/incidents?status=closed&limit=20",
        "/v1/outbox/failed",
        "/v1/outbox/evidence",
    ];
    for path in operator_only {
        assert_eq!(
            server.get(path, Some(OPERATOR)).await.status(),
            StatusCode::OK,
            "{path}"
        );
        for token in [None, Some(READER), Some("wrong-token")] {
            let response = server.get(path, token).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{path} {token:?}"
            );
            assert_eq!(body(response).await["error"], "unauthorized");
        }
    }

    let writes = [
        ("/v1/diagnostics/test-alert", json!({})),
        ("/v1/monitors/sfs-web/maintenance", json!({"minutes": 30})),
        ("/v1/maintenance/mw_missing/end", json!({})),
        ("/v1/incidents/inc_missing/ack", json!({})),
        ("/v1/incidents/inc_missing/silence", json!({"minutes": 60})),
        ("/v1/outbox/alt_missing/retry", json!({})),
    ];
    for (path, payload) in writes {
        for token in [None, Some(READER), Some("wrong-token")] {
            let response = server.post(path, token, payload.clone()).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{path} {token:?}"
            );
            assert_eq!(body(response).await["error"], "unauthorized");
        }
    }
    let listed = body(server.get("/v1/maintenance", Some(OPERATOR)).await).await;
    assert_eq!(listed["windows"], json!([]));

    assert_eq!(
        server
            .post("/v1/diagnostics/test-alert", Some(OPERATOR), json!({}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        server
            .post("/v1/maintenance/mw_missing/end", Some(OPERATOR), json!({}))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server
            .post("/v1/incidents/inc_missing/ack", Some(OPERATOR), json!({}))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server
            .post(
                "/v1/incidents/inc_missing/silence",
                Some(OPERATOR),
                json!({"minutes": 60}),
            )
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        server
            .post("/v1/outbox/alt_missing/retry", Some(OPERATOR), json!({}))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let started = server
        .post(
            "/v1/monitors/sfs-web/maintenance",
            Some(OPERATOR),
            json!({"minutes": 30}),
        )
        .await;
    assert_eq!(started.status(), StatusCode::CREATED);
    let id = body(started).await["id"].as_str().unwrap().to_string();
    let end = format!("/v1/maintenance/{id}/end");
    let refused = server.post(&end, Some(READER), json!({})).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body(refused).await["error"], "unauthorized");
    let still = body(server.get("/v1/maintenance", Some(READER)).await).await;
    assert_eq!(still["windows"].as_array().unwrap().len(), 1);
    assert_eq!(
        server
            .post(&end, Some("wrong-token"), json!({}))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server.post(&end, Some(OPERATOR), json!({})).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_public_status_is_off_by_default_and_reused_for_a_short_time_when_on() {
    let closed = Server::start(&[]).await;
    for path in ["/status", "/v1/public/status"] {
        assert_eq!(
            closed.get(path, None).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
        // The operator token does not open what the deployment left off.
        assert_eq!(
            closed.get(path, Some(OPERATOR)).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let server = Server::start(&[
        ("PUBLIC_STATUS_PAGE", "true"),
        ("PUBLIC_STATUS_TITLE", "Shop status"),
        ("ENABLE_SFS_WEB", "true"),
    ])
    .await;
    let page = server.get("/status", None).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(page.headers().contains_key("content-security-policy"));
    let html = page.text().await.unwrap();
    assert!(html.contains("<title>Shop status</title>"));
    assert!(html.contains("<body data-view=\"public\">"));

    let first = server.get("/v1/public/status", None).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()["content-type"], "application/json");
    assert_eq!(first.headers()["cache-control"], "public, max-age=30");
    let first = first.text().await.unwrap();
    let parsed: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(parsed["title"], "Shop status");
    // The bundled catalog publishes no monitor.
    assert_eq!(parsed["groups"], json!([]));

    // A second request inside the reuse time is answered from memory: it is
    // the same bytes, with the same generation time.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let second = server.get("/v1/public/status", None).await;
    assert_eq!(second.headers()["cache-control"], "public, max-age=30");
    assert_eq!(second.text().await.unwrap(), first);
}

#[tokio::test]
async fn a_maintenance_window_is_started_listed_and_ended_over_http() {
    let server = Server::start(&[]).await;

    let started = server
        .post(
            "/v1/monitors/sfs-web/maintenance",
            Some(OPERATOR),
            json!({"minutes": 45, "note": "relay move"}),
        )
        .await;
    assert_eq!(started.status(), StatusCode::CREATED);
    let window = body(started).await;
    assert_eq!(window["monitorId"], "sfs-web");
    assert_eq!(window["active"], true);
    assert_eq!(
        window["endsAt"].as_i64().unwrap() - window["startsAt"].as_i64().unwrap(),
        45 * 60_000
    );
    let id = window["id"].as_str().unwrap().to_string();
    assert_eq!(
        server
            .store
            .monitors_in_maintenance(watchdog_native::now_ms())
            .unwrap(),
        ["sfs-web"]
    );

    let listed = body(server.get("/v1/maintenance", Some(OPERATOR)).await).await;
    assert_eq!(listed["windows"].as_array().unwrap().len(), 1);
    assert_eq!(listed["windows"][0]["note"], "relay move");
    let overview = body(server.get("/v1/monitors", Some(OPERATOR)).await).await;
    let monitor = overview["monitors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|monitor| monitor["id"] == "sfs-web")
        .unwrap();
    assert_eq!(monitor["maintenance"]["id"], id.as_str());

    for (path, expected) in [
        (
            "/v1/monitors/no-such-monitor/maintenance",
            StatusCode::NOT_FOUND,
        ),
        ("/v1/monitors/sfs-web/maintenance", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            server
                .post(path, Some(OPERATOR), json!({"minutes": 0}))
                .await
                .status(),
            expected,
            "{path}"
        );
    }

    let end = format!("/v1/maintenance/{id}/end");
    let ended = server.post(&end, Some(OPERATOR), json!({})).await;
    assert_eq!(ended.status(), StatusCode::OK);
    assert_eq!(body(ended).await["status"], "ended");
    assert_eq!(
        server.post(&end, Some(OPERATOR), json!({})).await.status(),
        StatusCode::NOT_FOUND
    );
    let listed = body(server.get("/v1/maintenance", Some(OPERATOR)).await).await;
    assert_eq!(listed["windows"], json!([]));
}

#[tokio::test]
async fn a_test_alert_is_queued_for_the_requested_transport_and_can_be_read_back() {
    let server = Server::start(&[("TELEGRAM_CHAT_IDS", r#"{"smartflowsocial":"-1001"}"#)]).await;

    let queued = server
        .post(
            "/v1/diagnostics/test-alert",
            Some(OPERATOR),
            json!({"projectId": "smartflowsocial", "transport": "telegram"}),
        )
        .await;
    let status = queued.status();
    let view = body(queued).await;
    assert!(status.is_success(), "{status} {view}");
    let id = view["alertId"]
        .as_str()
        .or_else(|| view["id"].as_str())
        .unwrap_or_else(|| panic!("no alert id in {view}"))
        .to_string();

    let row = server
        .store
        .read_outbox_row(&id)
        .unwrap()
        .expect("queued row");
    assert_eq!(row.project_id, "smartflowsocial");
    assert_eq!(row.destination.as_str(), "telegram");

    let read = server
        .get(&format!("/v1/outbox/{id}"), Some(OPERATOR))
        .await;
    assert_eq!(read.status(), StatusCode::OK);

    for bad in [
        json!({"projectId": "unknown-project"}),
        json!({"projectId": "smartflowsocial", "transport": "carrier-pigeon"}),
        json!({}),
    ] {
        assert_eq!(
            server
                .post("/v1/diagnostics/test-alert", Some(OPERATOR), bad)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn a_signed_heartbeat_is_stored_once_and_a_bad_one_is_refused() {
    let server = Server::start(&[]).await;
    let payload = r#"{"progress":"job-41","idle":false}"#;

    let accepted = server
        .heartbeat(
            "sfs-worker",
            HEARTBEAT_KEY,
            "nonce-0000000000000001",
            payload,
        )
        .await;
    assert!(accepted.status().is_success(), "{}", accepted.status());
    let stored = server
        .store
        .read_heartbeat("sfs-worker")
        .unwrap()
        .expect("stored heartbeat");
    assert_eq!(stored.progress_token.as_deref(), Some("job-41"));

    // The same nonce cannot be replayed.
    let replayed = server
        .heartbeat(
            "sfs-worker",
            HEARTBEAT_KEY,
            "nonce-0000000000000001",
            payload,
        )
        .await;
    assert!(!replayed.status().is_success());

    let forged = server
        .heartbeat(
            "sfs-worker",
            "another-key-of-sufficient-length-0002",
            "nonce-0000000000000002",
            payload,
        )
        .await;
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);

    let malformed = server
        .heartbeat(
            "sfs-worker",
            HEARTBEAT_KEY,
            "nonce-0000000000000003",
            r#"{"progress":{"nested":true}}"#,
        )
        .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    // Only heartbeat monitors accept heartbeats.
    for monitor in ["sfs-web", "no-such-monitor"] {
        let missing = server
            .heartbeat(monitor, HEARTBEAT_KEY, "nonce-0000000000000004", payload)
            .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{monitor}");
    }
}

#[tokio::test]
async fn a_request_body_above_the_limit_is_refused_before_the_handler_runs() {
    let server = Server::start(&[]).await;

    let oversized = server
        .post(
            "/v1/diagnostics/test-alert",
            Some(OPERATOR),
            json!({"projectId": "smartflowsocial", "padding": "x".repeat(17 * 1024)}),
        )
        .await;

    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn status_is_signed_when_a_signing_key_is_configured() {
    let server = Server::start(&[("STATUS_SIGNING_SECRET", STATUS_KEY)]).await;

    assert_eq!(
        server.get("/v1/status", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // No check cycle has run, so the watchdog reports itself unavailable.
    let status = server.get("/v1/status", Some(OPERATOR)).await;
    assert_eq!(status.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        status.headers()["content-type"].to_str().unwrap(),
        "application/json"
    );
    let signature = status.headers()["x-watchdog-signature"]
        .to_str()
        .unwrap()
        .to_string();
    let bytes = status.bytes().await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(serde_json::from_str::<Value>(text).unwrap().is_object());
    // The signature covers the exact bytes that were sent.
    assert!(
        verify_hmac_sha256(STATUS_KEY, text, &signature),
        "signature does not cover the body"
    );
}

#[tokio::test]
async fn a_migration_request_names_a_known_action_and_an_onboarded_project() {
    let server = Server::start(&[]).await;

    let invalid = server
        .post(
            "/v1/diagnostics/marmot/onboard",
            Some(OPERATOR),
            json!({"migration": "erase", "projectId": "smartflowsocial"}),
        )
        .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body(invalid).await["error"], "invalid_migration_action");

    // Nothing has been onboarded, so the helper is never reached.
    let unbound = server
        .post(
            "/v1/diagnostics/marmot/onboard",
            Some(OPERATOR),
            json!({"migration": "prepare", "projectId": "smartflowsocial", "operationId": "mig-1"}),
        )
        .await;
    assert_eq!(unbound.status(), StatusCode::CONFLICT);
    assert!(body(unbound).await["error"].is_string());
}

#[tokio::test]
async fn status_is_unsigned_without_a_signing_secret_and_readable_with_the_status_token() {
    let server = Server::start(&[("STATUS_READ_TOKEN", "status-reader-token-0001")]).await;

    let status = server
        .get("/v1/status", Some("status-reader-token-0001"))
        .await;
    assert_ne!(status.status(), StatusCode::UNAUTHORIZED);
    assert!(status.headers().get("x-watchdog-signature").is_none());

    // The status token reads status and nothing else.
    assert_eq!(
        server
            .get("/v1/outbox/failed", Some("status-reader-token-0001"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

struct RestoreBuiltin;

impl Drop for RestoreBuiltin {
    fn drop(&mut self) {
        let _ = watchdog_core::catalog::reload(None, watchdog_core::catalog::Runtime::Native);
    }
}

#[tokio::test]
async fn an_operator_publishes_and_rolls_back_a_catalog_without_a_restart() {
    let server = Server::start(&[]).await;
    let _restore = RestoreBuiltin;
    let document = r#"{"version":1,"projects":[{"id":"orders","name":"Orders","senderSecret":"ORDERS_BOT_NSEC"}],"monitors":[{"id":"orders-api","project":"orders","name":"Orders API","kind":"http","enableVar":"ORDERS_ENABLED","severity":"critical","http":{"urlVar":"ORDERS_URL","path":"/ready"}}]}"#;
    let published = server
        .post("/v1/catalog", Some(OPERATOR), json!({"document": document}))
        .await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(body(published).await["revision"], 1);
    assert_eq!(
        server.store.active_catalog_document().unwrap().as_deref(),
        Some(document)
    );
    assert!(watchdog_core::catalog::monitors()
        .iter()
        .any(|monitor| monitor.id.as_ref() == "orders-api"));

    let conflict = server
        .post("/v1/catalog", Some(OPERATOR), json!({"document": document}))
        .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    let edited = document.replace("ORDERS_URL", "ORDERS_READY_URL");
    let second = server
        .post(
            "/v1/catalog",
            Some(OPERATOR),
            json!({"document": edited, "expectedRevision": 1}),
        )
        .await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(body(second).await["revision"], 2);

    let rolled = server
        .post(
            "/v1/catalog/rollback",
            Some(OPERATOR),
            json!({"revision": 1, "expectedRevision": 2}),
        )
        .await;
    assert_eq!(rolled.status(), StatusCode::OK);
    let rolled_id = body(rolled).await["revision"].as_u64().unwrap();
    assert_ne!(rolled_id, 1);
    assert_eq!(
        server.store.active_catalog_document().unwrap().as_deref(),
        Some(document)
    );
    assert_eq!(
        server
            .post(
                "/v1/catalog",
                Some(OPERATOR),
                json!({"document": {"version": 1}, "expectedRevision": rolled_id}),
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

const SEAL_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn an_operator_configures_a_project_without_replacing_builtin_monitors() {
    let open = Server::start(&[]).await;
    assert_eq!(
        open.post(
            "/v1/operator/projects",
            Some(OPERATOR),
            json!({"id":"orders","name":"Orders"})
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let server = Server::start(&[
        ("CATALOG_SEAL_KEY", SEAL_KEY),
        ("STATUS_READ_TOKEN", "status-reader-token-0001"),
    ])
    .await;
    let _restore = RestoreBuiltin;
    for path in [
        "/v1/operator/projects",
        "/v1/operator/monitors",
        "/v1/operator/routes",
        "/v1/operator/credentials/generate",
        "/v1/operator/credentials/import",
        "/v1/operator/catalog/import",
    ] {
        assert_eq!(
            server
                .post(path, Some("status-reader-token-0001"), json!({}))
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
        assert_eq!(
            server.post(path, None, json!({})).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    for path in [
        "/v1/operator/catalog",
        "/v1/operator/revisions",
        "/v1/operator/credentials",
        "/v1/operator/onboarding?project=orders",
    ] {
        assert_eq!(
            server
                .get(path, Some("status-reader-token-0001"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }

    let created = server
        .post(
            "/v1/operator/projects",
            Some(OPERATOR),
            json!({"id":"orders","name":"Orders"}),
        )
        .await;
    assert_eq!(created.status(), StatusCode::OK);
    let revision = body(created).await["revision"].as_u64().unwrap();
    let added = server
        .post(
            "/v1/operator/monitors",
            Some(OPERATOR),
            json!({
                "id": "orders-api",
                "project": "orders",
                "name": "Orders API",
                "url": "https://1.1.1.1/health",
                "expectedRevision": revision
            }),
        )
        .await;
    assert_eq!(added.status(), StatusCode::OK);
    let revision = body(added).await["revision"].as_u64().unwrap();
    let rejected = server
        .post(
            "/v1/operator/monitors",
            Some(OPERATOR),
            json!({
                "id": "orders-meta",
                "project": "orders",
                "name": "Metadata",
                "url": "https://169.254.169.254/",
                "expectedRevision": revision
            }),
        )
        .await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let generated = server
        .post(
            "/v1/operator/credentials/generate",
            Some(OPERATOR),
            json!({"project":"orders","purpose":"nostr_sender","attach":true,"expectedRevision":revision}),
        )
        .await;
    assert_eq!(generated.status(), StatusCode::OK);
    let generated = body(generated).await;
    let text = generated.to_string();
    assert!(!text.contains("nsec1"));
    assert_eq!(generated["publicKey"].as_str().unwrap().len(), 64);
    let document = server.get("/v1/operator/catalog", Some(OPERATOR)).await;
    let document = body(document).await;
    assert!(!document.to_string().contains("nsec1"));
    let ids: Vec<_> = watchdog_core::catalog::monitors()
        .into_iter()
        .map(|monitor| monitor.id.to_string())
        .collect();
    assert!(ids.iter().any(|id| id == "sfs-web"));
    assert!(ids.iter().any(|id| id == "orders-api"));

    let paused = server
        .post(
            "/v1/operator/monitors/pause",
            Some(OPERATOR),
            json!({"id":"orders-api","expectedRevision": generated["revision"].as_u64().unwrap()}),
        )
        .await;
    assert_eq!(paused.status(), StatusCode::OK);
    assert_eq!(
        watchdog_core::catalog::overlay_value("OPERATOR_ON_ORDERS_API").as_deref(),
        Some("false")
    );
    let backup = server
        .post("/v1/operator/credentials/backup", Some(OPERATOR), json!({}))
        .await;
    assert_eq!(backup.status(), StatusCode::OK);
    let backup = body(backup).await;
    assert!(!backup.to_string().contains("nsec1"));
    let id = generated["id"].as_str().unwrap();
    let revoked = server
        .post(
            "/v1/operator/credentials/revoke",
            Some(OPERATOR),
            json!({"id": id}),
        )
        .await;
    assert_eq!(revoked.status(), StatusCode::OK);
    let recovered = server
        .post("/v1/operator/credentials/recover", Some(OPERATOR), backup)
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    let credentials = body(server.get("/v1/operator/credentials", Some(OPERATOR)).await).await;
    let row = credentials["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap();
    assert_eq!(row["usable"], false);
    assert!(!credentials.to_string().contains("nsec1"));
    let setup = server.get("/setup", None).await;
    assert_eq!(setup.status(), StatusCode::OK);
    let html = setup.text().await.unwrap();
    assert!(html.contains("data-view=\"setup\""));
    assert!(html.contains("does not send a test alert"));
}
