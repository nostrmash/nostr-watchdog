//! The HTTP routes. Most hand the request to the shared API in `watchdog-engine`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use watchdog_core::clock::SystemClock;
use watchdog_core::settings::load_settings;
use watchdog_engine::{handle, ApiRequest, ApiResponse, Engine, Page};

use crate::notifier::NativeNotifier;
use crate::{marmot, now_ms, AppState};

/// Every route of the native API, with the body limit and request deadline.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/status", get(status))
        .route("/v1/status/transports", get(transport_evidence))
        .route("/v1/diagnostics/monitors", get(monitor_diagnostics))
        .route("/v1/heartbeats/{monitor_id}", post(heartbeat))
        .route("/v1/diagnostics/test-alert", post(test_alert))
        .route("/v1/diagnostics/marmot", get(marmot))
        .route("/v1/diagnostics/relays", get(relays))
        .route("/v1/outbox/failed", get(failed))
        .route("/v1/outbox/evidence", get(delivery_evidence))
        .route("/v1/outbox/dead-letters", get(dead_letters))
        .route("/v1/outbox/{id}", get(alert_status))
        .route("/v1/outbox/{id}/ack", post(ack_alert))
        .route("/a/{token}", get(ack_link).post(ack_link))
        .route("/v1/outbox/{id}/retry", post(retry_outbox))
        .route("/v1/diagnostics/marmot/onboard", post(onboard))
        .route("/v1/incidents/{id}/{action}", post(incident))
        .route("/v1/incidents", get(incidents))
        .route("/v1/monitors/{monitor_id}/history", get(monitor_history))
        .route("/v1/monitors/{monitor_id}/uptime", get(monitor_uptime))
        .route(
            "/v1/monitors/{monitor_id}/maintenance",
            post(start_maintenance),
        )
        .route("/v1/maintenance", get(maintenance))
        .route("/v1/probe/{monitor_id}", post(peer_probe))
        .route("/v1/maintenance/{id}/end", post(end_maintenance))
        .route("/v1/catalog", post(publish_catalog))
        .route("/v1/catalog/rollback", post(rollback_catalog))
        .route("/v1/operator/projects", post(operator_project))
        .route("/v1/operator/monitors", post(operator_monitor))
        .route("/v1/operator/monitors/edit", post(operator_monitor_edit))
        .route("/v1/operator/monitors/pause", post(operator_pause))
        .route("/v1/operator/monitors/resume", post(operator_resume))
        .route("/v1/operator/monitors/remove", post(operator_remove))
        .route("/v1/operator/routes", post(operator_route))
        .route("/v1/operator/catalog", get(operator_catalog))
        .route("/v1/operator/catalog/import", post(operator_import))
        .route("/v1/operator/revisions", get(operator_revisions))
        .route("/v1/operator/credentials", get(operator_credentials))
        .route("/v1/operator/credentials/generate", post(operator_generate))
        .route("/v1/operator/credentials/import", post(operator_import_key))
        .route("/v1/operator/credentials/rotate", post(operator_rotate))
        .route("/v1/operator/credentials/revoke", post(operator_revoke))
        .route("/v1/operator/credentials/delete", post(operator_delete))
        .route("/v1/operator/credentials/backup", post(operator_backup))
        .route("/v1/operator/credentials/recover", post(operator_recover))
        .route("/v1/operator/onboarding", get(operator_onboarding))
        .route("/setup", get(setup_page))
        .route("/metrics", get(metrics))
        .route("/v1/monitors", get(monitors_overview))
        .route("/v1/public/status", get(public_status))
        .route("/", get(root))
        .route("/dashboard", get(dashboard))
        .route("/status", get(status_page))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(request_deadline))
        .with_state(state)
}

/// Starts the startup grace period that `/readyz` reports.
pub fn mark_started() {
    let _ = PROCESS_STARTED.set(std::time::Instant::now());
}

async fn request_deadline(request: Request<axum::body::Body>, next: Next) -> impl IntoResponse {
    match tokio::time::timeout(Duration::from_secs(10), next.run(request)).await {
        Ok(response) => response,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "request_timeout").into_response(),
    }
}

static PROCESS_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn startup_grace() -> bool {
    PROCESS_STARTED
        .get()
        .map(|started| started.elapsed() < Duration::from_secs(180))
        .unwrap_or(false)
}

async fn healthz(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(dispatch(&state, ApiRequest::Healthz, None).await.body)
}

async fn readyz(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::Ready {
            marmot_supported: marmot::socket_path(&state.vars).is_some(),
            startup_grace: startup_grace(),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
        Json(response.body),
    )
}

fn operator_authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let authorization = header(headers, "authorization").unwrap_or_default();
    let operator = state
        .vars
        .get("OPERATOR_TOKEN")
        .map(String::as_str)
        .unwrap_or("");
    watchdog_core::crypto::operator_authorized(&authorization, operator)
}

async fn publish_catalog(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    if !operator_authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_catalog_request"})),
        );
    };
    let Some(document) = request.get("document").and_then(Value::as_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"catalog_document_must_be_text"})),
        );
    };
    let Ok(expected) = expected_revision(&request) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_catalog_revision"})),
        );
    };
    match state
        .store
        .publish_self_hosted(document, expected, now_ms())
    {
        Ok(revision) => install_published(&state, revision),
        Err(error) => catalog_failure(error),
    }
}

async fn rollback_catalog(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    if !operator_authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_catalog_request"})),
        );
    };
    let Some(revision) = request.get("revision").and_then(Value::as_u64) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_catalog_revision"})),
        );
    };
    let Ok(expected) = expected_revision(&request) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_catalog_revision"})),
        );
    };
    match state
        .store
        .rollback_self_hosted(revision, expected, now_ms())
    {
        Ok(revision) => install_published(&state, revision),
        Err(error) => catalog_failure(error),
    }
}

async fn operator_project(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "project").await
}

async fn operator_monitor(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "monitor").await
}

async fn operator_monitor_edit(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "monitor-edit").await
}

async fn operator_pause(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "pause").await
}

async fn operator_resume(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "resume").await
}

async fn operator_remove(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "remove").await
}

async fn operator_route(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "route").await
}

async fn operator_catalog(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, Bytes::new(), "catalog").await
}

async fn operator_import(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "import").await
}

async fn operator_revisions(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, Bytes::new(), "revisions").await
}

async fn operator_credentials(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, Bytes::new(), "credentials").await
}

async fn operator_generate(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "generate").await
}

async fn operator_import_key(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "import-credential").await
}

async fn operator_rotate(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "rotate").await
}

async fn operator_revoke(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "revoke").await
}

async fn operator_delete(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "delete").await
}

async fn operator_backup(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "backup").await
}

async fn operator_recover(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    crate::operator::handle(state, headers, body, "recover").await
}

async fn operator_onboarding(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> (StatusCode, Json<Value>) {
    let project = query
        .as_deref()
        .and_then(|query| {
            query
                .split('&')
                .find_map(|part| part.strip_prefix("project="))
        })
        .unwrap_or("");
    let body = serde_json::json!({"project": project}).to_string();
    crate::operator::handle(state, headers, Bytes::from(body), "onboarding").await
}

fn expected_revision(body: &Value) -> Result<Option<u64>, ()> {
    match body.get("expectedRevision") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or(()),
        Some(_) => Err(()),
    }
}

fn install_published(state: &AppState, revision: u64) -> (StatusCode, Json<Value>) {
    let stored = match state.store.active_catalog_document() {
        Ok(document) => document,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"catalog_reload_rejected","revision":revision})),
            );
        }
    };
    match crate::config::reload_preferred(&state.vars, stored.as_deref()) {
        Ok(_) => (StatusCode::OK, Json(json!({"revision": revision}))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"catalog_reload_rejected","revision":revision})),
        ),
    }
}

fn catalog_failure(error: watchdog_store::StoreError) -> (StatusCode, Json<Value>) {
    let text = error.to_string();
    let message = text
        .strip_prefix("database error: ")
        .unwrap_or(text.as_str());
    let status = if message.contains("conflict") {
        StatusCode::CONFLICT
    } else if message.contains("unknown catalog revision") {
        StatusCode::NOT_FOUND
    } else if matches!(error, watchdog_store::StoreError::Poison) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({"error": message})))
}

async fn monitor_diagnostics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !operator_authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    let get = |key: &str| state.vars.get(key).cloned().unwrap_or_default();
    match state.store.monitor_observations() {
        Ok(rows) => (
            StatusCode::OK,
            Json(watchdog_engine::monitor_diagnostics(
                &load_settings(get),
                &get,
                &rows,
            )),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"monitor_status_unavailable"})),
        ),
    }
}

async fn transport_evidence(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !operator_authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    match state.store.transport_evidence() {
        Ok(view) => (StatusCode::OK, Json(view)),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"transport_status_unavailable"})),
        ),
    }
}

async fn status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let response = dispatch(
        &state,
        ApiRequest::Status {
            marmot_supported: marmot::socket_path(&state.vars).is_some(),
            authorization: header(&headers, "authorization"),
        },
        None,
    )
    .await;
    signed(response)
}

async fn heartbeat(
    State(state): State<Arc<AppState>>,
    Path(monitor_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::Heartbeat {
            monitor_id,
            content_type: header(&headers, "content-type").unwrap_or_default(),
            timestamp: header(&headers, "x-watchdog-timestamp").unwrap_or_default(),
            nonce: header(&headers, "x-watchdog-nonce").unwrap_or_default(),
            signature: header(&headers, "x-watchdog-signature").unwrap_or_default(),
            body: body.to_vec(),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn test_alert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::TestAlert {
            authorization: header(&headers, "authorization"),
            body: body.to_vec(),
            transport: None,
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn marmot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<ProjectQuery>,
) -> (StatusCode, Json<Value>) {
    let project = query.project.unwrap_or_default();
    let mut response = dispatch(
        &state,
        ApiRequest::MarmotDiagnostic {
            authorization: header(&headers, "authorization"),
            project: project.clone(),
        },
        None,
    )
    .await;
    if response.status == 200 {
        response.body["authority"] =
            marmot::conversation_readiness(&state.store, &state.vars, &project).await;
    }

    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn alert_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::Alert {
            authorization: header(&headers, "authorization"),
            id,
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn ack_link(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    Path(token): Path<String>,
) -> (StatusCode, HeaderMap, Bytes) {
    signed(
        dispatch(
            &state,
            ApiRequest::AckLink {
                token,
                post: method == axum::http::Method::POST,
            },
            None,
        )
        .await,
    )
}

async fn ack_alert(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::AcknowledgeAlert {
            authorization: header(&headers, "authorization"),
            id,
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn onboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    if let Ok(request) = serde_json::from_slice::<Value>(&body) {
        if let Some(action) = request.get("migration") {
            if !operator_authorized(&state, &headers) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "unauthorized"})),
                );
            }
            let Some(action @ ("prepare" | "test" | "commit" | "cancel")) = action.as_str() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_migration_action"})),
                );
            };
            let project = request["projectId"].as_str().unwrap_or_default();
            let operation = request["operationId"].as_str().unwrap_or_default();
            return match marmot::operator_migrate(
                &state.store,
                &state.vars,
                project,
                operation,
                action,
            )
            .await
            {
                Ok(value) => (StatusCode::OK, Json(value)),
                Err(error) => (StatusCode::CONFLICT, Json(json!({"error": error}))),
            };
        }
    }
    let response = dispatch(
        &state,
        ApiRequest::Onboard {
            authorization: header(&headers, "authorization"),
            body: body.to_vec(),
        },
        None,
    )
    .await;
    if response.status != 202 {
        return (
            StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(response.body),
        );
    }
    let request = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    let project = request
        .get("projectId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let operation = request
        .get("operationId")
        .or_else(|| request.get("idempotencyKey"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let replace = request
        .get("replace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut recorded = response.body;
    match marmot::operator_onboard(&state.store, &state.vars, project, operation, replace).await {
        Ok(transport) => {
            let persisted = state.store.complete_marmot_onboarding(
                project,
                operation,
                transport["pubkey"].as_str().unwrap_or_default(),
                transport["recipient"].as_str().unwrap_or_default(),
                transport["group"].as_str().unwrap_or_default(),
                now_ms(),
            );
            if !matches!(persisted, Ok(true)) {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "connected": false, "error": "onboarding_persistence_failed"
                    })),
                );
            }
            if let Some(object) = recorded.as_object_mut() {
                object.insert("status".to_string(), json!("accepted"));
                object.insert("connected".to_string(), json!(true));
                object.insert(
                    "phase".to_string(),
                    transport
                        .get("phase")
                        .cloned()
                        .unwrap_or(json!("established")),
                );
                object.insert(
                    "accountPrefix".to_string(),
                    transport
                        .get("accountPrefix")
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                object.insert(
                    "group".to_string(),
                    transport.get("group").cloned().unwrap_or(Value::Null),
                );
                object.remove("dependency");
                object.insert(
                    "note".to_string(),
                    json!("The helper recorded this onboarding operation. A group id is not proof the recipient accepted the Welcome."),
                );
            }
        }
        Err(error) => {
            if let Some(object) = recorded.as_object_mut() {
                object.insert("status".to_string(), json!("unavailable"));
                object.insert("connected".to_string(), json!(false));
                object.insert("error".to_string(), json!(error));
                object.insert(
                    "note".to_string(),
                    json!("The operation id is stored. The helper did not establish the conversation."),
                );
            }
        }
    }
    (StatusCode::ACCEPTED, Json(recorded))
}

async fn dead_letters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::ExportDeadLetters {
            authorization: header(&headers, "authorization"),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn delivery_evidence(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::DeliveryEvidence {
            authorization: header(&headers, "authorization"),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn failed(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::FailedOutbox {
            authorization: header(&headers, "authorization"),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn retry_outbox(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::RetryOutbox {
            authorization: header(&headers, "authorization"),
            id,
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn incident(
    State(state): State<Arc<AppState>>,
    Path((id, action)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::Incident {
            authorization: header(&headers, "authorization"),
            id,
            action,
            body: body.to_vec(),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

async fn dispatch(state: &AppState, request: ApiRequest, _body: Option<Bytes>) -> ApiResponse {
    let settings = load_settings(|key| state.vars.get(key).cloned().unwrap_or_default());
    let get = |key: &str| state.vars.get(key).cloned().unwrap_or_default();
    let notifier = NativeNotifier {
        vars: state.vars.clone(),
        store: state.store.clone(),
        timeout_ms: settings.timeout_ms,
        deadline_ms: None,
    };
    handle(
        &Engine {
            store: &state.store,
            settings: &settings,
            get: &get,
            notifier: &notifier,
            clock: &SystemClock,
        },
        request,
        now_ms(),
    )
    .await
}

async fn incidents(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::Incidents {
        authorization: header(&headers, "authorization"),
        query: query.unwrap_or_default(),
    };
    signed(dispatch(&state, request, None).await)
}

async fn monitor_history(
    State(state): State<Arc<AppState>>,
    Path(monitor_id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MonitorHistory {
        authorization: header(&headers, "authorization"),
        monitor_id,
        query: query.unwrap_or_default(),
    };
    signed(dispatch(&state, request, None).await)
}

async fn monitor_uptime(
    State(state): State<Arc<AppState>>,
    Path(monitor_id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MonitorUptime {
        authorization: header(&headers, "authorization"),
        monitor_id,
    };
    signed(dispatch(&state, request, None).await)
}

async fn maintenance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MaintenanceList {
        authorization: header(&headers, "authorization"),
    };
    signed(dispatch(&state, request, None).await)
}

async fn start_maintenance(
    State(state): State<Arc<AppState>>,
    Path(monitor_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MaintenanceStart {
        authorization: header(&headers, "authorization"),
        monitor_id,
        body: body.to_vec(),
    };
    signed(dispatch(&state, request, None).await)
}

async fn end_maintenance(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MaintenanceEnd {
        authorization: header(&headers, "authorization"),
        id,
    };
    signed(dispatch(&state, request, None).await)
}

/// A peer instance asks this one to repeat a check that failed there.
async fn peer_probe(
    State(state): State<Arc<AppState>>,
    Path(monitor_id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let get = |key: &str| state.vars.get(key).cloned().unwrap_or_default();
    let settings = load_settings(get);
    signed(
        watchdog_engine::peer_probe(
            &settings,
            &get,
            &state.http,
            header(&headers, "authorization").as_deref(),
            &monitor_id,
            now_ms(),
        )
        .await,
    )
}

async fn metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::Metrics {
        authorization: header(&headers, "authorization"),
    };
    signed(dispatch(&state, request, None).await)
}

async fn monitors_overview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = ApiRequest::MonitorsOverview {
        authorization: header(&headers, "authorization"),
        query: query.unwrap_or_default(),
    };
    signed(dispatch(&state, request, None).await)
}

/// Anyone may ask for this, so the store is read at most once in the reuse time.
async fn public_status(State(state): State<Arc<AppState>>) -> (StatusCode, HeaderMap, Bytes) {
    let now = now_ms();
    if let Some(cached) = state.public_status.fresh(now) {
        return signed(cached);
    }
    let response = dispatch(&state, ApiRequest::PublicStatus, None).await;
    state.public_status.store(now, &response);
    signed(response)
}

async fn root(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let settings = load_settings(|key| state.vars.get(key).cloned().unwrap_or_default());
    if settings.dashboard {
        Redirect::temporary("/dashboard").into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn dashboard(State(state): State<Arc<AppState>>) -> (StatusCode, HeaderMap, Bytes) {
    signed(dispatch(&state, ApiRequest::Page(Page::Dashboard), None).await)
}

async fn setup_page(State(state): State<Arc<AppState>>) -> (StatusCode, HeaderMap, Bytes) {
    signed(dispatch(&state, ApiRequest::Page(Page::Setup), None).await)
}

async fn status_page(State(state): State<Arc<AppState>>) -> (StatusCode, HeaderMap, Bytes) {
    signed(dispatch(&state, ApiRequest::Page(Page::Status), None).await)
}

/// The exact bytes, content type and headers the shared API produced, with
/// the status signature when there is one.
fn signed(response: ApiResponse) -> (StatusCode, HeaderMap, Bytes) {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(response.content_type),
    );
    for (name, value) in &response.headers {
        if let Ok(value) = value.parse() {
            headers.insert(*name, value);
        }
    }
    if let Some(signature) = response.signature {
        if let Ok(value) = signature.parse() {
            headers.insert("x-watchdog-signature", value);
        }
    }
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        headers,
        Bytes::from(response.body_bytes),
    )
}

async fn relays(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<ProjectQuery>,
) -> (StatusCode, Json<Value>) {
    let response = dispatch(
        &state,
        ApiRequest::Relays {
            authorization: header(&headers, "authorization"),
            project: query.project.unwrap_or_default(),
        },
        None,
    )
    .await;
    (
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(response.body),
    )
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

#[derive(Deserialize)]
struct ProjectQuery {
    project: Option<String>,
}
