//! The shared HTTP API, served from D1, and the runtime-fence diagnostic.

use watchdog_engine::{ApiRequest, ApiResponse};
use watchdog_store::{CatalogFence, CheckCommit};
use worker::{Headers, Method, Request, Response, Result};

use crate::d1_store::{self, D1Store};

use super::http::read_limited;

/// The exact bytes, content type and headers the shared API produced.
pub(super) fn exact_response(response: ApiResponse) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", response.content_type)?;
    for (name, value) in &response.headers {
        headers.set(name, value)?;
    }
    if let Some(signature) = &response.signature {
        headers.set("x-watchdog-signature", signature)?;
    }
    Ok(Response::from_bytes(response.body_bytes)?
        .with_headers(headers)
        .with_status(response.status))
}

pub(super) fn schema_error(error: &watchdog_store::StoreError) -> &'static str {
    if error.to_string() == "schema_unsupported" {
        "schema_unsupported"
    } else {
        "schema_not_ready"
    }
}

pub(super) fn operator_authorized(header: &Option<String>, operator: &str) -> bool {
    watchdog_core::crypto::operator_authorized(header.as_deref().unwrap_or(""), operator)
}

fn raw_query(req: &Request) -> String {
    req.url()
        .ok()
        .and_then(|url| url.query().map(str::to_string))
        .unwrap_or_default()
}

pub(super) async fn api_request(
    req: &mut Request,
    operator: &str,
    marmot_supported: bool,
) -> Option<ApiRequest> {
    let path = req.path();
    let authorization = req.headers().get("authorization").ok().flatten();
    let header = |name: &str| req.headers().get(name).ok().flatten().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match (req.method(), parts.as_slice()) {
        (Method::Get, ["v1", "status"]) => Some(ApiRequest::Status {
            authorization,
            marmot_supported,
        }),
        (Method::Get, ["metrics"]) => Some(ApiRequest::Metrics { authorization }),
        (Method::Get, ["v1", "monitors"]) => Some(ApiRequest::MonitorsOverview {
            authorization,
            query: raw_query(req),
        }),
        (Method::Get, ["v1", "public", "status"]) => Some(ApiRequest::PublicStatus),
        (Method::Get, ["v1", "incidents"]) => Some(ApiRequest::Incidents {
            authorization,
            query: raw_query(req),
        }),
        (Method::Get, ["v1", "monitors", monitor_id, "history"]) => {
            Some(ApiRequest::MonitorHistory {
                authorization,
                monitor_id: (*monitor_id).to_string(),
                query: raw_query(req),
            })
        }
        (Method::Get, ["v1", "monitors", monitor_id, "uptime"]) => {
            Some(ApiRequest::MonitorUptime {
                authorization,
                monitor_id: (*monitor_id).to_string(),
            })
        }
        (Method::Get, ["v1", "outbox", "failed"]) => {
            Some(ApiRequest::FailedOutbox { authorization })
        }
        (Method::Get, ["v1", "outbox", "evidence"]) => {
            Some(ApiRequest::DeliveryEvidence { authorization })
        }
        (Method::Get, ["v1", "outbox", "dead-letters"]) => {
            Some(ApiRequest::ExportDeadLetters { authorization })
        }
        (Method::Get, ["v1", "maintenance"]) => Some(ApiRequest::MaintenanceList { authorization }),
        (Method::Post, ["v1", "maintenance", id, "end"]) => Some(ApiRequest::MaintenanceEnd {
            authorization,
            id: (*id).to_string(),
        }),
        (Method::Post, ["v1", "monitors", monitor_id, "maintenance"]) => {
            let monitor_id = (*monitor_id).to_string();
            if !operator_authorized(&authorization, operator) {
                return Some(ApiRequest::MaintenanceStart {
                    authorization,
                    monitor_id,
                    body: Vec::new(),
                });
            }
            match read_limited(req, 2_048).await {
                Ok(body) => Some(ApiRequest::MaintenanceStart {
                    authorization,
                    monitor_id,
                    body,
                }),
                Err(error) => Some(ApiRequest::Rejected { status: 413, error }),
            }
        }
        (Method::Get, ["v1", "diagnostics", "relays"]) => {
            let project = req
                .url()
                .ok()
                .and_then(|url| {
                    url.query_pairs()
                        .find(|(key, _)| key == "project")
                        .map(|(_, value)| value.into_owned())
                })
                .unwrap_or_default();
            Some(ApiRequest::Relays {
                authorization,
                project,
            })
        }
        (Method::Get, ["v1", "diagnostics", "marmot"]) => {
            let project = req
                .url()
                .ok()
                .and_then(|url| {
                    url.query_pairs()
                        .find(|(key, _)| key == "project")
                        .map(|(_, value)| value.into_owned())
                })
                .unwrap_or_default();
            Some(ApiRequest::MarmotDiagnostic {
                authorization,
                project,
            })
        }
        (Method::Get, ["v1", "outbox", id])
            if !matches!(*id, "failed" | "evidence" | "dead-letters") =>
        {
            Some(ApiRequest::Alert {
                authorization,
                id: (*id).to_string(),
            })
        }
        (Method::Get, ["a", token]) => Some(ApiRequest::AckLink {
            token: (*token).to_string(),
            post: false,
        }),
        (Method::Post, ["a", token]) => Some(ApiRequest::AckLink {
            token: (*token).to_string(),
            post: true,
        }),
        (Method::Post, ["v1", "outbox", id, "ack"]) => Some(ApiRequest::AcknowledgeAlert {
            authorization,
            id: (*id).to_string(),
        }),
        (Method::Post, ["v1", "diagnostics", "marmot", "onboard"]) => {
            if !operator_authorized(&authorization, operator) {
                return Some(ApiRequest::Onboard {
                    authorization,
                    body: Vec::new(),
                });
            }
            match read_limited(req, 2_048).await {
                Ok(body) => Some(ApiRequest::Onboard {
                    authorization,
                    body,
                }),
                Err(error) => Some(ApiRequest::Rejected { status: 413, error }),
            }
        }
        (Method::Post, ["v1", "heartbeats", monitor_id]) => {
            let monitor_id = (*monitor_id).to_string();
            let content_type = header("content-type");
            let timestamp = header("x-watchdog-timestamp");
            let nonce = header("x-watchdog-nonce");
            let signature = header("x-watchdog-signature");
            let body = match read_limited(req, 16_384).await {
                Ok(body) => body,
                Err(error) => return Some(ApiRequest::Rejected { status: 413, error }),
            };
            Some(ApiRequest::Heartbeat {
                monitor_id,
                content_type,
                timestamp,
                nonce,
                signature,
                body,
            })
        }
        (Method::Post, ["v1", "diagnostics", "test-alert"]) => {
            if !operator_authorized(&authorization, operator) {
                return Some(ApiRequest::TestAlert {
                    authorization,
                    body: Vec::new(),
                    transport: None,
                });
            }
            let body = match read_limited(req, 2_048).await {
                Ok(body) => body,
                Err(error) => return Some(ApiRequest::Rejected { status: 413, error }),
            };
            Some(ApiRequest::TestAlert {
                authorization,
                body,
                transport: None,
            })
        }
        (Method::Post, ["v1", "outbox", id, "retry"]) => Some(ApiRequest::RetryOutbox {
            authorization,
            id: (*id).to_string(),
        }),
        (Method::Post, ["v1", "incidents", id, action]) => {
            if !operator_authorized(&authorization, operator) {
                return Some(ApiRequest::Incident {
                    authorization,
                    id: (*id).to_string(),
                    action: (*action).to_string(),
                    body: Vec::new(),
                });
            }
            let body = match read_limited(req, 2_048).await {
                Ok(body) => body,
                Err(error) => return Some(ApiRequest::Rejected { status: 413, error }),
            };
            Some(ApiRequest::Incident {
                authorization,
                id: (*id).to_string(),
                action: (*action).to_string(),
                body,
            })
        }
        _ => None,
    }
}

pub(super) async fn runtime_fence(store: &D1Store<'_>, now: i64) -> Result<Response> {
    let completion = d1_store::probe_completion_fence(store, now)
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let loaded = store
        .load_memory("sfs-web")
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let check = watchdog_core::domain::check_result(
        watchdog_core::domain::MonitorStatus::Healthy,
        None,
        "fence",
        None,
        None,
    );
    let first = store
        .commit_check(&CheckCommit {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check,
            now,
            notices: &[],
            alerts: &[],
            record_history: false,
            catalog: CatalogFence::NONE,
        })
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let second = store
        .commit_check(&CheckCommit {
            monitor_id: "sfs-web",
            project_id: "smartflowsocial",
            previous_generation: loaded.generation,
            memory: &loaded.memory,
            check: &check,
            now,
            notices: &[],
            alerts: &[],
            record_history: false,
            catalog: CatalogFence::NONE,
        })
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let installed = store
        .installed_version("sfs-web")
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let mut body = completion;
    if let Some(object) = body.as_object_mut() {
        object.insert("installedVersion".to_string(), serde_json::json!(installed));
        object.insert(
            "generationFirst".to_string(),
            serde_json::json!(first.committed),
        );
        object.insert(
            "generationSecond".to_string(),
            serde_json::json!(second.committed),
        );
    }
    Response::from_json(&body)
}
