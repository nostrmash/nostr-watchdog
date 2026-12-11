//! `POST /v1/catalog` and `POST /v1/catalog/rollback` for a self-hosted document.
//!
//! The document names bindings. A customer URL is not accepted. Sealed
//! credentials are not opened. This runs before the catalog is installed, so
//! an invalid stored revision can be replaced.

use serde_json::json;
use worker::{Env, Request, Response, Result};

use crate::d1_store;
use crate::logic::catalog::parse_catalog_command;

use super::api::operator_authorized;
use super::http::read_limited;
use super::now_ms;

const BODY_LIMIT: usize = 16 * 1024;

pub(super) async fn handle(
    req: &mut Request,
    env: &Env,
    db: &worker::D1Database,
) -> Result<Response> {
    let authorization = req.headers().get("authorization").ok().flatten();
    if !operator_authorized(&authorization, &operator_token(env)) {
        return json_error("unauthorized", 401);
    }
    let rollback = req.path() == "/v1/catalog/rollback";
    let body = match read_limited(req, BODY_LIMIT).await {
        Ok(body) => body,
        Err("payload_too_large") => return json_error("payload_too_large", 413),
        Err(_) => return json_error("invalid_catalog_request", 400),
    };
    let command = match parse_catalog_command(rollback, &body) {
        Ok(command) => command,
        Err(error) => return json_error(error, 400),
    };
    let at = now_ms();
    let written = if let Some(revision) = command.rollback {
        d1_store::rollback_self_hosted(db, revision, command.expected, at).await
    } else {
        d1_store::publish_self_hosted(db, &command.document, command.expected, at).await
    };
    match written {
        Ok(revision) => Response::from_json(&json!({"revision": revision})),
        Err(error) => {
            let text = error.to_string();
            let message = text
                .strip_prefix("database error: ")
                .unwrap_or(text.as_str());
            let status = if message.contains("conflict") {
                409
            } else if message.contains("unknown catalog revision") {
                404
            } else if matches!(error, watchdog_store::StoreError::Poison) {
                503
            } else {
                400
            };
            json_error(message, status)
        }
    }
}

fn json_error(error: &str, status: u16) -> Result<Response> {
    Ok(Response::from_json(&json!({"error": error}))?.with_status(status))
}

pub(super) fn operator_token(env: &Env) -> String {
    if let Ok(secret) = env.secret("OPERATOR_TOKEN") {
        return secret.to_string();
    }
    if let Ok(value) = env.var("OPERATOR_TOKEN") {
        return value.to_string();
    }
    String::new()
}
