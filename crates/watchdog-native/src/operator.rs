//! Operator catalog and credential routes.
//!
//! The operator token is required. A reader token is rejected. Secrets are
//! sealed before they are stored and are not written into the response.

use std::collections::{HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;
use watchdog_core::catalog::{self, CatalogTrust, Runtime};
use watchdog_core::catalog_book::CatalogBook;
use watchdog_core::operator::{self, BaseIndex, KnownCredential};
use watchdog_notify::{
    generate_dedicated_sender, generate_operational_token, import_dedicated_sender, public_key_hex,
};
use watchdog_store::{open_secret, CatalogSession, SealedCredentialRow, SqliteStore, StoreError};

use crate::{now_ms, AppState};

pub fn opened_secrets(
    store: &SqliteStore,
    vars: &HashMap<String, String>,
) -> HashMap<String, String> {
    let Some(key) = seal_key(vars) else {
        return HashMap::new();
    };
    store
        .open_catalog(&key)
        .map(|session| session.book.opened_secrets())
        .unwrap_or_default()
}

pub fn resolve(
    vars: &HashMap<String, String>,
    secrets: &HashMap<String, String>,
    key: &str,
) -> String {
    operator::resolve_setting(
        key,
        &|name| vars.get(name).cloned().unwrap_or_default(),
        &catalog::overlay_map(),
        secrets,
    )
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
    action: &'static str,
) -> (StatusCode, Json<Value>) {
    if !authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        );
    }
    let request = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(value) => value,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error":"invalid_operator_request"})),
                )
            }
        }
    };
    if request.get("personalKey").is_some() || request.get("personalPrivateKey").is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"personal_key_rejected"})),
        );
    }
    let Some(key) = seal_key(&state.vars) else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":"seal_unconfigured"})),
        );
    };
    let mut session = match state.store.open_catalog(&key) {
        Ok(session) => session,
        Err(error) => return failure(error),
    };
    let outcome = match action {
        "catalog" => Ok(json!({
            "revision": session.book.active_id(),
            "document": session.book.export_document(),
        })),
        "revisions" => Ok(revisions(&session.book)),
        "credentials" => Ok(json!({"credentials": public_credentials(&session.book)})),
        "onboarding" => Ok(onboarding_body(&state, &session.book, &request)),
        "backup" => backup(&state.store, &mut session, &key),
        "recover" => recover(&mut session, &key, &request),
        "generate" => generate(&mut session, &request),
        "import-credential" => import_credential(&mut session, &request),
        "rotate" => rotate(&mut session, &request),
        "revoke" => revoke(&mut session, &request),
        "delete" => delete_credential(&mut session, &request),
        _ => publish_change(&mut session, action, &request),
    };
    let value = match outcome {
        Ok(value) => value,
        Err(error) => return operator_error(&error),
    };
    if !matches!(
        action,
        "catalog" | "revisions" | "credentials" | "onboarding"
    ) {
        if let Err(error) = state.store.commit_catalog(&key, &session) {
            return failure(error);
        }
        if let Err(error) = reload(&state) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"catalog_reload_rejected","detail":error})),
            );
        }
    }
    (StatusCode::OK, Json(value))
}

fn publish_change(
    session: &mut CatalogSession,
    action: &str,
    request: &Value,
) -> Result<Value, String> {
    let expected = expected_revision(request)?;
    let current = session.book.export_document().unwrap_or("").to_string();
    let document = operator::apply_change(
        action,
        &current,
        request,
        &base_index(),
        &known(&session.book),
        Runtime::Native,
    )?;
    let revision = session.book.publish(
        &document,
        expected,
        "operator",
        now_ms(),
        Runtime::Native,
        CatalogTrust::SelfHosted,
    )?;
    Ok(json!({"revision": revision}))
}

fn generate(session: &mut CatalogSession, request: &Value) -> Result<Value, String> {
    let project = text(request, "project")?;
    let purpose = request
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("nostr_sender");
    let (material, entropy, public_key) = if purpose == "nostr_sender" {
        let sender = generate_dedicated_sender()?;
        reject_recipient(&session.book, project, &sender.public_key)?;
        (sender.secret, sender.entropy, Some(sender.public_key))
    } else if matches!(purpose, "probe" | "email" | "telegram") {
        let (entropy, material) = generate_operational_token()?;
        (material, entropy, None)
    } else {
        return Err("credential purpose is invalid".into());
    };
    let id = session
        .book
        .import_material(project, purpose, &material, &entropy, now_ms())?;
    attach_sender(session, request, project, &id)?;
    drop(material);
    Ok(json!({
        "id": id,
        "projectId": project,
        "purpose": purpose,
        "publicKey": public_key,
        "revision": session.book.active_id(),
    }))
}

fn import_credential(session: &mut CatalogSession, request: &Value) -> Result<Value, String> {
    let project = text(request, "project")?;
    let purpose = request
        .get("purpose")
        .and_then(Value::as_str)
        .unwrap_or("nostr_sender");
    let raw = text(request, "sender")?;
    let (material, entropy, public_key) = if purpose == "nostr_sender" {
        let sender = import_dedicated_sender(raw)?;
        reject_recipient(&session.book, project, &sender.public_key)?;
        (sender.secret, sender.entropy, Some(sender.public_key))
    } else if matches!(purpose, "probe" | "email" | "telegram") {
        if raw.starts_with("nsec1") || raw.len() > 512 {
            return Err("credential_purpose_mismatch".into());
        }
        let mut entropy = [0u8; 32];
        let digest = watchdog_core::crypto::sha256_hex(raw.as_bytes());
        for (index, byte) in entropy.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16).unwrap_or(0);
        }
        (raw.to_string(), entropy, None)
    } else {
        return Err("credential purpose is invalid".into());
    };
    let id = session
        .book
        .import_material(project, purpose, &material, &entropy, now_ms())?;
    attach_sender(session, request, project, &id)?;
    drop(material);
    Ok(json!({
        "id": id,
        "projectId": project,
        "purpose": purpose,
        "publicKey": public_key,
        "revision": session.book.active_id(),
    }))
}

fn rotate(session: &mut CatalogSession, request: &Value) -> Result<Value, String> {
    let previous = text(request, "id")?;
    let purpose = session
        .book
        .credential_meta()
        .into_iter()
        .find(|row| row.id == previous && row.usable)
        .map(|row| row.purpose)
        .ok_or_else(|| "credential is not active".to_string())?;
    let project = session
        .book
        .credential_meta()
        .into_iter()
        .find(|row| row.id == previous)
        .map(|row| row.project_id)
        .ok_or_else(|| "credential is not active".to_string())?;
    let (material, entropy, public_key) = if purpose == "nostr_sender" {
        let sender = generate_dedicated_sender()?;
        (sender.secret, sender.entropy, Some(sender.public_key))
    } else {
        let raw = text(request, "sender")?;
        if raw.starts_with("nsec1") {
            return Err("credential_purpose_mismatch".into());
        }
        let (entropy, _) = generate_operational_token()?;
        (raw.to_string(), entropy, None)
    };
    let id = session
        .book
        .rotate_material(previous, &material, &entropy, now_ms())?;
    drop(material);
    Ok(json!({
        "id": id,
        "previousId": previous,
        "projectId": project,
        "purpose": purpose,
        "publicKey": public_key,
    }))
}

fn revoke(session: &mut CatalogSession, request: &Value) -> Result<Value, String> {
    let id = text(request, "id")?;
    session.book.revoke(id, now_ms())?;
    Ok(json!({"id": id, "usable": false}))
}

fn delete_credential(session: &mut CatalogSession, request: &Value) -> Result<Value, String> {
    let id = text(request, "id")?;
    session.book.delete_credential(id, now_ms())?;
    Ok(json!({"id": id, "usable": false}))
}

fn backup(
    store: &SqliteStore,
    session: &mut CatalogSession,
    key: &[u8; 32],
) -> Result<Value, String> {
    session.book.note_backup(now_ms());
    let _ = key;
    let rows = store
        .sealed_credentials()
        .map_err(|error| error.to_string())?;
    Ok(json!({
        "credentials": rows.into_iter().map(sealed_json).collect::<Vec<_>>(),
        "audits": session.book.audits().iter().map(|row| json!({
            "operation": row.operation,
            "credentialId": row.credential_id,
            "previousCredentialId": row.previous_credential_id,
            "revisionId": row.revision_id,
            "at": row.at,
        })).collect::<Vec<_>>(),
    }))
}

fn recover(session: &mut CatalogSession, key: &[u8; 32], request: &Value) -> Result<Value, String> {
    let rows = request
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| "backup is invalid".to_string())?;
    let mut restored = Vec::new();
    for row in rows {
        let id = text(row, "id")?;
        let project = text(row, "projectId")?;
        let usable = row
            .get("usable")
            .and_then(Value::as_bool)
            .ok_or_else(|| "backup is invalid".to_string())?;
        let (purpose, material) = if usable {
            opened_backup(key, id, row)?
        } else {
            ("nostr_sender".to_string(), String::new())
        };
        session
            .book
            .recover_material(id, project, &purpose, &material, usable, now_ms())?;
        let usable_now = session
            .book
            .credential_meta()
            .into_iter()
            .any(|credential| credential.id == id && credential.usable);
        restored.push(json!({"id": id, "usable": usable_now}));
        drop(material);
    }
    Ok(json!({"credentials": restored}))
}

fn opened_backup(key: &[u8; 32], id: &str, row: &Value) -> Result<(String, String), String> {
    let nonce = decode_hex(text(row, "nonce")?)?;
    let ciphertext = decode_hex(text(row, "ciphertext")?)?;
    let secret = open_secret(key, id, &nonce, &ciphertext).map_err(|_| "backup is invalid")?;
    Ok(split_secret(&secret))
}

fn split_secret(secret: &str) -> (String, String) {
    match secret.split_once('\u{1e}') {
        Some((purpose, material)) => (purpose.to_string(), material.to_string()),
        None => ("nostr_sender".to_string(), secret.to_string()),
    }
}

fn attach_sender(
    session: &mut CatalogSession,
    request: &Value,
    project: &str,
    id: &str,
) -> Result<(), String> {
    if request.get("attach").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let expected = expected_revision(request)?;
    let current = session.book.export_document().unwrap_or("").to_string();
    let document = operator::set_project_sender(&current, project, id, &known(&session.book))?;
    session.book.publish(
        &document,
        expected,
        "operator",
        now_ms(),
        Runtime::Native,
        CatalogTrust::SelfHosted,
    )?;
    Ok(())
}

fn reject_recipient(book: &CatalogBook, project: &str, public_key: &str) -> Result<(), String> {
    let Some(document) = book.export_document() else {
        return Ok(());
    };
    let Ok(value) = serde_json::from_str::<Value>(document) else {
        return Ok(());
    };
    let recipient = value
        .get("routes")
        .and_then(|routes| routes.get(project))
        .and_then(|route| route.get("recipient"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !recipient.is_empty() && recipient.eq_ignore_ascii_case(public_key) {
        return Err("recipient_key_rejected".into());
    }
    Ok(())
}

fn onboarding_body(state: &AppState, book: &CatalogBook, request: &Value) -> Value {
    let project = request.get("project").and_then(Value::as_str).unwrap_or("");
    let joined = state
        .store
        .marmot_project(project)
        .ok()
        .flatten()
        .is_some_and(|row| {
            row.peer_pubkey
                .as_ref()
                .is_some_and(|peer| !peer.is_empty())
                && row
                    .conversation_id
                    .as_ref()
                    .is_some_and(|conversation| !conversation.is_empty())
        });
    let document = book.export_document().unwrap_or("");
    let mut status = operator::onboarding(document, project, &known(book), joined);
    if let Some(object) = status.as_object_mut() {
        object.insert("revision".into(), json!(book.active_id()));
    }
    status
}

fn public_credentials(book: &CatalogBook) -> Vec<Value> {
    let secrets = book.opened_secrets();
    book.credential_meta()
        .into_iter()
        .map(|row| {
            let public_key = secrets.get(&row.id).and_then(|secret| {
                if row.purpose == "nostr_sender" {
                    public_key_hex(secret).ok()
                } else {
                    None
                }
            });
            json!({
                "id": row.id,
                "projectId": row.project_id,
                "purpose": row.purpose,
                "usable": row.usable,
                "publicKey": public_key,
            })
        })
        .collect()
}

fn revisions(book: &CatalogBook) -> Value {
    let rows: Vec<_> = book
        .snapshot()
        .revisions
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "hash": row.hash,
                "author": row.author,
                "at": row.at,
            })
        })
        .collect();
    json!({"active": book.active_id(), "revisions": rows})
}

fn known(book: &CatalogBook) -> Vec<KnownCredential> {
    book.credential_meta()
        .into_iter()
        .map(|row| KnownCredential {
            id: row.id,
            project_id: row.project_id,
            purpose: row.purpose,
            usable: row.usable,
        })
        .collect()
}

fn base_index() -> BaseIndex {
    BaseIndex {
        projects: catalog::projects()
            .into_iter()
            .map(|project| project.id.to_string())
            .collect(),
        monitors: catalog::monitors()
            .into_iter()
            .map(|monitor| (monitor.id.to_string(), monitor.enable_var.to_string()))
            .collect(),
    }
}

fn reload(state: &AppState) -> Result<(), String> {
    let stored = state
        .store
        .active_catalog_document()
        .map_err(|error| error.to_string())?;
    crate::config::reload_preferred(&state.vars, stored.as_deref()).map(|_| ())
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let operator = state
        .vars
        .get("OPERATOR_TOKEN")
        .map(String::as_str)
        .unwrap_or("");
    watchdog_core::crypto::operator_authorized(header, operator)
}

fn seal_key(vars: &HashMap<String, String>) -> Option<[u8; 32]> {
    let raw = vars.get("CATALOG_SEAL_KEY")?;
    let mut key = [0u8; 32];
    if raw.len() != 64 {
        return None;
    }
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16).ok()?;
    }
    let forbidden: HashSet<&str> = [
        "MARMOT_STORAGE_KEY",
        "OPERATOR_TOKEN",
        "STATUS_READER_TOKEN",
        "STATUS_SIGNING_KEY",
    ]
    .into_iter()
    .collect();
    if forbidden
        .iter()
        .any(|name| vars.get(*name).is_some_and(|value| value == raw))
    {
        return None;
    }
    Some(key)
}

fn expected_revision(body: &Value) -> Result<Option<u64>, String> {
    match body.get("expectedRevision") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| "invalid_catalog_revision".to_string()),
        Some(_) => Err("invalid_catalog_revision".into()),
    }
}

fn text<'a>(body: &'a Value, key: &str) -> Result<&'a str, String> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{key} is invalid"))
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("backup is invalid".into());
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        out.push(
            u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| "backup is invalid")?,
        );
    }
    Ok(out)
}

fn sealed_json(row: SealedCredentialRow) -> Value {
    json!({
        "id": row.id,
        "projectId": row.project_id,
        "nonce": row.nonce_hex,
        "ciphertext": row.ciphertext_hex,
        "usable": row.usable,
    })
}

fn failure(error: StoreError) -> (StatusCode, Json<Value>) {
    let status = if matches!(error, StoreError::Poison) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({"error": error.to_string()})))
}

fn operator_error(error: &str) -> (StatusCode, Json<Value>) {
    let status = if error.contains("conflict") {
        StatusCode::CONFLICT
    } else if error.contains("unknown catalog revision") || error.contains("unknown credential") {
        StatusCode::NOT_FOUND
    } else if error == "catalog_managed_as_document" || error == "seal_unconfigured" {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(json!({"error": error})))
}
