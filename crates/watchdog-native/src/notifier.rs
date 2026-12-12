//! Delivery of one outbox row over Marmot, NIP-17, Telegram or a webhook.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};
use watchdog_core::catalog::telegram_chat;
use watchdog_core::clock::SystemClock;
use watchdog_engine::{DeliveryOutcome, Notifier, WebhookRequest};
use watchdog_store::{OutboxRow, SqliteStore};

use crate::{marmot, net, now_ms, relay, AppState};

pub struct NativeNotifier {
    pub vars: HashMap<String, String>,
    pub store: SqliteStore,
    pub timeout_ms: i64,
    pub deadline_ms: Option<i64>,
}

impl NativeNotifier {
    pub fn remaining_ms(&self) -> i64 {
        self.deadline_ms.map_or(self.timeout_ms, |deadline| {
            deadline.saturating_sub(now_ms()).clamp(1, self.timeout_ms)
        })
    }
}

impl Notifier for NativeNotifier {
    async fn deliver_nostr(&self, row: &OutboxRow, claim: &str) -> DeliveryOutcome {
        deliver_nostr(&self.store, &self.vars, row, claim, self.remaining_ms()).await
    }

    async fn deliver_telegram(&self, row: &OutboxRow) -> DeliveryOutcome {
        deliver_telegram(&self.store, &self.vars, row, self.remaining_ms()).await
    }

    async fn post_webhook(&self, request: WebhookRequest) -> Result<u16, String> {
        let allow_private = self
            .vars
            .get("PRIVATE_NETWORK_PROFILE")
            .is_some_and(|value| value == "true");
        post_webhook(request, allow_private, self.remaining_ms()).await
    }

    async fn deliver_marmot(&self, row: &OutboxRow, claim: &str) -> DeliveryOutcome {
        let delivery = marmot::deliver(&self.store, &self.vars, row, claim);
        let Some(deadline) = self.deadline_ms else {
            return delivery.await;
        };
        let remaining = deadline.saturating_sub(now_ms()).max(0) as u64;
        tokio::time::timeout(Duration::from_millis(remaining), delivery)
            .await
            .unwrap_or_else(|_| marmot::ambiguous_timeout())
    }
}

pub fn native_notifier(state: &AppState, timeout_ms: i64) -> NativeNotifier {
    NativeNotifier {
        vars: state.vars.clone(),
        store: state.store.clone(),
        timeout_ms,
        deadline_ms: None,
    }
}

pub async fn deliver_nostr(
    store: &SqliteStore,
    vars: &HashMap<String, String>,
    row: &OutboxRow,
    claim: &str,
    timeout_ms: i64,
) -> DeliveryOutcome {
    let secrets = crate::operator::opened_secrets(store, vars);
    let get = |key: &str| crate::operator::resolve(vars, &secrets, key);
    watchdog_engine::deliver_nip17(
        store,
        &relay::NativeRelay,
        &get,
        row,
        claim,
        timeout_ms,
        &SystemClock,
    )
    .await
}

pub async fn deliver_telegram(
    store: &SqliteStore,
    vars: &HashMap<String, String>,
    row: &OutboxRow,
    timeout_ms: i64,
) -> DeliveryOutcome {
    let secrets = crate::operator::opened_secrets(store, vars);
    let get = |key: &str| crate::operator::resolve(vars, &secrets, key);
    let upper = row.project_id.to_ascii_uppercase().replace('-', "_");
    let specific = get(&format!("TELEGRAM_BOT_TOKEN_{upper}"));
    let token = if specific.is_empty() {
        get("TELEGRAM_BOT_TOKEN")
    } else {
        specific
    };
    let Some(chat) = telegram_chat(&get("TELEGRAM_CHAT_IDS"), &row.project_id) else {
        return terminal("telegram_unavailable");
    };
    if token.is_empty() {
        return terminal("telegram_unavailable");
    }
    let budget = Duration::from_millis(timeout_ms.max(1) as u64);
    let started = std::time::Instant::now();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    let url = if get("ENVIRONMENT") == "test" {
        let Some(fixture) = watchdog_core::settings::telegram_fixture_url(
            "test",
            &get("WATCHDOG_TEST_TELEGRAM_ENDPOINT"),
        ) else {
            return terminal("telegram_fixture_unavailable");
        };
        fixture.to_string()
    } else {
        let Ok(address) = net::resolve_pinned("api.telegram.org", 443, false, budget).await else {
            return retry_error("telegram_failed");
        };
        builder = builder.resolve("api.telegram.org", address);
        format!("https://api.telegram.org/bot{token}/sendMessage")
    };
    let remaining = budget.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return retry_error("telegram_failed");
    }
    let client = builder.timeout(remaining).build();
    let Ok(client) = client else {
        return retry_error("telegram_failed");
    };
    let response = client
        .post(url)
        .json(&json!({"chat_id": chat, "text": row.payload_text, "disable_web_page_preview": true}))
        .send()
        .await;
    let Ok(mut response) = response else {
        return retry_error("telegram_failed");
    };
    if !response.status().is_success()
        || response.content_length().is_some_and(|size| size > 65_536)
    {
        return retry_error("telegram_failed");
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if bytes.len().saturating_add(chunk.len()) <= 65_536 => {
                bytes.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            _ => return retry_error("telegram_failed"),
        }
    }
    let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
        return retry_error("telegram_failed");
    };
    if body.get("ok") == Some(&Value::Bool(true)) {
        DeliveryOutcome {
            accepted: true,
            terminal: false,
            hold_attempt: false,
            error: None,
            accepted_relays: Vec::new(),
            failed_relays: Vec::new(),
            message_phase: None,
            push_phase: None,
            message_event_id: None,
            push_envelope: None,
            operation: None,
        }
    } else {
        retry_error("telegram_failed")
    }
}

/// Posts one webhook request to an address that passed the destination
/// policy, without following redirects, and returns the response status.
pub async fn post_webhook(
    request: WebhookRequest,
    allow_private: bool,
    timeout_ms: i64,
) -> Result<u16, String> {
    let url = reqwest::Url::parse(&request.url).map_err(|_| "webhook_url_invalid".to_string())?;
    let host = url
        .host_str()
        .ok_or_else(|| "webhook_url_invalid".to_string())?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "webhook_url_invalid".to_string())?;
    let budget = Duration::from_millis(timeout_ms.max(1) as u64);
    let started = std::time::Instant::now();
    let address = net::resolve_pinned(&host, port, allow_private, budget).await?;
    let remaining = budget.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err("webhook_timeout".to_string());
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve(&host, address)
        .timeout(remaining)
        .build()
        .map_err(|_| "webhook_failed".to_string())?;
    let mut post = client.post(url).body(request.body);
    for (name, value) in request.headers {
        post = post.header(name, value);
    }
    let response = post.send().await.map_err(|error| {
        if error.is_timeout() {
            "webhook_timeout".to_string()
        } else {
            "webhook_failed".to_string()
        }
    })?;
    Ok(response.status().as_u16())
}

pub fn terminal(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: true,
        hold_attempt: false,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

pub fn retry_error(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: false,
        hold_attempt: false,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}
