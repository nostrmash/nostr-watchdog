//! Delivery of one outbox row over Marmot, NIP-17, Telegram or a webhook.

use std::cell::Cell;
use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;
use watchdog_core::clock::SystemClock;
use watchdog_core::marmot_conversation::{configured_recipient, ConversationConfig};
use watchdog_core::marmot_failure::{Admission, Code, Failure, Stage};
use watchdog_engine::{deliver_nip17, DeliveryOutcome, Notifier, WebhookRequest};
use watchdog_notify::MARMOT_ENGINE_STATUS;
use watchdog_store::OutboxRow;
use worker::{D1Database, ObjectNamespace};

use crate::d1_store::D1Store;

use super::http::bounded_http;
use super::marmot_client::{
    cloudflare_outcome, delivery_failure, log_marmot_failure, marmot_unavailable, post_marmot,
    MarmotCall,
};
use super::relay::WorkerRelay;
use super::{now_ms, remaining_timeout};
use crate::logic::marmot::marmot_delivery_body;

pub(super) struct WorkerNotifier {
    pub(super) db: D1Database,
    pub(super) vars: HashMap<String, String>,
    pub(super) secrets: HashMap<String, String>,
    pub(super) timeout_ms: u64,
    pub(super) deadline_ms: Cell<i64>,
    pub(super) marmot: Option<ObjectNamespace>,
}

impl WorkerNotifier {
    pub(super) async fn marmot_evidence(&self, project: &str) -> Value {
        let Some(namespace) = &self.marmot else {
            return serde_json::json!({"binding": "missing"});
        };
        let Some(token) = self.marmot_token() else {
            return serde_json::json!({"binding": "credentials_missing"});
        };
        let Ok((_, sender, recipient)) = self.marmot_identity(project) else {
            return serde_json::json!({"binding": "identity_invalid"});
        };
        let Some(url) = watchdog_core::delivery::marmot_sender_url(project) else {
            return serde_json::json!({"binding": "invalid_project"});
        };
        let conversation = match self.conversation_config(project) {
            Ok(config) => config,
            Err(error) => {
                return serde_json::json!({"binding": "configuration_invalid", "error": error})
            }
        };
        let command = serde_json::json!({"op": "readiness", "projectId": project, "conversation": conversation});
        let reply = post_marmot(namespace, token, &url, command.to_string(), 2_000).await;
        let value = match &reply {
            MarmotCall::Response(200, value) if value["ok"] == true => value,
            _ => {
                let failure = reply.failure(project, None);
                log_marmot_failure(project, None, failure);
                let binding = if failure.code == Code::InternalAuthenticationRejected {
                    "unauthorized"
                } else {
                    "unavailable"
                };
                return serde_json::json!({"binding": binding, "failure": failure});
            }
        };
        if value["ok"] != true
            || value["projectId"].as_str() != Some(project)
            || value["pubkey"].as_str() != Some(sender.as_str())
            || value["recipient"].as_str() != Some(recipient.as_str())
        {
            return serde_json::json!({"binding": "identity_mismatch"});
        }
        serde_json::json!({
            "binding": "authenticated",
            "accountInitialized": true,
            "groupPersisted": value["groupBound"] == true,
            "welcomeAccepted": value["onboarding"]["welcomeAccepted"] == true,
            "recipientParticipationObserved": value["onboarding"]["recipientParticipationObserved"] == true,
            "conversationReady": value["onboarding"]["conversationReady"] == true && value["canonicalMembership"] == true,
            "canonicalMembership": value["canonicalMembership"] == true,
            "keyPackageReady": value["keyPackagePublished"] == true,
            "configuredConversationMode": value["configuredConversationMode"],
            "activeConversationMode": value["activeConversationMode"],
            "conversationId": value["groupIdHex"],
            "migrationRequired": value["migrationRequired"],
            "pendingMigration": value["pendingMigration"],
            "conversationEstablishmentPending": value["onboarding"]["welcomePublicationPending"] == true,
            "recipientAccounts": value["recipientAccounts"],
            "recipientDevices": value["recipientDevices"],
            "activeRecipientTokens": value["recipientTokenCount"],
            "recipientTokenReady": value["recipientTokenCount"].as_u64().is_some_and(|count| count > 0),
            "storageIntegrity": value["storageIntegrity"] == "checked",
            "storageCapacity": value["storageCapacity"],
        })
    }

    pub(super) fn setting(&self, key: &str) -> String {
        watchdog_core::operator::resolve_setting(
            key,
            &|name| self.vars.get(name).cloned().unwrap_or_default(),
            &watchdog_core::catalog::overlay_map(),
            &self.secrets,
        )
    }

    pub(super) fn conversation_config(
        &self,
        project: &str,
    ) -> std::result::Result<ConversationConfig, &'static str> {
        let upper = project.to_ascii_uppercase().replace('-', "_");
        let mut values = HashMap::new();
        for key in [
            "MARMOT_CONVERSATION_MODE".to_string(),
            format!("MARMOT_{upper}_CONVERSATION_MODE"),
            format!("MARMOT_{upper}_GROUP_NAME"),
        ] {
            let value = self.setting(&key);
            if !value.is_empty() {
                values.insert(key, value);
            }
        }
        ConversationConfig::from_env(project, |key| values.get(key).map(String::as_str))
    }

    pub(super) fn request_timeout_ms(&self) -> u64 {
        remaining_timeout(self.deadline_ms.get(), self.timeout_ms)
    }

    pub(super) fn marmot_token(&self) -> Option<&str> {
        self.vars
            .get("MARMOT_OPERATOR_TOKEN")
            .map(String::as_str)
            .filter(|token| !token.is_empty())
    }

    pub(super) fn marmot_identity(
        &self,
        project: &str,
    ) -> std::result::Result<(String, String, String), &'static str> {
        let config = watchdog_core::catalog::project_by_id(project).ok_or("invalid_project")?;
        let recipients = self.setting("PROJECT_RECIPIENTS");
        let admin = self.setting("ADMIN_NPUB");
        let recipient = configured_recipient(&recipients, &admin, project)?;
        let recipient =
            watchdog_notify::recipient_pubkey(&recipient).map_err(|_| "recipient_invalid")?;
        let secret_raw = self.setting(&config.sender_secret);
        let secret = watchdog_notify::normalize_sender_secret(&secret_raw)
            .map_err(|_| "sender_identity_invalid")?;
        let sender =
            watchdog_notify::public_key_hex(&secret).map_err(|_| "sender_identity_invalid")?;
        Ok((secret, sender, recipient))
    }
}

impl Notifier for WorkerNotifier {
    async fn deliver_nostr(&self, row: &OutboxRow, claim: &str) -> DeliveryOutcome {
        let get = |key: &str| self.setting(key);
        let store = D1Store::new(&self.db);
        deliver_nip17(
            &store,
            &WorkerRelay,
            &get,
            row,
            claim,
            self.request_timeout_ms() as i64,
            &SystemClock,
        )
        .await
    }

    async fn deliver_telegram(&self, row: &OutboxRow) -> DeliveryOutcome {
        let upper = row.project_id.to_ascii_uppercase().replace('-', "_");
        let specific = self.setting(&format!("TELEGRAM_BOT_TOKEN_{upper}"));
        let token = if specific.is_empty() {
            self.setting("TELEGRAM_BOT_TOKEN")
        } else {
            specific
        };
        let chats = self.setting("TELEGRAM_CHAT_IDS");
        let Some(chat) = watchdog_core::catalog::telegram_chat(&chats, &row.project_id) else {
            return terminal("telegram_unavailable");
        };
        if token.is_empty() {
            return terminal("telegram_unavailable");
        }
        let environment = self.setting("ENVIRONMENT");
        let endpoint = self.setting("WATCHDOG_TEST_TELEGRAM_ENDPOINT");
        let url = if environment == "test" {
            let Some(url) = watchdog_core::settings::telegram_fixture_url("test", &endpoint) else {
                return terminal("telegram_fixture_unavailable");
            };
            url.to_string()
        } else {
            format!("https://api.telegram.org/bot{token}/sendMessage")
        };
        let body = serde_json::json!({
            "chat_id": chat,
            "text": row.payload_text,
            "disable_web_page_preview": true
        })
        .to_string();
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let response = bounded_http(
            "POST",
            &url,
            &headers,
            Some(body),
            Duration::from_millis(self.request_timeout_ms()),
            65_536,
        )
        .await;
        let Ok(response) = response else {
            return retry("telegram_failed");
        };
        if !(200..300).contains(&response.status) || response.too_large {
            return retry("telegram_failed");
        }
        let Ok(body) = serde_json::from_slice::<Value>(&response.body) else {
            return retry("telegram_failed");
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
            retry("telegram_failed")
        }
    }

    async fn post_webhook(&self, request: WebhookRequest) -> std::result::Result<u16, String> {
        let headers = request
            .headers
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect();
        bounded_http(
            "POST",
            &request.url,
            &headers,
            Some(request.body),
            Duration::from_millis(self.request_timeout_ms()),
            65_536,
        )
        .await
        .map(|response| response.status)
    }

    async fn deliver_marmot(&self, row: &OutboxRow, _claim: &str) -> DeliveryOutcome {
        let _ = self.db;
        let _ = MARMOT_ENGINE_STATUS;
        let admitted = watchdog_core::delivery::marmot_operation_admitted(
            row.message_state.as_deref(),
            row.message_event_id.as_deref(),
            row.preserve_message,
        );
        let Some(namespace) = &self.marmot else {
            let failure = Failure::new(
                Code::BindingUnavailable,
                Stage::Binding,
                true,
                Admission::Unknown,
            );
            return delivery_failure(&row.project_id, &row.id, failure);
        };
        let Some(token) = self
            .vars
            .get("MARMOT_OPERATOR_TOKEN")
            .filter(|token| !token.is_empty())
        else {
            let failure = Failure::new(
                Code::InternalAuthenticationRejected,
                Stage::Authenticate,
                false,
                Admission::Unknown,
            );
            return delivery_failure(&row.project_id, &row.id, failure);
        };
        let Some(url) = watchdog_core::delivery::marmot_sender_url(&row.project_id) else {
            return marmot_unavailable("invalid_project");
        };
        let (_, sender, recipient) = match self.marmot_identity(&row.project_id) {
            Ok(identity) => identity,
            Err(error) => return marmot_unavailable(error),
        };
        if !admitted {
            if let Err(error) = self.conversation_config(&row.project_id) {
                return marmot_unavailable(error);
            }
        }
        let deadline = now_ms() + self.request_timeout_ms() as i64;
        let call = |reconcile| {
            post_marmot(
                namespace,
                token,
                &url,
                marmot_delivery_body(row, reconcile, &sender, &recipient),
                remaining_timeout(deadline, self.timeout_ms),
            )
        };
        let mut result = call(admitted).await;
        if admitted
            && row.message_event_id.is_none()
            && row.message_state.as_deref() == Some("completion_unknown")
            && matches!(&result, MarmotCall::Response(200, value)
                if value["ok"] == true && value["admission"] == "absent"
                && value["projectId"].as_str() == Some(row.project_id.as_str())
                && value["operationId"].as_str() == Some(row.id.as_str()))
            && remaining_timeout(deadline, self.timeout_ms) > 0
        {
            result = call(false).await;
        }
        match result {
            MarmotCall::Response(status, value) => {
                cloudflare_outcome(status, &value, &row.project_id, &row.id)
            }
            other => delivery_failure(
                &row.project_id,
                &row.id,
                other.failure(&row.project_id, Some(&row.id)),
            ),
        }
    }
}

pub(super) fn terminal(error: &str) -> DeliveryOutcome {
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

pub(super) fn retry(error: &str) -> DeliveryOutcome {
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
