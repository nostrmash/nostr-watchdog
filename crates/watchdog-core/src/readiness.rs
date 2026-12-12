//! Readiness is stricter than a database ping.
//!
//! A disabled optional transport is healthy. An enabled transport this runtime
//! cannot provide is not ready. Unknown Marmot or push-token state is reported
//! as unknown and does not, by itself, fail readiness. Historical dead letters
//! do not fail readiness. A mandatory transport that is known to be unavailable
//! does.

use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessInput {
    pub database_ok: bool,
    pub schema_ok: bool,
    pub configuration_ok: bool,
    pub monitors_enabled: bool,
    pub scheduler_age_ms: Option<i64>,
    pub scheduler_stale_after_ms: i64,
    pub nip17_enabled: bool,
    pub nip17_ready: bool,
    /// One of the telegram states from [`assess_telegram`].
    pub telegram_state: &'static str,
    pub telegram_blocks: bool,
    pub marmot_enabled: bool,
    /// `disabled`, `ready`, `unavailable`, `degraded`, or `unknown`.
    pub marmot_state: &'static str,
    /// `disabled`, `ready`, `missing`, or `unknown`.
    pub push_tokens: &'static str,
    pub projects_ready: bool,
    pub pending_recovery: i64,
    pub recent_retrying: i64,
    /// True only during the documented startup window before the first success.
    pub startup_grace: bool,
}

pub fn evaluate_readiness(input: &ReadinessInput) -> (bool, Value) {
    let scheduler = if !input.monitors_enabled {
        "idle"
    } else if input
        .scheduler_age_ms
        .is_some_and(|age| age <= input.scheduler_stale_after_ms)
    {
        "fresh"
    } else if input.scheduler_age_ms.is_none() && input.startup_grace {
        "starting"
    } else if input.scheduler_age_ms.is_none() {
        "uninitialized"
    } else {
        "stale"
    };
    let marmot_blocks =
        input.marmot_enabled && matches!(input.marmot_state, "unavailable" | "unconfigured");
    let nip17_blocks = input.nip17_enabled && !input.nip17_ready;
    let telegram_blocks = input.telegram_blocks;
    let scheduler_blocks = scheduler == "stale" || scheduler == "uninitialized";
    let ready = input.database_ok
        && input.schema_ok
        && input.configuration_ok
        && input.projects_ready
        && !marmot_blocks
        && !nip17_blocks
        && !telegram_blocks
        && !scheduler_blocks;
    let body = json!({
        "ready": ready,
        "database": if input.database_ok { "ok" } else { "unavailable" },
        "schema": if input.schema_ok { "ok" } else { "not_ready" },
        "configuration": if input.configuration_ok { "ok" } else { "invalid" },
        "scheduler": scheduler,
        "projects": if input.projects_ready { "ok" } else { "incomplete" },
        "transports": {
            "nip17": transport_label(input.nip17_enabled, input.nip17_ready),
            "telegram": input.telegram_state,
            "marmot": input.marmot_state,
        },
        "pushTokens": input.push_tokens,
        "pendingRecovery": input.pending_recovery,
        "recentRetrying": input.recent_retrying,
        "policy": "Disabled optional transports are ignored. Unknown Marmot and push-token state do not fail readiness. An enabled mandatory transport that is unavailable does. A scheduler that has never succeeded is not ready after the startup grace. Historical dead letters do not.",
    });
    (ready, body)
}

/// Facts about Telegram that do not include the token or the chat ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelegramFacts {
    pub token_present: bool,
    pub chat_map: ChatMap,
    /// A project set `NOTIFY_*_TELEGRAM`. The default critical route is not this.
    pub route_requested: bool,
    pub emergency_disable: bool,
    pub last_send: TelegramSend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatMap {
    Absent,
    Invalid,
    Valid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelegramSend {
    None,
    Accepted,
    Failed,
    Rejected,
}

/// `dual` is not a request. An empty token and an empty chat map stay quiet.
pub fn assess_telegram(facts: TelegramFacts) -> (&'static str, bool) {
    let requested = facts.route_requested || !matches!(facts.chat_map, ChatMap::Absent);
    if facts.emergency_disable && (requested || facts.token_present) {
        return ("unavailable", true);
    }
    if !requested && !facts.token_present {
        return ("intentionally_disabled", false);
    }
    if requested && !facts.token_present {
        return ("requested_but_unconfigured", true);
    }
    if facts.token_present && matches!(facts.chat_map, ChatMap::Invalid) {
        return ("invalid_configuration", true);
    }
    if facts.token_present && matches!(facts.chat_map, ChatMap::Absent) && !facts.route_requested {
        return ("intentionally_disabled", false);
    }
    match facts.last_send {
        TelegramSend::Rejected => ("unavailable", true),
        TelegramSend::Failed => ("degraded", false),
        TelegramSend::Accepted => ("healthy", false),
        TelegramSend::None => ("configured_unverified", false),
    }
}

/// `false`, `off`, and `disabled` are not a request. An empty value is the
/// default, which is also not a request.
pub fn telegram_notify_requests(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "false" | "off" | "disabled"
    )
}

fn numeric_chat(value: &serde_json::Value) -> bool {
    value.as_str().is_some_and(|text| {
        !text.is_empty()
            && text.chars().all(|ch| ch.is_ascii_digit() || ch == '-')
            && text.chars().any(|ch| ch.is_ascii_digit())
    })
}

/// Every explicitly routed project needs its own numeric chat id.
pub fn chats_for_projects(raw: &str, projects: &[&str]) -> ChatMap {
    let raw = raw.trim();
    if raw.is_empty() || raw == "{}" {
        return if projects.is_empty() {
            ChatMap::Absent
        } else {
            ChatMap::Invalid
        };
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return ChatMap::Invalid;
    };
    if !map.values().all(numeric_chat) {
        return ChatMap::Invalid;
    }
    if projects.is_empty() {
        return if map.is_empty() {
            ChatMap::Absent
        } else {
            ChatMap::Valid
        };
    }
    if projects.iter().all(|project| map.get(*project).is_some()) {
        ChatMap::Valid
    } else {
        ChatMap::Invalid
    }
}

pub fn classify_chat_map(raw: &str) -> ChatMap {
    let raw = raw.trim();
    if raw.is_empty() || raw == "{}" {
        return ChatMap::Absent;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return ChatMap::Invalid;
    };
    if map.is_empty() {
        return ChatMap::Absent;
    }
    let numeric = map.values().all(numeric_chat);
    if numeric {
        ChatMap::Valid
    } else {
        ChatMap::Invalid
    }
}

pub fn telegram_send(state: Option<&str>, error: Option<&str>) -> TelegramSend {
    let rejected = error.is_some_and(|text| {
        let lower = text.to_ascii_lowercase();
        lower.contains("unauthorized") || lower.contains("401") || lower.contains("403")
    });
    if rejected {
        return TelegramSend::Rejected;
    }
    match state {
        Some("relay_accepted" | "provider_accepted" | "sent") => TelegramSend::Accepted,
        Some("failed" | "retrying" | "queued") => TelegramSend::Failed,
        _ => TelegramSend::None,
    }
}

/// A delivery counts only at or after `not_before`. That floor is the process
/// start, raised by `TELEGRAM_CREDENTIAL_GENERATION` when the operator set
/// one. An older row is not evidence that the current token and chats worked.
pub fn credential_evidence(send: TelegramSend, updated_at: i64, not_before: i64) -> TelegramSend {
    if updated_at >= not_before {
        send
    } else {
        TelegramSend::None
    }
}

/// One project's acceptance does not make another project healthy.
/// A rejection in any requested project is the result.
pub fn combine_project_sends(sends: &[TelegramSend]) -> TelegramSend {
    if sends.contains(&TelegramSend::Rejected) {
        TelegramSend::Rejected
    } else if sends.contains(&TelegramSend::Failed) {
        TelegramSend::Failed
    } else if !sends.is_empty() && sends.iter().all(|item| *item == TelegramSend::Accepted) {
        TelegramSend::Accepted
    } else {
        TelegramSend::None
    }
}

fn transport_label(enabled: bool, ready: bool) -> &'static str {
    if !enabled {
        "disabled"
    } else if ready {
        "ready"
    } else {
        "unavailable"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> ReadinessInput {
        ReadinessInput {
            database_ok: true,
            schema_ok: true,
            configuration_ok: true,
            monitors_enabled: true,
            scheduler_age_ms: Some(1_000),
            scheduler_stale_after_ms: 180_000,
            nip17_enabled: true,
            nip17_ready: true,
            telegram_state: "intentionally_disabled",
            telegram_blocks: false,
            marmot_enabled: false,
            marmot_state: "disabled",
            push_tokens: "unknown",
            projects_ready: true,
            pending_recovery: 0,
            recent_retrying: 0,
            startup_grace: false,
        }
    }

    #[test]
    fn disabled_optional_transport_stays_ready_and_unknown_marmot_does_not_fail() {
        let (ready, body) = evaluate_readiness(&base());
        assert!(ready);
        assert_eq!(body["transports"]["telegram"], "intentionally_disabled");
        assert_eq!(body["pushTokens"], "unknown");
        let mut unknown = base();
        unknown.marmot_enabled = true;
        unknown.marmot_state = "unknown";
        assert!(evaluate_readiness(&unknown).0);
        unknown.marmot_state = "unavailable";
        assert!(!evaluate_readiness(&unknown).0);
    }

    #[test]
    fn stale_scheduler_and_historical_retries_follow_the_policy() {
        let mut stale = base();
        stale.scheduler_age_ms = Some(500_000);
        assert!(!evaluate_readiness(&stale).0);
        let mut history = base();
        history.pending_recovery = 40;
        history.recent_retrying = 2;
        let (ready, body) = evaluate_readiness(&history);
        assert!(ready);
        assert_eq!(body["pendingRecovery"], 40);
    }

    #[test]
    fn a_default_mode_without_a_token_is_not_a_telegram_failure() {
        let quiet = assess_telegram(TelegramFacts {
            token_present: false,
            chat_map: ChatMap::Absent,
            route_requested: false,
            emergency_disable: false,
            last_send: TelegramSend::None,
        });
        assert_eq!(quiet, ("intentionally_disabled", false));
        let asked = assess_telegram(TelegramFacts {
            token_present: false,
            chat_map: ChatMap::Valid,
            route_requested: false,
            emergency_disable: false,
            last_send: TelegramSend::None,
        });
        assert_eq!(asked, ("requested_but_unconfigured", true));
        assert_eq!(classify_chat_map(""), ChatMap::Absent);
        assert_eq!(classify_chat_map("{"), ChatMap::Invalid);
        assert_eq!(classify_chat_map(r#"{"shop":"123"}"#), ChatMap::Valid);
        assert_eq!(classify_chat_map(r#"{"shop":"desk"}"#), ChatMap::Invalid);
        assert!(!telegram_notify_requests("false"));
        assert!(!telegram_notify_requests(""));
        assert!(telegram_notify_requests("true"));
        assert_eq!(
            chats_for_projects(r#"{"shop":"123"}"#, &["shop", "other"]),
            ChatMap::Invalid
        );
        assert_eq!(
            chats_for_projects(r#"{"shop":"123","other":"4"}"#, &["shop"]),
            ChatMap::Valid
        );
        assert_eq!(
            credential_evidence(TelegramSend::Accepted, 10, 11),
            TelegramSend::None
        );
        assert_eq!(
            credential_evidence(TelegramSend::Accepted, 11, 11),
            TelegramSend::Accepted
        );
        assert_eq!(
            combine_project_sends(&[TelegramSend::Accepted, TelegramSend::None]),
            TelegramSend::None
        );
        assert_eq!(
            combine_project_sends(&[TelegramSend::Accepted, TelegramSend::Rejected]),
            TelegramSend::Rejected
        );
        assert_eq!(
            telegram_send(Some("failed"), Some("unauthorized")),
            TelegramSend::Rejected
        );
        let configured = assess_telegram(TelegramFacts {
            token_present: true,
            chat_map: ChatMap::Valid,
            route_requested: false,
            emergency_disable: false,
            last_send: TelegramSend::Accepted,
        });
        assert_eq!(configured, ("healthy", false));
    }

    #[test]
    fn telegram_states_match_the_readiness_table() {
        let state = |facts: TelegramFacts| assess_telegram(facts);
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Absent,
                route_requested: false,
                emergency_disable: false,
                last_send: TelegramSend::None,
            }),
            ("intentionally_disabled", false)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: false,
                chat_map: ChatMap::Invalid,
                route_requested: true,
                emergency_disable: false,
                last_send: TelegramSend::None,
            }),
            ("requested_but_unconfigured", true)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Invalid,
                route_requested: true,
                emergency_disable: false,
                last_send: TelegramSend::Accepted,
            }),
            ("invalid_configuration", true)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Valid,
                route_requested: true,
                emergency_disable: false,
                last_send: TelegramSend::None,
            }),
            ("configured_unverified", false)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Valid,
                route_requested: true,
                emergency_disable: false,
                last_send: TelegramSend::Failed,
            }),
            ("degraded", false)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Valid,
                route_requested: true,
                emergency_disable: false,
                last_send: TelegramSend::Rejected,
            }),
            ("unavailable", true)
        );
        assert_eq!(
            state(TelegramFacts {
                token_present: true,
                chat_map: ChatMap::Valid,
                route_requested: true,
                emergency_disable: true,
                last_send: TelegramSend::Accepted,
            }),
            ("unavailable", true)
        );
    }
}
