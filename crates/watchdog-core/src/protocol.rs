//! NIP-11 relay information, a read-only NIP-01 subscription, and Blossom blob integrity.
//!
//! A transport failure and a document that fails its protocol are different
//! results. This module judges a body or a frame the caller already received.
//! It does not open a socket and it does not sign or publish an event.

use sha2::{Digest, Sha256};

use crate::domain::{check_result, CheckResult, MonitorStatus};

/// Judges a NIP-11 information document. `require_nips` must each appear in
/// `supported_nips`. An empty list accepts any JSON object.
pub fn judge_nip11(
    body: &[u8],
    require_nips: &[u64],
    latency_ms: i64,
    max_latency_ms: Option<i64>,
) -> CheckResult {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return protocol(
            "The relay information document is not a NIP-11 object.",
            latency_ms,
        );
    };
    let Some(document) = value.as_object() else {
        return protocol(
            "The relay information document is not a NIP-11 object.",
            latency_ms,
        );
    };
    match document.get("supported_nips") {
        None if require_nips.is_empty() => {}
        Some(serde_json::Value::Array(items)) => {
            let mut advertised = Vec::with_capacity(items.len());
            for item in items {
                let Some(nip) = item.as_u64() else {
                    return protocol(
                        "The relay information document does not list supported NIPs.",
                        latency_ms,
                    );
                };
                advertised.push(nip);
            }
            if let Some(missing) = require_nips.iter().find(|nip| !advertised.contains(nip)) {
                return protocol(
                    format!("The relay does not advertise NIP {missing}."),
                    latency_ms,
                );
            }
        }
        _ => {
            return protocol(
                "The relay information document does not list supported NIPs.",
                latency_ms,
            );
        }
    }
    if max_latency_ms.is_some_and(|limit| latency_ms > limit) {
        return check_result(
            MonitorStatus::Degraded,
            Some("slow"),
            "The relay information document took longer than the limit.",
            Some(latency_ms),
            None,
        );
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        "The relay information document matches.",
        Some(latency_ms),
        None,
    )
}

/// Judges a fetched blob. A non-200 answer and a body over the limit are not
/// integrity failures. The expected digest is 64 hexadecimal characters.
pub fn judge_blossom(
    status: u16,
    body: &[u8],
    too_large: bool,
    expected_sha256: &str,
    latency_ms: i64,
) -> CheckResult {
    if too_large {
        return check_result(
            MonitorStatus::Down,
            Some("response_limit"),
            "The blob is larger than the check allows.",
            Some(latency_ms),
            None,
        );
    }
    if status != 200 {
        return check_result(
            MonitorStatus::Down,
            Some("http"),
            "The blob request did not succeed.",
            Some(latency_ms),
            None,
        );
    }
    let actual = hex::encode(Sha256::digest(body));
    if !expected_sha256.eq_ignore_ascii_case(&actual) {
        return check_result(
            MonitorStatus::Down,
            Some("content_integrity"),
            "The blob SHA-256 does not match.",
            Some(latency_ms),
            None,
        );
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        "The blob SHA-256 matches.",
        Some(latency_ms),
        None,
    )
}

/// Whether the information document says authentication is required.
pub fn nip11_auth_required(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("limitation")
        .and_then(|item| item.get("auth_required"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// One read-only subscription. `eose` is the only completion that can be healthy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayProgress {
    pub eose: bool,
    pub auth_challenged: bool,
    pub malformed: bool,
}

/// The REQ a read-only check sends. The filter matches no event id.
pub fn subscription_request(subscription: &str) -> String {
    serde_json::json!([
        "REQ",
        subscription,
        {
            "ids": ["0000000000000000000000000000000000000000000000000000000000000000"],
            "limit": 1
        }
    ])
    .to_string()
}

/// Applies one text frame for `subscription`. Returns true when the caller
/// should stop reading. An AUTH challenge is recorded and is not answered.
pub fn note_relay_frame(progress: &mut RelayProgress, subscription: &str, text: &str) -> bool {
    if text.len() > 65_536 {
        progress.malformed = true;
        return true;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        progress.malformed = true;
        return true;
    };
    let Some(items) = value.as_array() else {
        progress.malformed = true;
        return true;
    };
    let kind = items
        .first()
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    match kind {
        "EVENT" => {
            let Some(sub) = items.get(1).and_then(serde_json::Value::as_str) else {
                progress.malformed = true;
                return true;
            };
            if sub != subscription {
                return false;
            }
            if items
                .get(2)
                .and_then(serde_json::Value::as_object)
                .is_none()
            {
                progress.malformed = true;
                return true;
            }
            false
        }
        "EOSE" => {
            let Some(sub) = items.get(1).and_then(serde_json::Value::as_str) else {
                progress.malformed = true;
                return true;
            };
            if sub != subscription {
                return false;
            }
            progress.eose = true;
            true
        }
        "AUTH" => {
            let challenge = items
                .get(1)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if challenge.is_empty() || challenge.len() > 256 {
                progress.malformed = true;
                return true;
            }
            progress.auth_challenged = true;
            false
        }
        "NOTICE" => {
            if items.get(1).and_then(serde_json::Value::as_str).is_none() {
                progress.malformed = true;
                return true;
            }
            false
        }
        "CLOSED" => {
            let Some(sub) = items.get(1).and_then(serde_json::Value::as_str) else {
                progress.malformed = true;
                return true;
            };
            sub == subscription
        }
        "OK" => {
            let id = items
                .get(1)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if id.is_empty() || items.get(2).and_then(serde_json::Value::as_bool).is_none() {
                progress.malformed = true;
                return true;
            }
            false
        }
        _ => {
            progress.malformed = true;
            true
        }
    }
}

/// Judges the subscription after the information document was accepted.
/// A socket that connected and then stopped without EOSE is a protocol failure.
pub fn judge_relay_session(
    document_degraded: bool,
    session: &RelayProgress,
    document_requires_auth: bool,
    expect_auth: Option<bool>,
    latency_ms: i64,
    max_latency_ms: Option<i64>,
) -> CheckResult {
    if session.malformed {
        return protocol(
            "The relay subscription was not a NIP-01 response.",
            latency_ms,
        );
    }
    if !session.eose {
        let summary = if session.auth_challenged {
            "The relay required AUTH before EOSE. This check does not authenticate."
        } else {
            "The relay did not finish the subscription with EOSE."
        };
        return protocol(summary, latency_ms);
    }
    let observed = session.auth_challenged || document_requires_auth;
    if expect_auth.is_some_and(|expected| expected != observed) {
        return protocol(
            "The relay AUTH requirement does not match the catalog.",
            latency_ms,
        );
    }
    let slow = document_degraded || max_latency_ms.is_some_and(|limit| latency_ms > limit);
    if slow {
        return check_result(
            MonitorStatus::Degraded,
            Some("slow"),
            "The relay subscription took longer than the limit.",
            Some(latency_ms),
            None,
        );
    }
    let summary = if observed {
        "The relay answered EOSE. AUTH is required."
    } else {
        "The relay answered EOSE. AUTH is not required."
    };
    check_result(
        MonitorStatus::Healthy,
        None,
        summary,
        Some(latency_ms),
        None,
    )
}

fn protocol(summary: impl Into<String>, latency_ms: i64) -> CheckResult {
    check_result(
        MonitorStatus::Down,
        Some("protocol"),
        summary,
        Some(latency_ms),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nip11_document_must_advertise_the_required_nips() {
        let body = br#"{"name":"relay","supported_nips":[1,11]}"#;
        let ok = judge_nip11(body, &[11], 20, None);
        assert_eq!(ok.status, MonitorStatus::Healthy);
        let missing = judge_nip11(body, &[42], 20, None);
        assert_eq!(missing.error_class.as_deref(), Some("protocol"));
        assert!(missing.summary.contains("42"));
        let slow = judge_nip11(body, &[1], 900, Some(100));
        assert_eq!(slow.status, MonitorStatus::Degraded);
        assert_eq!(slow.error_class.as_deref(), Some("slow"));
    }

    #[test]
    fn a_nip11_document_that_is_not_an_object_is_a_protocol_failure() {
        for body in [
            b"[]".as_slice(),
            b"not json".as_slice(),
            br#"{"supported_nips":"11"}"#,
        ] {
            let result = judge_nip11(body, &[11], 5, None);
            assert_eq!(result.error_class.as_deref(), Some("protocol"));
        }
        let open = judge_nip11(br#"{"name":"relay"}"#, &[], 5, None);
        assert_eq!(open.status, MonitorStatus::Healthy);
    }

    #[test]
    fn a_blob_mismatch_is_not_a_transport_failure() {
        let body = b"hello";
        let digest = hex::encode(Sha256::digest(body));
        let ok = judge_blossom(200, body, false, &digest, 8);
        assert_eq!(ok.status, MonitorStatus::Healthy);
        let wrong = judge_blossom(200, body, false, &"ab".repeat(32), 8);
        assert_eq!(wrong.error_class.as_deref(), Some("content_integrity"));
        let http = judge_blossom(404, body, false, &digest, 8);
        assert_eq!(http.error_class.as_deref(), Some("http"));
        let large = judge_blossom(200, body, true, &digest, 8);
        assert_eq!(large.error_class.as_deref(), Some("response_limit"));
    }

    #[test]
    fn a_subscription_is_healthy_only_after_eose_and_a_matching_auth_observation() {
        let mut progress = RelayProgress::default();
        assert!(!note_relay_frame(
            &mut progress,
            "sub",
            r#"["AUTH","challenge"]"#
        ));
        assert!(progress.auth_challenged);
        assert!(!note_relay_frame(
            &mut progress,
            "sub",
            r#"["EVENT","other",{"id":"1"}]"#
        ));
        assert!(note_relay_frame(&mut progress, "sub", r#"["EOSE","sub"]"#));
        let healthy = judge_relay_session(false, &progress, false, Some(true), 20, None);
        assert_eq!(healthy.status, MonitorStatus::Healthy);
        assert!(healthy.summary.contains("EOSE"));
        assert!(healthy.summary.contains("AUTH is required"));
        let mismatch = judge_relay_session(false, &progress, false, Some(false), 20, None);
        assert_eq!(mismatch.error_class.as_deref(), Some("protocol"));
        let open = RelayProgress {
            eose: false,
            auth_challenged: true,
            malformed: false,
        };
        let stopped = judge_relay_session(false, &open, false, Some(true), 20, None);
        assert!(stopped.summary.contains("does not authenticate"));
        let slow = judge_relay_session(false, &progress, false, None, 900, Some(100));
        assert_eq!(slow.status, MonitorStatus::Degraded);
    }

    #[test]
    fn a_malformed_frame_and_a_document_auth_flag_are_distinct() {
        let mut progress = RelayProgress::default();
        assert!(note_relay_frame(&mut progress, "sub", "not json"));
        assert!(progress.malformed);
        let result = judge_relay_session(false, &progress, false, None, 5, None);
        assert_eq!(result.error_class.as_deref(), Some("protocol"));
        let body = br#"{"limitation":{"auth_required":true},"supported_nips":[42]}"#;
        assert!(nip11_auth_required(body));
        assert!(!nip11_auth_required(br#"{"name":"relay"}"#));
        let request: serde_json::Value =
            serde_json::from_str(&subscription_request("sub")).unwrap();
        assert_eq!(request[0], "REQ");
        assert_eq!(request[2]["limit"], 1);
        assert_ne!(request[0], "EVENT");
    }
}
