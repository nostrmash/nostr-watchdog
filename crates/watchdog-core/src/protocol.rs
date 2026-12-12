//! NIP-11 relay information and Blossom blob integrity.
//!
//! A transport failure and a document that fails its protocol are different
//! results. This module judges a body the caller already fetched.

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
}
