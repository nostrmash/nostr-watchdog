//! Decisions for the `dns` and `tls_expiry` checks. The runtime fetches the
//! resolver's answer or the certificate's expiry; this module judges it.

use serde_json::Value;

use crate::domain::{
    check_result, unknown_result, CheckResult, DnsCheckSpec, DnsRecordType, MonitorStatus,
};

const DAY_MS: i64 = 86_400_000;

/// Judges the JSON answer of a DNS-over-HTTPS resolver.
///
/// `Status` is the DNS response code. Only answers of the requested record
/// type count, so the CNAME chain a resolver returns for an `A` query is
/// ignored.
pub fn judge_dns(spec: &DnsCheckSpec, answer: &Value, latency_ms: i64) -> CheckResult {
    let latency = Some(latency_ms);
    let kind = spec.record_type.as_str();
    match answer["Status"].as_u64() {
        Some(0) => {}
        Some(3) => {
            return check_result(
                MonitorStatus::Down,
                Some("dns"),
                "The DNS name does not exist.",
                latency,
                None,
            )
        }
        Some(2) => {
            return check_result(
                MonitorStatus::Down,
                Some("dns"),
                "The resolver could not resolve the DNS name.",
                latency,
                None,
            )
        }
        _ => {
            return unknown_result(
                "The DNS resolver did not answer the query.",
                "resolver",
                latency,
            )
        }
    }
    let found: Vec<String> = answer["Answer"]
        .as_array()
        .map(|records| {
            records
                .iter()
                .filter(|record| record["type"].as_u64() == Some(spec.record_type.code()))
                .filter_map(|record| record["data"].as_str())
                .map(|data| normalize_record(spec.record_type, data))
                .collect()
        })
        .unwrap_or_default();
    if found.is_empty() {
        return check_result(
            MonitorStatus::Down,
            Some("dns"),
            format!("The DNS name has no {kind} record."),
            latency,
            None,
        );
    }
    let missing = spec
        .expected
        .iter()
        .any(|expected| !found.contains(&normalize_record(spec.record_type, expected)));
    if missing {
        return check_result(
            MonitorStatus::Down,
            Some("dns_mismatch"),
            format!("The {kind} records do not include every expected value."),
            latency,
            None,
        );
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        format!("The DNS name has the expected {kind} records."),
        latency,
        None,
    )
}

/// Makes a record value comparable: no surrounding quotes or trailing dot,
/// and lower case for everything except `TXT`, whose text is case-sensitive.
fn normalize_record(kind: DnsRecordType, value: &str) -> String {
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    if kind == DnsRecordType::Txt {
        value.to_string()
    } else {
        value.trim_end_matches('.').to_ascii_lowercase()
    }
}

/// Judges a certificate that passed validation by the time it has left.
/// `not_after_seconds` is the certificate's expiry as a Unix time.
pub fn judge_certificate(
    warn_days: i64,
    not_after_seconds: i64,
    now_ms: i64,
    latency_ms: i64,
) -> CheckResult {
    let latency = Some(latency_ms);
    let remaining_ms = not_after_seconds.saturating_mul(1_000) - now_ms;
    if remaining_ms <= 0 {
        return check_result(
            MonitorStatus::Down,
            Some("tls"),
            "The certificate has expired.",
            latency,
            None,
        );
    }
    let days = remaining_ms / DAY_MS;
    if days < warn_days {
        let left = match days {
            0 => "in less than a day".to_string(),
            1 => "in 1 day".to_string(),
            days => format!("in {days} days"),
        };
        return check_result(
            MonitorStatus::Degraded,
            Some("certificate_expiring"),
            format!("The certificate expires {left}."),
            latency,
            None,
        );
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        format!("The certificate is valid for {days} more days."),
        latency,
        None,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn spec(record_type: DnsRecordType, expected: &[&'static str]) -> DnsCheckSpec {
        DnsCheckSpec {
            name_var: "NAME_FIXTURE".into(),
            record_type,
            expected: expected.iter().copied().map(Into::into).collect(),
        }
    }

    fn judged(spec: &DnsCheckSpec, answer: Value) -> (MonitorStatus, String) {
        let result = judge_dns(spec, &answer, 12);
        assert_eq!(result.latency_ms, Some(12));
        (result.status, result.error_class.unwrap_or_default())
    }

    #[test]
    fn any_record_of_the_requested_type_resolves_the_name() {
        let any = spec(DnsRecordType::A, &[]);
        let answer = json!({"Status": 0, "Answer": [
            {"name": "www.example.com", "type": 5, "data": "edge.example.net."},
            {"name": "edge.example.net", "type": 1, "data": "203.0.113.10"},
        ]});
        assert_eq!(
            judged(&any, answer.clone()),
            (MonitorStatus::Healthy, String::new())
        );

        // The CNAME that led to the address is not an A record.
        let only_cname = json!({"Status": 0, "Answer": [
            {"name": "www.example.com", "type": 5, "data": "edge.example.net."},
        ]});
        assert_eq!(
            judged(&any, only_cname),
            (MonitorStatus::Down, "dns".into())
        );
        for empty in [json!({"Status": 0}), json!({"Status": 0, "Answer": []})] {
            assert_eq!(judged(&any, empty), (MonitorStatus::Down, "dns".into()));
        }
        assert_eq!(
            judge_dns(&any, &json!({"Status": 0}), 1).summary,
            "The DNS name has no A record."
        );
    }

    #[test]
    fn every_expected_value_must_be_present() {
        let answer = json!({"Status": 0, "Answer": [
            {"type": 1, "data": "203.0.113.10"},
            {"type": 1, "data": "203.0.113.11"},
        ]});
        for (expected, status, class) in [
            (&["203.0.113.11"][..], MonitorStatus::Healthy, ""),
            (
                &["203.0.113.11", "203.0.113.10"],
                MonitorStatus::Healthy,
                "",
            ),
            (&["203.0.113.12"], MonitorStatus::Down, "dns_mismatch"),
            (
                &["203.0.113.10", "203.0.113.12"],
                MonitorStatus::Down,
                "dns_mismatch",
            ),
        ] {
            assert_eq!(
                judged(&spec(DnsRecordType::A, expected), answer.clone()),
                (status, class.to_string()),
                "{expected:?}"
            );
        }
    }

    #[test]
    fn record_values_are_compared_without_quotes_dots_or_case_except_txt() {
        let cname = json!({"Status": 0, "Answer": [{"type": 5, "data": "Edge.Example.NET."}]});
        assert_eq!(
            judged(&spec(DnsRecordType::Cname, &["edge.example.net"]), cname).0,
            MonitorStatus::Healthy
        );
        let mx = json!({"Status": 0, "Answer": [{"type": 15, "data": "10 mail.example.com."}]});
        assert_eq!(
            judged(&spec(DnsRecordType::Mx, &["10 MAIL.example.com"]), mx).0,
            MonitorStatus::Healthy
        );
        let txt = json!({"Status": 0, "Answer": [{"type": 16, "data": "\"v=spf1 -all\""}]});
        assert_eq!(
            judged(&spec(DnsRecordType::Txt, &["v=spf1 -all"]), txt.clone()).0,
            MonitorStatus::Healthy
        );
        assert_eq!(
            judged(&spec(DnsRecordType::Txt, &["V=SPF1 -all"]), txt),
            (MonitorStatus::Down, "dns_mismatch".into())
        );
    }

    #[test]
    fn a_missing_name_is_down_and_a_resolver_problem_is_unknown() {
        let any = spec(DnsRecordType::Aaaa, &[]);
        assert_eq!(
            judged(&any, json!({"Status": 3})),
            (MonitorStatus::Down, "dns".into())
        );
        assert_eq!(
            judged(&any, json!({"Status": 2})),
            (MonitorStatus::Down, "dns".into())
        );
        for answer in [
            json!({"Status": 5}),
            json!({}),
            json!("text"),
            json!({"Status": "0"}),
        ] {
            assert_eq!(
                judged(&any, answer.clone()),
                (MonitorStatus::Unknown, "resolver".into()),
                "{answer}"
            );
        }
    }

    #[test]
    fn a_certificate_is_judged_by_whole_days_left() {
        let now = 1_780_000_000_000;
        let expires_in = |ms: i64| (now + ms) / 1_000;
        let judged = |warn, not_after| {
            let result = judge_certificate(warn, not_after, now, 30);
            assert_eq!(result.latency_ms, Some(30));
            (
                result.status,
                result.error_class.unwrap_or_default(),
                result.summary,
            )
        };

        assert_eq!(
            judged(14, expires_in(30 * DAY_MS)),
            (
                MonitorStatus::Healthy,
                String::new(),
                "The certificate is valid for 30 more days.".into()
            )
        );
        // Exactly the warning period left is not yet inside it.
        assert_eq!(
            judged(14, expires_in(14 * DAY_MS)).0,
            MonitorStatus::Healthy
        );
        assert_eq!(
            judged(14, expires_in(14 * DAY_MS - 1_000)),
            (
                MonitorStatus::Degraded,
                "certificate_expiring".into(),
                "The certificate expires in 13 days.".into()
            )
        );
        assert_eq!(
            judged(14, expires_in(DAY_MS + 5_000)).2,
            "The certificate expires in 1 day."
        );
        assert_eq!(
            judged(14, expires_in(3_600_000)).2,
            "The certificate expires in less than a day."
        );
        for not_after in [expires_in(0), expires_in(-DAY_MS)] {
            assert_eq!(
                judged(14, not_after),
                (
                    MonitorStatus::Down,
                    "tls".into(),
                    "The certificate has expired.".into()
                )
            );
        }
    }
}
