use serde_json::Value;

use crate::domain::{
    check_result, misconfigured, unknown_result, CheckResult, HttpCheckSpec, MonitorStatus,
};
use crate::json_pointer::read_pointer;

#[derive(Clone, Debug)]
pub struct HttpObservation {
    pub status: u16,
    pub body: Option<Value>,
    pub too_large: bool,
    pub not_json: bool,
    pub latency_ms: i64,
}

pub fn judge_http(spec: &HttpCheckSpec, observation: &HttpObservation) -> CheckResult {
    let latency = Some(observation.latency_ms);
    if observation.too_large {
        return unknown_result(
            "The readiness response exceeded the size limit.",
            "schema",
            latency,
        );
    }
    if matches!(observation.status, 401 | 403) {
        return misconfigured("The readiness endpoint rejected the request.", latency);
    }
    if observation.status == 404 {
        return misconfigured("The readiness endpoint was not found.", latency);
    }
    if observation.status == 429 {
        return unknown_result(
            "The readiness endpoint was rate limited.",
            "rate_limit",
            latency,
        );
    }
    if observation.not_json {
        return unknown_result("The readiness response was not JSON.", "schema", latency);
    }
    if let Some(map) = &spec.status_from_body {
        return status_from_body(observation, spec, map).unwrap_or_else(|| {
            check_result(
                MonitorStatus::Down,
                Some("predicate"),
                "The readiness response did not match its status contract.",
                latency,
                None,
            )
        });
    }
    if !spec.expected_statuses.contains(&observation.status) {
        return check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "The readiness endpoint returned an unexpected status.",
            latency,
            None,
        );
    }
    let body = observation.body.as_ref().unwrap_or(&Value::Null);
    for predicate in &spec.predicates {
        if read_pointer(body, predicate.pointer) != Some(&predicate.equals) {
            return check_result(
                MonitorStatus::Down,
                Some("predicate"),
                "The readiness response did not match its success contract.",
                latency,
                None,
            );
        }
    }
    check_result(
        MonitorStatus::Healthy,
        None,
        "The readiness contract passed.",
        latency,
        None,
    )
}

fn status_from_body(
    observation: &HttpObservation,
    spec: &HttpCheckSpec,
    map: &crate::domain::HttpStatusMap,
) -> Option<CheckResult> {
    let body = observation.body.as_ref()?;
    let value = read_pointer(body, map.pointer)?.as_str()?;
    let latency = Some(observation.latency_ms);
    if value == map.healthy && spec.expected_statuses.contains(&observation.status) {
        return Some(check_result(
            MonitorStatus::Healthy,
            None,
            "The readiness contract passed.",
            latency,
            None,
        ));
    }
    if map.degraded == Some(value) && observation.status == 200 {
        return Some(check_result(
            MonitorStatus::Degraded,
            Some("partial"),
            "The endpoint is only partly available.",
            latency,
            None,
        ));
    }
    if map.down == Some(value) {
        return Some(check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "The endpoint reported that it is down.",
            latency,
            None,
        ));
    }
    if map.misconfigured == Some(value) {
        return Some(misconfigured(
            "The endpoint reported that it is misconfigured.",
            latency,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::domain::{HttpStatusMap, JsonPredicate};

    fn spec() -> HttpCheckSpec {
        HttpCheckSpec {
            url_var: "URL_FIXTURE",
            expected_path: "/ready",
            expected_statuses: vec![200],
            predicates: vec![JsonPredicate {
                pointer: "/status",
                equals: json!("ready"),
            }],
            max_bytes: 4_096,
            bearer_secret: None,
            status_from_body: None,
            timeout_ms: None,
            liveness: None,
            dependencies: Vec::new(),
            service: None,
        }
    }

    /// A spec whose body names the status, as a health endpoint with several states does.
    fn mapped() -> HttpCheckSpec {
        HttpCheckSpec {
            expected_statuses: vec![200, 503],
            predicates: Vec::new(),
            status_from_body: Some(HttpStatusMap {
                pointer: "/state",
                healthy: "ok",
                degraded: Some("partial"),
                down: Some("down"),
                misconfigured: Some("setup"),
            }),
            ..spec()
        }
    }

    fn seen(status: u16, body: Value) -> HttpObservation {
        HttpObservation {
            status,
            body: Some(body),
            too_large: false,
            not_json: false,
            latency_ms: 42,
        }
    }

    fn judged(spec: &HttpCheckSpec, observation: &HttpObservation) -> (MonitorStatus, String) {
        let result = judge_http(spec, observation);
        assert_eq!(result.latency_ms, Some(42));
        assert_eq!(result.observed_version, None);
        (result.status, result.error_class.unwrap_or_default())
    }

    #[test]
    fn the_expected_status_and_every_predicate_make_a_check_healthy() {
        let spec = spec();

        assert_eq!(
            judged(&spec, &seen(200, json!({"status": "ready", "extra": 1}))),
            (MonitorStatus::Healthy, String::new())
        );
        // The value must match exactly, type included.
        for body in [
            json!({"status": "starting"}),
            json!({"status": true}),
            json!({}),
            json!(null),
        ] {
            assert_eq!(
                judged(&spec, &seen(200, body)),
                (MonitorStatus::Down, "predicate".to_string())
            );
        }
        // A missing body is judged like an empty one.
        let mut empty = seen(200, json!(null));
        empty.body = None;
        assert_eq!(judged(&spec, &empty).1, "predicate");
        // The status is checked before the body.
        for status in [201, 204, 302, 500, 503] {
            assert_eq!(
                judged(&spec, &seen(status, json!({"status": "ready"}))),
                (MonitorStatus::Down, "http_status".to_string()),
                "{status}"
            );
        }
    }

    #[test]
    fn a_check_without_predicates_is_decided_by_its_status_alone() {
        let spec = HttpCheckSpec {
            expected_statuses: vec![200, 204],
            predicates: Vec::new(),
            ..spec()
        };

        for status in [200, 204] {
            assert_eq!(
                judged(&spec, &seen(status, json!(null))).0,
                MonitorStatus::Healthy
            );
        }
        assert_eq!(
            judged(&spec, &seen(500, json!(null))).0,
            MonitorStatus::Down
        );
    }

    #[test]
    fn a_refused_or_missing_endpoint_is_a_configuration_problem_not_an_outage() {
        for status in [401, 403, 404] {
            assert_eq!(
                judged(&spec(), &seen(status, json!({"status": "ready"}))),
                (MonitorStatus::Misconfigured, "misconfigured".to_string()),
                "{status}"
            );
        }
        // Even a spec that expects the status does not turn a refusal into health.
        let lenient = HttpCheckSpec {
            expected_statuses: vec![200, 401],
            predicates: Vec::new(),
            ..spec()
        };
        assert_eq!(
            judged(&lenient, &seen(401, json!(null))).0,
            MonitorStatus::Misconfigured
        );
    }

    #[test]
    fn an_answer_that_cannot_be_read_is_unknown_and_never_down() {
        assert_eq!(
            judged(&spec(), &seen(429, json!({"status": "ready"}))),
            (MonitorStatus::Unknown, "rate_limit".to_string())
        );
        let mut large = seen(200, json!(null));
        large.too_large = true;
        assert_eq!(
            judged(&spec(), &large),
            (MonitorStatus::Unknown, "schema".to_string())
        );
        let mut text = seen(500, json!(null));
        text.not_json = true;
        assert_eq!(
            judged(&spec(), &text),
            (MonitorStatus::Unknown, "schema".to_string())
        );
        // The size limit is reported first: an oversized refusal is still unknown.
        let mut refused = seen(403, json!(null));
        refused.too_large = true;
        assert_eq!(judged(&spec(), &refused).0, MonitorStatus::Unknown);
        // A refusal is reported before the body is looked at.
        let mut page = seen(404, json!(null));
        page.not_json = true;
        assert_eq!(judged(&spec(), &page).0, MonitorStatus::Misconfigured);
    }

    #[test]
    fn a_status_named_by_the_body_maps_to_each_monitor_state() {
        let spec = mapped();

        for (status, state, expected, class) in [
            (200, "ok", MonitorStatus::Healthy, ""),
            (503, "ok", MonitorStatus::Healthy, ""),
            (200, "partial", MonitorStatus::Degraded, "partial"),
            (200, "down", MonitorStatus::Down, "http_status"),
            (503, "down", MonitorStatus::Down, "http_status"),
            (200, "setup", MonitorStatus::Misconfigured, "misconfigured"),
            // "partial" counts only with a 200.
            (503, "partial", MonitorStatus::Down, "predicate"),
            // "ok" counts only with an expected status.
            (500, "ok", MonitorStatus::Down, "predicate"),
            (200, "unheard-of", MonitorStatus::Down, "predicate"),
        ] {
            assert_eq!(
                judged(&spec, &seen(status, json!({"state": state}))),
                (expected, class.to_string()),
                "{status} {state}"
            );
        }
        // A body without the field, or with a value that is not text.
        for body in [json!({}), json!({"state": 1}), json!(null)] {
            assert_eq!(
                judged(&spec, &seen(200, body)),
                (MonitorStatus::Down, "predicate".to_string())
            );
        }
    }

    #[test]
    fn a_body_status_the_spec_does_not_name_is_not_matched_by_accident() {
        let spec = HttpCheckSpec {
            status_from_body: Some(HttpStatusMap {
                pointer: "/state",
                healthy: "ok",
                degraded: None,
                down: None,
                misconfigured: None,
            }),
            ..mapped()
        };

        for state in ["partial", "down", "setup"] {
            assert_eq!(
                judged(&spec, &seen(200, json!({"state": state}))),
                (MonitorStatus::Down, "predicate".to_string()),
                "{state}"
            );
        }
    }
}
