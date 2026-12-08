use serde_json::Value;

use crate::domain::{
    check_result, misconfigured, unknown_result, CheckResult, HttpCheckSpec, MonitorStatus,
};
use crate::json_pointer::read_pointer;

#[derive(Clone, Debug)]
pub struct HttpObservation {
    pub status: u16,
    pub body: Option<Value>,
    /// The body as text. Only a check that looks for a keyword needs it.
    pub text: Option<String>,
    pub too_large: bool,
    pub not_json: bool,
    pub latency_ms: i64,
}

pub fn judge_http(spec: &HttpCheckSpec, observation: &HttpObservation) -> CheckResult {
    let result = judge_response(spec, observation);
    match spec.max_latency_ms {
        Some(limit)
            if result.status == MonitorStatus::Healthy && observation.latency_ms > limit =>
        {
            check_result(
                MonitorStatus::Degraded,
                Some("slow"),
                format!(
                    "The endpoint answered in {} ms. The limit is {limit} ms.",
                    observation.latency_ms
                ),
                Some(observation.latency_ms),
                None,
            )
        }
        _ => result,
    }
}

fn judge_response(spec: &HttpCheckSpec, observation: &HttpObservation) -> CheckResult {
    let latency = Some(observation.latency_ms);
    let expected = spec.expected_statuses.contains(&observation.status);
    // A check that names no predicate, status map or keyword passes on its
    // status alone, whatever the body holds and however long it is.
    let reads_json = !spec.predicates.is_empty() || spec.status_from_body.is_some();
    let reads_body = reads_json || spec.body_contains.is_some();
    if observation.too_large && reads_body {
        return unknown_result(
            "The readiness response exceeded the size limit.",
            "schema",
            latency,
        );
    }
    // These statuses say the probe is wrong, not the service, unless the
    // catalog lists them as expected.
    if !expected {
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
    }
    if observation.not_json && reads_json {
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
    if !expected {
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
        if read_pointer(body, &predicate.pointer) != Some(&predicate.equals) {
            return check_result(
                MonitorStatus::Down,
                Some("predicate"),
                "The readiness response did not match its success contract.",
                latency,
                None,
            );
        }
    }
    if let Some(keyword) = spec.body_contains.as_deref() {
        let found = observation
            .text
            .as_deref()
            .is_some_and(|text| text.contains(keyword));
        if !found {
            return check_result(
                MonitorStatus::Down,
                Some("keyword"),
                "The response did not contain the expected text.",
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
    let value = read_pointer(body, &map.pointer)?.as_str()?;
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
    if map.degraded.as_deref() == Some(value) && observation.status == 200 {
        return Some(check_result(
            MonitorStatus::Degraded,
            Some("partial"),
            "The endpoint is only partly available.",
            latency,
            None,
        ));
    }
    if map.down.as_deref() == Some(value) {
        return Some(check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "The endpoint reported that it is down.",
            latency,
            None,
        ));
    }
    if map.misconfigured.as_deref() == Some(value) {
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
            url_var: "URL_FIXTURE".into(),
            expected_path: "/ready".into(),
            expected_statuses: vec![200],
            predicates: vec![JsonPredicate {
                pointer: "/status".into(),
                equals: json!("ready"),
            }],
            max_bytes: 4_096,
            bearer_secret: None,
            status_from_body: None,
            timeout_ms: None,
            liveness: None,
            dependencies: Vec::new(),
            service: None,
            body_contains: None,
            max_latency_ms: None,
        }
    }

    /// A spec whose body names the status, as a health endpoint with several states does.
    fn mapped() -> HttpCheckSpec {
        HttpCheckSpec {
            expected_statuses: vec![200, 503],
            predicates: Vec::new(),
            status_from_body: Some(HttpStatusMap {
                pointer: "/state".into(),
                healthy: "ok".into(),
                degraded: Some("partial".into()),
                down: Some("down".into()),
                misconfigured: Some("setup".into()),
            }),
            ..spec()
        }
    }

    fn seen(status: u16, body: Value) -> HttpObservation {
        HttpObservation {
            status,
            body: Some(body),
            text: None,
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
                pointer: "/state".into(),
                healthy: "ok".into(),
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

    /// A page check: no JSON contract, only a status, a keyword and a time limit.
    fn page() -> HttpCheckSpec {
        HttpCheckSpec {
            predicates: Vec::new(),
            ..spec()
        }
    }

    fn page_seen(status: u16, text: &str) -> HttpObservation {
        HttpObservation {
            status,
            body: None,
            text: Some(text.to_string()),
            too_large: false,
            not_json: true,
            latency_ms: 42,
        }
    }

    #[test]
    fn a_check_without_predicates_passes_on_its_status_alone() {
        let spec = page();

        assert_eq!(
            judged(&spec, &page_seen(200, "<html>Welcome</html>")),
            (MonitorStatus::Healthy, String::new())
        );
        // The body is not read, so its size does not matter either.
        let mut huge = page_seen(200, "");
        huge.too_large = true;
        assert_eq!(judged(&spec, &huge).0, MonitorStatus::Healthy);
        assert_eq!(
            judged(&spec, &page_seen(500, "<html>error</html>")),
            (MonitorStatus::Down, "http_status".to_string())
        );
    }

    #[test]
    fn a_keyword_must_appear_in_the_body() {
        let spec = HttpCheckSpec {
            body_contains: Some("Welcome".into()),
            ..page()
        };

        assert_eq!(
            judged(&spec, &page_seen(200, "<h1>Welcome back</h1>")).0,
            MonitorStatus::Healthy
        );
        // The match is exact, case included.
        for text in ["<h1>welcome</h1>", "Maintenance", ""] {
            assert_eq!(
                judged(&spec, &page_seen(200, text)),
                (MonitorStatus::Down, "keyword".to_string()),
                "{text}"
            );
        }
        let mut missing = page_seen(200, "");
        missing.text = None;
        assert_eq!(judged(&spec, &missing).1, "keyword");
        // A body cut off at the size limit cannot be searched.
        let mut huge = page_seen(200, "");
        huge.too_large = true;
        assert_eq!(
            judged(&spec, &huge),
            (MonitorStatus::Unknown, "schema".to_string())
        );
        // The status is still checked first.
        assert_eq!(judged(&spec, &page_seen(503, "Welcome")).1, "http_status");
    }

    #[test]
    fn a_status_the_catalog_expects_is_not_treated_as_a_probe_fault() {
        let spec = HttpCheckSpec {
            expected_statuses: vec![401, 404, 429, 301],
            ..page()
        };

        for status in [401, 404, 429, 301] {
            assert_eq!(
                judged(&spec, &page_seen(status, "")),
                (MonitorStatus::Healthy, String::new()),
                "{status}"
            );
        }
        // 403 is not listed, so it still says the probe was rejected.
        assert_eq!(
            judged(&spec, &page_seen(403, "")),
            (MonitorStatus::Misconfigured, "misconfigured".to_string())
        );
        assert_eq!(judged(&spec, &page_seen(200, "")).1, "http_status");
    }

    #[test]
    fn a_passing_response_slower_than_the_limit_is_degraded() {
        let spec = HttpCheckSpec {
            max_latency_ms: Some(40),
            ..spec()
        };
        let ready = seen(200, json!({"status": "ready"}));

        let slow = judge_http(&spec, &ready);
        assert_eq!(slow.status, MonitorStatus::Degraded);
        assert_eq!(slow.error_class.as_deref(), Some("slow"));
        assert_eq!(
            slow.summary,
            "The endpoint answered in 42 ms. The limit is 40 ms."
        );
        assert_eq!(slow.latency_ms, Some(42));

        let at_limit = HttpCheckSpec {
            max_latency_ms: Some(42),
            ..spec.clone()
        };
        assert_eq!(judge_http(&at_limit, &ready).status, MonitorStatus::Healthy);
        // A failing response stays down however slow it was.
        assert_eq!(
            judged(&spec, &seen(200, json!({"status": "starting"}))),
            (MonitorStatus::Down, "predicate".to_string())
        );
        // The limit also applies when the body names the status.
        let mapped_slow = HttpCheckSpec {
            max_latency_ms: Some(10),
            ..mapped()
        };
        assert_eq!(
            judged(&mapped_slow, &seen(200, json!({"state": "ok"}))),
            (MonitorStatus::Degraded, "slow".to_string())
        );
    }
}
