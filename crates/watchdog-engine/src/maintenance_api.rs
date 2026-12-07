//! Maintenance windows: a time during which one monitor is not checked.
//!
//! Nothing is recorded for a monitor inside a window: no result, no incident
//! and no reminder, so the window does not count against its uptime. An
//! incident that was open when the window started stays open.

use serde_json::{json, Value};
use uuid::Uuid;
use watchdog_core::catalog::monitor_by_id;
use watchdog_store::{MaintenanceWindow, OperationalStore};

use crate::http_api::{authorize, json_response, ApiResponse};

/// How many windows that have not ended the store keeps.
pub(crate) const MAX_LIVE_WINDOWS: i64 = 100;
/// The longest window, in minutes: thirty days.
const MAX_MINUTES: i64 = 43_200;
const DEFAULT_MINUTES: i64 = 60;
/// How far ahead a window may start, in milliseconds: ninety days.
const MAX_AHEAD_MS: i64 = 90 * 86_400_000;
/// A start this far in the past is taken as now: a clock that differs by a
/// few minutes does not make the request wrong.
const PAST_ALLOWANCE_MS: i64 = 300_000;
const MAX_NOTE_CHARS: usize = 200;

fn unavailable() -> ApiResponse {
    json_response(503, json!({"error": "maintenance_unavailable"}))
}

fn bad_request() -> ApiResponse {
    json_response(400, json!({"error": "bad_request"}))
}

pub(crate) fn window_json(window: &MaintenanceWindow, now: i64) -> Value {
    json!({
        "id": window.id,
        "monitorId": window.monitor_id,
        "startsAt": window.starts_at,
        "endsAt": window.ends_at,
        "note": window.note,
        "createdAt": window.created_at,
        "active": window.starts_at <= now && now < window.ends_at,
    })
}

/// The start, end and note a request body asks for, or `None` when it is not valid.
fn parse(body: &[u8], now: i64) -> Option<(i64, i64, Option<String>)> {
    let value: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(body).ok()?
    };
    let fields = value.as_object()?;
    if fields
        .keys()
        .any(|key| !matches!(key.as_str(), "minutes" | "startsAt" | "note"))
    {
        return None;
    }
    let minutes = match fields.get("minutes") {
        None => DEFAULT_MINUTES,
        Some(value) => value.as_i64()?,
    };
    if !(1..=MAX_MINUTES).contains(&minutes) {
        return None;
    }
    let starts_at = match fields.get("startsAt") {
        None => now,
        Some(value) => {
            let at = value.as_i64()?;
            if at < now - PAST_ALLOWANCE_MS || at > now + MAX_AHEAD_MS {
                return None;
            }
            at.max(now)
        }
    };
    let note = match fields.get("note") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.chars().count() > MAX_NOTE_CHARS || text.chars().any(char::is_control) {
                return None;
            }
            (!text.is_empty()).then(|| text.to_string())
        }
        Some(_) => return None,
    };
    Some((starts_at, starts_at + minutes * 60_000, note))
}

/// `POST /v1/monitors/<id>/maintenance`.
pub(crate) async fn start<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    monitor_id: &str,
    body: &[u8],
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, false) {
        return denied;
    }
    let Some(monitor) = monitor_by_id(monitor_id) else {
        return json_response(404, json!({"error": "not_found"}));
    };
    let Some((starts_at, ends_at, note)) = parse(body, now) else {
        return bad_request();
    };
    let window = MaintenanceWindow {
        id: format!("mw_{}", Uuid::new_v4()),
        monitor_id: monitor.id.to_string(),
        starts_at,
        ends_at,
        note,
        created_at: now,
    };
    match store.create_maintenance(&window, MAX_LIVE_WINDOWS).await {
        Ok(true) => json_response(201, window_json(&window, now)),
        Ok(false) => json_response(409, json!({"error": "maintenance_limit"})),
        Err(_) => unavailable(),
    }
}

/// `GET /v1/maintenance`: the windows that have not ended, the earliest first.
pub(crate) async fn list<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, true) {
        return denied;
    }
    match store.list_maintenance(now, MAX_LIVE_WINDOWS).await {
        Ok(windows) => {
            let windows: Vec<Value> = windows
                .iter()
                .map(|window| window_json(window, now))
                .collect();
            json_response(200, json!({"windows": windows}))
        }
        Err(_) => unavailable(),
    }
}

/// `POST /v1/maintenance/<id>/end`. A window that has not started is cancelled.
pub(crate) async fn end<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    id: &str,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, false) {
        return denied;
    }
    match store.end_maintenance(id, now).await {
        Ok(true) => json_response(200, json!({"id": id, "status": "ended"})),
        Ok(false) => json_response(404, json!({"error": "not_found"})),
        Err(_) => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_780_000_000_000;

    fn parsed(body: &str) -> Option<(i64, i64, Option<String>)> {
        parse(body.as_bytes(), NOW)
    }

    #[test]
    fn a_window_starts_now_and_lasts_an_hour_unless_the_request_says_otherwise() {
        assert_eq!(parsed(""), Some((NOW, NOW + 3_600_000, None)));
        assert_eq!(parsed("{}"), Some((NOW, NOW + 3_600_000, None)));
        assert_eq!(
            parsed(r#"{"minutes": 5, "note": "  database upgrade "}"#),
            Some((NOW, NOW + 300_000, Some("database upgrade".to_string())))
        );
        let later = NOW + 86_400_000;
        assert_eq!(
            parsed(&format!(r#"{{"minutes": 30, "startsAt": {later}}}"#)),
            Some((later, later + 1_800_000, None))
        );
        assert_eq!(parsed(r#"{"note": ""}"#).unwrap().2, None);
        assert_eq!(parsed(r#"{"note": null}"#).unwrap().2, None);
    }

    #[test]
    fn a_start_a_few_minutes_ago_is_taken_as_now() {
        let recent = NOW - PAST_ALLOWANCE_MS;
        assert_eq!(
            parsed(&format!(r#"{{"minutes": 10, "startsAt": {recent}}}"#)),
            Some((NOW, NOW + 600_000, None))
        );
    }

    #[test]
    fn a_request_outside_the_limits_is_refused() {
        let long_note = format!(r#"{{"note": "{}"}}"#, "x".repeat(MAX_NOTE_CHARS + 1));
        let too_early = format!(r#"{{"startsAt": {}}}"#, NOW - PAST_ALLOWANCE_MS - 1);
        let too_late = format!(r#"{{"startsAt": {}}}"#, NOW + MAX_AHEAD_MS + 1);
        for body in [
            "[]",
            "not json",
            r#"{"minutes": 0}"#,
            r#"{"minutes": 43201}"#,
            r#"{"minutes": "60"}"#,
            r#"{"minutes": 1.5}"#,
            r#"{"startsAt": "tomorrow"}"#,
            r#"{"note": 7}"#,
            r#"{"note": "line\nbreak"}"#,
            r#"{"until": 5}"#,
            &long_note,
            &too_early,
            &too_late,
        ] {
            assert_eq!(parsed(body), None, "{body}");
        }
        assert!(parsed(r#"{"minutes": 43200}"#).is_some());
        assert!(parsed(&format!(r#"{{"note": "{}"}}"#, "x".repeat(MAX_NOTE_CHARS))).is_some());
    }

    #[test]
    fn a_window_is_active_from_its_start_until_its_end() {
        let window = MaintenanceWindow {
            id: "mw_1".into(),
            monitor_id: "web".into(),
            starts_at: 10,
            ends_at: 20,
            note: None,
            created_at: 5,
        };
        assert_eq!(window_json(&window, 9)["active"], false);
        assert_eq!(window_json(&window, 10)["active"], true);
        assert_eq!(window_json(&window, 19)["active"], true);
        assert_eq!(window_json(&window, 20)["active"], false);
    }
}
