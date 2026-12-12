//! Read routes over stored history: recent checks, uptime, incidents and the
//! metrics page.

use serde_json::{json, Value};
use watchdog_core::catalog::{enabled_monitors, monitor_by_id};
use watchdog_core::settings::Settings;
use watchdog_store::sql::history::day_of;
use watchdog_store::{CheckTotals, IncidentFilter, OperationalStore};

use crate::http_api::{authorize, json_response, ApiResponse};
use crate::metrics::{self, MetricsView};

pub(crate) const DAY_MS: i64 = 86_400_000;
const DEFAULT_CHECKS: i64 = 100;
const MAX_CHECKS: i64 = 1_000;
const DEFAULT_INCIDENTS: i64 = 50;
const MAX_INCIDENTS: i64 = 200;

/// The uptime windows that are summed from daily totals, in days.
const DAY_WINDOWS: [(&str, i64); 3] = [("7d", 7), ("30d", 30), ("90d", 90)];

/// The value of `name` in a raw query string. A value is a short token of
/// letters, digits, `-`, `_` and `.`; anything else is an error, so nothing
/// needs decoding.
fn query_value<'a>(query: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key != name {
            continue;
        }
        let token = !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        return if token { Ok(Some(value)) } else { Err(()) };
    }
    Ok(None)
}

pub(crate) fn query_number(query: &str, name: &str) -> Result<Option<i64>, ()> {
    match query_value(query, name)? {
        Some(value) => value.parse::<i64>().map(Some).map_err(|_| ()),
        None => Ok(None),
    }
}

fn invalid_query() -> ApiResponse {
    json_response(400, json!({"error": "invalid_query"}))
}

fn unavailable() -> ApiResponse {
    json_response(503, json!({"error": "history_unavailable"}))
}

/// `YYYY-MM-DD` for the UTC day that starts at `day_start` milliseconds.
fn utc_date(day_start: i64) -> String {
    // Civil-from-days, for the proleptic Gregorian calendar.
    let days = day_start.div_euclid(DAY_MS) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The share of conclusive checks that passed, to six decimal places.
pub(crate) fn rounded_uptime(totals: &CheckTotals) -> Option<f64> {
    totals
        .uptime()
        .map(|ratio| (ratio * 1_000_000.0).round() / 1_000_000.0)
}

fn totals_json(totals: &CheckTotals) -> Value {
    json!({
        "checks": totals.checks,
        "healthy": totals.healthy,
        "degraded": totals.degraded,
        "down": totals.down,
        "inconclusive": totals.inconclusive,
        "uptime": rounded_uptime(totals),
        "averageLatencyMs": totals.average_latency_ms(),
        "maxLatencyMs": totals.latency_max_ms,
    })
}

pub(crate) async fn history<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    monitor_id: &str,
    query: &str,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, true) {
        return denied;
    }
    let (Ok(limit), Ok(before)) = (query_number(query, "limit"), query_number(query, "before"))
    else {
        return invalid_query();
    };
    let limit = limit.unwrap_or(DEFAULT_CHECKS);
    if !(1..=MAX_CHECKS).contains(&limit) {
        return invalid_query();
    }
    // A removed monitor keeps the checks already stored for its id. A name
    // that was never stored is still unknown.
    if monitor_by_id(monitor_id).is_none() {
        match store.recent_checks(monitor_id, i64::MAX, 1).await {
            Ok(rows) if rows.is_empty() => {
                return json_response(404, json!({"error": "unknown_monitor"}));
            }
            Ok(_) => {}
            Err(_) => return unavailable(),
        }
    }
    // A check committed in this millisecond is still included.
    let before = before.unwrap_or(now.saturating_add(1));
    let Ok(checks) = store.recent_checks(monitor_id, before, limit).await else {
        return unavailable();
    };
    let next_before = (checks.len() as i64 == limit)
        .then(|| checks.last().map(|check| check.checked_at))
        .flatten();
    let checks: Vec<Value> = checks
        .iter()
        .map(|check| {
            json!({
                "at": check.checked_at,
                "status": check.status,
                "latencyMs": check.latency_ms,
                "errorClass": check.error_class,
            })
        })
        .collect();
    json_response(
        200,
        json!({
            "monitorId": monitor_id,
            "recording": settings.check_history,
            "checks": checks,
            "nextBefore": next_before,
        }),
    )
}

pub(crate) async fn uptime<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    monitor_id: &str,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, true) {
        return denied;
    }
    let today = day_of(now);
    let longest = DAY_WINDOWS.iter().map(|(_, days)| *days).max().unwrap_or(1);
    let (Ok(last_day), Ok(days)) = (
        store.check_totals_since(monitor_id, now - DAY_MS).await,
        store
            .daily_totals(monitor_id, today - (longest - 1) * DAY_MS)
            .await,
    ) else {
        return unavailable();
    };
    if monitor_by_id(monitor_id).is_none() && last_day.checks == 0 && days.is_empty() {
        let older = store.daily_totals(monitor_id, i64::MIN).await;
        let any_check = store.recent_checks(monitor_id, i64::MAX, 1).await;
        match (older, any_check) {
            (Ok(rows), Ok(checks)) if rows.is_empty() && checks.is_empty() => {
                return json_response(404, json!({"error": "unknown_monitor"}));
            }
            (Ok(_), Ok(_)) => {}
            _ => return unavailable(),
        }
    }
    let mut windows = serde_json::Map::new();
    windows.insert("24h".to_string(), totals_json(&last_day));
    for (name, length) in DAY_WINDOWS {
        let first_day = today - (length - 1) * DAY_MS;
        let mut sum = CheckTotals::default();
        for day in days.iter().filter(|day| day.day >= first_day) {
            sum.add(&day.totals);
        }
        windows.insert(name.to_string(), totals_json(&sum));
    }
    let days: Vec<Value> = days
        .iter()
        .map(|day| {
            let mut value = totals_json(&day.totals);
            value["date"] = json!(utc_date(day.day));
            value["dayStart"] = json!(day.day);
            value
        })
        .collect();
    json_response(
        200,
        json!({
            "monitorId": monitor_id,
            "recording": settings.check_history,
            "windows": windows,
            "days": days,
        }),
    )
}

pub(crate) async fn incidents<S: OperationalStore>(
    store: &S,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    query: &str,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, false) {
        return denied;
    }
    let (Ok(status), Ok(monitor_id), Ok(limit)) = (
        query_value(query, "status"),
        query_value(query, "monitor"),
        query_number(query, "limit"),
    ) else {
        return invalid_query();
    };
    let limit = limit.unwrap_or(DEFAULT_INCIDENTS);
    if !(1..=MAX_INCIDENTS).contains(&limit) || !matches!(status, None | Some("open" | "closed")) {
        return invalid_query();
    }
    let Ok(rows) = store
        .list_incidents(&IncidentFilter {
            status,
            monitor_id,
            limit,
        })
        .await
    else {
        return json_response(503, json!({"error": "incidents_unavailable"}));
    };
    let incidents: Vec<Value> = rows
        .iter()
        .map(|incident| {
            json!({
                "id": incident.id,
                "monitorId": incident.monitor_id,
                "projectId": incident.project_id,
                "status": incident.status,
                "kind": incident.kind,
                "severity": incident.severity,
                "openedAt": incident.opened_at,
                "closedAt": incident.closed_at,
                "durationMs": incident.closed_at.map(|closed| closed - incident.opened_at),
                "openReason": incident.open_reason,
                "closeReason": incident.close_reason,
                "reminderCount": incident.reminder_count,
                "ackedAt": incident.acked_at,
                "silencedUntil": incident.silenced_until,
                "secondaryPagedAt": incident.secondary_paged_at,
                "catalogRevision": incident.catalog_revision,
                "errorClass": incident.error_class,
            })
        })
        .collect();
    json_response(200, json!({"incidents": incidents}))
}

pub(crate) async fn metrics_page<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, true) {
        return denied;
    }
    let (Ok(snapshot), Ok(in_maintenance)) = (
        store.metrics().await,
        store.monitors_in_maintenance(now).await,
    ) else {
        return json_response(503, json!({"error": "metrics_unavailable"}));
    };
    let monitors = enabled_monitors(get);
    let text = metrics::render(&MetricsView {
        snapshot: &snapshot,
        monitors: &monitors,
        in_maintenance: &in_maintenance,
        checks_enabled: settings.enabled,
        alerts_enabled: settings.alerts_enabled,
    });
    ApiResponse {
        status: 200,
        body: Value::Null,
        body_bytes: text.into_bytes(),
        signature: None,
        content_type: metrics::CONTENT_TYPE,
        headers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_value_is_a_plain_token_or_an_error() {
        assert_eq!(query_value("", "limit"), Ok(None));
        assert_eq!(query_value("limit=20", "limit"), Ok(Some("20")));
        assert_eq!(
            query_value("status=open&monitor=sfs-web", "monitor"),
            Ok(Some("sfs-web"))
        );
        assert_eq!(query_value("status=open", "monitor"), Ok(None));
        // The first value wins. A second one is not consulted.
        assert_eq!(query_value("limit=1&limit=9", "limit"), Ok(Some("1")));
        for bad in [
            "limit=",
            "limit",
            "limit=1%30",
            "limit=1+2",
            "limit=a b",
            "limit='",
        ] {
            assert_eq!(query_value(bad, "limit"), Err(()), "{bad}");
        }
        assert_eq!(query_value(&format!("m={}", "a".repeat(65)), "m"), Err(()));
        assert_eq!(query_number("limit=abc", "limit"), Err(()));
        assert_eq!(query_number("limit=-5", "limit"), Ok(Some(-5)));
    }

    #[test]
    fn a_day_start_is_formatted_as_its_utc_date() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(DAY_MS), "1970-01-02");
        // 2024 is a leap year.
        assert_eq!(utc_date(19_782 * DAY_MS), "2024-02-29");
        assert_eq!(utc_date(19_783 * DAY_MS), "2024-03-01");
        assert_eq!(utc_date(20_453 * DAY_MS), "2025-12-31");
        assert_eq!(utc_date(20_454 * DAY_MS), "2026-01-01");
        // 2100 is not a leap year.
        assert_eq!(utc_date(47_540 * DAY_MS), "2100-02-28");
        assert_eq!(utc_date(47_541 * DAY_MS), "2100-03-01");
        assert_eq!(utc_date(-DAY_MS), "1969-12-31");
    }

    #[test]
    fn totals_report_uptime_as_a_fraction_and_null_when_nothing_was_conclusive() {
        let totals = CheckTotals {
            checks: 4,
            healthy: 2,
            degraded: 0,
            down: 1,
            inconclusive: 1,
            latency_sum_ms: 90,
            latency_count: 3,
            latency_max_ms: Some(50),
        };
        let value = totals_json(&totals);
        assert_eq!(value["uptime"], json!(0.666667));
        assert_eq!(value["averageLatencyMs"], json!(30));
        assert_eq!(value["maxLatencyMs"], json!(50));
        let empty = totals_json(&CheckTotals::default());
        assert_eq!(empty["uptime"], Value::Null);
        assert_eq!(empty["averageLatencyMs"], Value::Null);
    }
}
