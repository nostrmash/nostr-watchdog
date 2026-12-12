//! The operator dashboard and the public status page. Each is one HTML
//! document with its style and script inline, and reads the JSON routes of
//! this API. Nothing is loaded from another origin.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};
use watchdog_core::catalog::{monitors, projects};
use watchdog_core::crypto::{operator_authorized, sha256_base64};
use watchdog_core::domain::{MonitorDefinition, MonitorStatus};
use watchdog_core::settings::Settings;
use watchdog_store::sql::history::day_of;
use watchdog_store::{CheckTotals, DayTotals, MonitorGauge, OperationalStore};

use crate::history_api::{query_number, rounded_uptime, DAY_MS};
use crate::http_api::{authorize, json_response, ApiResponse};
use crate::maintenance_api::{window_json, MAX_LIVE_WINDOWS};

const STYLE: &str = include_str!("ui/app.css");
const SCRIPT: &str = include_str!("ui/app.js");

/// The `content-type` of both pages.
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// The days of daily uptime the pages draw, today included.
pub const DAILY_DAYS: i64 = 90;

/// How long the public status answer may be reused, in milliseconds.
pub const PUBLIC_STATUS_TTL_MS: i64 = 30_000;

/// The uptime windows of the overview, in days.
const WINDOWS: [(&str, i64); 3] = [("7d", 7), ("30d", 30), ("90d", 90)];

/// One of the two embedded pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// `/dashboard`, for an operator who holds a token.
    Dashboard,
    /// `/setup`, the guided project form. It uses the same operator token.
    Setup,
    /// `/status`, for anyone.
    Status,
}

fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// The policy both pages are served under. Only the embedded style and script
/// run, named by their hashes, and the page may call only its own origin.
fn content_security_policy() -> &'static str {
    static POLICY: OnceLock<String> = OnceLock::new();
    POLICY.get_or_init(|| {
        format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; \
             connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'",
            sha256_base64(SCRIPT.as_bytes()),
            sha256_base64(STYLE.as_bytes()),
        )
    })
}

fn document(title: &str, view: &str, indexed: bool) -> String {
    let robots = if indexed {
        ""
    } else {
        "<meta name=\"robots\" content=\"noindex\">\n"
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n{robots}\
         <title>{title}</title>\n<link rel=\"icon\" href=\"data:,\">\n\
         <style>{STYLE}</style>\n</head>\n<body data-view=\"{view}\">\n\
         <noscript><p class=\"notice warn\">This page needs JavaScript.</p></noscript>\n\
         <div id=\"app\"></div>\n<script>{SCRIPT}</script>\n</body>\n</html>\n",
        title = escape_html(title),
    )
}

/// The HTML of one page, or 404 when the deployment has turned it off.
pub fn page(settings: &Settings, page: Page) -> ApiResponse {
    let (enabled, html) = match page {
        Page::Dashboard => (settings.dashboard, document("Watchdog", "operator", false)),
        Page::Setup => (
            settings.dashboard,
            document("Watchdog setup", "setup", false),
        ),
        Page::Status => (
            settings.public_status_page,
            document(&settings.public_status_title, "public", true),
        ),
    };
    if !enabled {
        return json_response(404, json!({"error": "not_found"}));
    }
    ApiResponse {
        status: 200,
        body: Value::Null,
        body_bytes: html.into_bytes(),
        signature: None,
        content_type: HTML_CONTENT_TYPE,
        headers: vec![
            (
                "content-security-policy",
                content_security_policy().to_string(),
            ),
            ("x-content-type-options", "nosniff".to_string()),
            ("x-frame-options", "DENY".to_string()),
            ("referrer-policy", "no-referrer".to_string()),
            ("cache-control", "no-cache".to_string()),
        ],
    }
}

/// Daily totals by monitor, for the days from `first_day`.
struct Daily {
    first_day: i64,
    by_monitor: HashMap<String, HashMap<i64, CheckTotals>>,
}

impl Daily {
    fn new(now: i64, rows: Vec<(String, DayTotals)>) -> Self {
        let mut by_monitor: HashMap<String, HashMap<i64, CheckTotals>> = HashMap::new();
        for (monitor_id, day) in rows {
            by_monitor
                .entry(monitor_id)
                .or_default()
                .insert(day.day, day.totals);
        }
        Self {
            first_day: day_of(now) - (DAILY_DAYS - 1) * DAY_MS,
            by_monitor,
        }
    }

    /// One uptime ratio per day, oldest first, `null` where nothing conclusive
    /// was recorded.
    fn uptime_by_day(&self, monitor_id: &str) -> Vec<Value> {
        let days = self.by_monitor.get(monitor_id);
        (0..DAILY_DAYS)
            .map(|index| {
                let day = self.first_day + index * DAY_MS;
                json!(days
                    .and_then(|days| days.get(&day))
                    .and_then(rounded_uptime))
            })
            .collect()
    }

    /// The uptime over each window, summed from whole UTC days.
    fn windows(&self, monitor_id: &str) -> Value {
        let last_day = self.first_day + (DAILY_DAYS - 1) * DAY_MS;
        let mut windows = serde_json::Map::new();
        for (name, length) in WINDOWS {
            let first = last_day - (length - 1) * DAY_MS;
            let mut sum = CheckTotals::default();
            if let Some(days) = self.by_monitor.get(monitor_id) {
                for (_, totals) in days.iter().filter(|(day, _)| **day >= first) {
                    sum.add(totals);
                }
            }
            windows.insert(name.to_string(), json!(rounded_uptime(&sum)));
        }
        Value::Object(windows)
    }
}

/// Whether the stored result is older than the monitor's schedule allows, by
/// the rule `/v1/status` uses.
fn stale(
    settings: &Settings,
    monitor: &MonitorDefinition,
    gauge: Option<&MonitorGauge>,
    now: i64,
) -> bool {
    let limit = settings
        .scheduler_stale_seconds
        .max(monitor.interval_seconds.saturating_mul(3));
    gauge
        .and_then(|gauge| gauge.last_check_at)
        .is_none_or(|at| now - at > limit * 1000)
}

/// The same scheduler words `/readyz` uses, plus the catalog revision a check recorded.
fn scheduler_json(
    settings: &Settings,
    report: &watchdog_store::SchedulerReport,
    head_revision: i64,
    now: i64,
) -> Value {
    let state = if !settings.enabled {
        "idle"
    } else if let Some(at) = report.success_at {
        if now.saturating_sub(at) <= settings.scheduler_stale_seconds.saturating_mul(1000) {
            "fresh"
        } else {
            "stale"
        }
    } else {
        "uninitialized"
    };
    json!({
        "state": state,
        "successAt": report.success_at,
        "error": report.error,
        "catalogRevision": report.ran_revision,
        "headRevision": (head_revision > 0).then_some(head_revision),
    })
}

/// Every monitor of the catalog with its stored state. `?days=90` adds the
/// daily uptime, which costs one more read of up to ninety rows a monitor.
pub(crate) async fn overview<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    authorization: Option<&str>,
    query: &str,
    now: i64,
) -> ApiResponse {
    if let Some(denied) = authorize(get, authorization, true) {
        return denied;
    }
    let with_days = match query_number(query, "days") {
        Ok(None | Some(0)) => false,
        Ok(Some(DAILY_DAYS)) => true,
        _ => return json_response(400, json!({"error": "invalid_query"})),
    };
    let (Ok(gauges), Ok(windows), Ok(scheduler), Ok(fence)) = (
        store.monitor_gauges().await,
        store.list_maintenance(now, MAX_LIVE_WINDOWS).await,
        store.scheduler_report().await,
        store.catalog_fence().await,
    ) else {
        return json_response(503, json!({"error": "monitors_unavailable"}));
    };
    // The window a monitor is inside now. Of two, the one that ends last.
    let active = |monitor_id: &str| {
        windows
            .iter()
            .filter(|window| {
                window.monitor_id == monitor_id && window.starts_at <= now && now < window.ends_at
            })
            .max_by_key(|window| window.ends_at)
    };
    let daily = if with_days {
        let first_day = day_of(now) - (DAILY_DAYS - 1) * DAY_MS;
        match store.all_daily_totals(first_day).await {
            Ok(rows) => Some(Daily::new(now, rows)),
            Err(_) => return json_response(503, json!({"error": "history_unavailable"})),
        }
    } else {
        None
    };
    let mut vendors = Vec::new();
    for monitor in monitors() {
        match store.read_vendor(monitor.id.as_ref()).await {
            Ok(row) => vendors.push(row),
            Err(_) => return json_response(503, json!({"error": "monitors_unavailable"})),
        }
    }
    let monitors: Vec<Value> = monitors()
        .iter()
        .map(|monitor| {
            let enabled = get(&monitor.enable_var) == "true";
            let gauge = gauges.iter().find(|gauge| gauge.monitor_id == monitor.id);
            let status = if !enabled {
                "disabled"
            } else {
                gauge
                    .and_then(|gauge| MonitorStatus::parse(&gauge.status))
                    .map_or("unknown", MonitorStatus::as_str)
            };
            let mut value = json!({
                "id": monitor.id,
                "projectId": monitor.project_id,
                "name": monitor.display_name,
                "kind": monitor.kind.as_str(),
                "severity": monitor.severity.as_str(),
                "intervalSeconds": monitor.interval_seconds,
                "enabled": enabled,
                "public": monitor.public,
                "status": status,
                "maintenance": active(&monitor.id).map(|window| window_json(window, now)),
                "stale": enabled
                    && active(&monitor.id).is_none()
                    && stale(settings, monitor, gauge, now),
                "lastCheckAt": gauge.and_then(|gauge| gauge.last_check_at),
                "lastSuccessAt": gauge.and_then(|gauge| gauge.last_success_at),
                "latencyMs": gauge.and_then(|gauge| gauge.last_latency_ms),
                "consecutiveFailures": gauge.map_or(0, |gauge| gauge.consecutive_failures),
                "errorClass": gauge.and_then(|gauge| gauge.last_error_class.as_deref()),
                "security": vendors.iter().find_map(|row| {
                    let row = row.as_ref()?;
                    (row.monitor_id == monitor.id.as_ref()).then(|| json!({
                        "coverage": row.coverage,
                        "errorCode": row.error_code,
                        "advisoriesCheckedAt": row.advisories_checked_at,
                        "releasesCheckedAt": row.releases_checked_at,
                        "advisoriesStale": row.advisories_stale,
                        "releasesStale": row.releases_stale,
                    }))
                }),
            });
            if let Some(daily) = &daily {
                value["uptime"] = daily.windows(&monitor.id);
                value["dailyUptime"] = json!(daily.uptime_by_day(&monitor.id));
            }
            value
        })
        .collect();
    let projects: Vec<Value> = projects()
        .iter()
        .map(|project| json!({"id": project.id, "name": project.display_name}))
        .collect();
    let mut body = json!({
        "generatedAt": now,
        // The page asks for incidents and failed alerts only with this token.
        "operator": operator_authorized(authorization.unwrap_or(""), &get("OPERATOR_TOKEN")),
        "monitoringEnabled": settings.enabled,
        "alertsEnabled": settings.alerts_enabled,
        "recording": settings.check_history,
        "scheduler": scheduler_json(settings, &scheduler, fence.revision_id, now),
        "projects": projects,
        "monitors": monitors,
        "maintenanceWindows": windows
            .iter()
            .map(|window| window_json(window, now))
            .collect::<Vec<_>>(),
    });
    if let Some(daily) = &daily {
        body["firstDay"] = json!(daily.first_day);
    }
    let mut response = json_response(200, body);
    response
        .headers
        .push(("cache-control", "no-store".to_string()));
    response
}

/// What a visitor is told about one monitor.
fn public_state(
    settings: &Settings,
    monitor: &MonitorDefinition,
    gauge: Option<&MonitorGauge>,
    in_maintenance: bool,
    now: i64,
) -> &'static str {
    if !settings.enabled {
        return "unknown";
    }
    if in_maintenance {
        return "maintenance";
    }
    if stale(settings, monitor, gauge, now) {
        return "unknown";
    }
    match gauge.and_then(|gauge| MonitorStatus::parse(&gauge.status)) {
        Some(MonitorStatus::Healthy) => "operational",
        Some(MonitorStatus::Degraded) => "degraded",
        Some(MonitorStatus::Down) => "outage",
        Some(MonitorStatus::Unknown | MonitorStatus::Misconfigured) | None => "unknown",
    }
}

/// The public status: the enabled monitors the catalog marks `public`, by
/// name, with their state and daily uptime. It carries no monitor id, URL,
/// error or incident text. It answers 404 unless `PUBLIC_STATUS_PAGE` is on.
pub(crate) async fn public_status<S: OperationalStore>(
    store: &S,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    now: i64,
) -> ApiResponse {
    if !settings.public_status_page {
        return json_response(404, json!({"error": "not_found"}));
    }
    let published: Vec<MonitorDefinition> = monitors()
        .into_iter()
        .filter(|monitor| monitor.public && get(&monitor.enable_var) == "true")
        .collect();
    let first_day = day_of(now) - (DAILY_DAYS - 1) * DAY_MS;
    let (gauges, daily, paused) = if published.is_empty() {
        (Vec::new(), Daily::new(now, Vec::new()), Vec::new())
    } else {
        let (Ok(gauges), Ok(rows), Ok(paused)) = (
            store.monitor_gauges().await,
            store.all_daily_totals(first_day).await,
            store.monitors_in_maintenance(now).await,
        ) else {
            return json_response(503, json!({"error": "status_unavailable"}));
        };
        (gauges, Daily::new(now, rows), paused)
    };
    let mut worst = if published.is_empty() {
        "unknown"
    } else {
        "operational"
    };
    let rank = |state: &str| match state {
        "outage" => 4,
        "degraded" => 3,
        "unknown" => 2,
        "maintenance" => 1,
        _ => 0,
    };
    let mut groups = Vec::new();
    for project in projects() {
        let services: Vec<Value> = published
            .iter()
            .filter(|monitor| monitor.project_id == project.id)
            .map(|monitor| {
                let gauge = gauges.iter().find(|gauge| gauge.monitor_id == monitor.id);
                let in_maintenance = paused.iter().any(|id| id == monitor.id);
                let state = public_state(settings, monitor, gauge, in_maintenance, now);
                if rank(state) > rank(worst) {
                    worst = state;
                }
                json!({
                    "name": monitor.display_name,
                    "status": state,
                    "uptime": daily.windows(&monitor.id),
                    "dailyUptime": daily.uptime_by_day(&monitor.id),
                })
            })
            .collect();
        if !services.is_empty() {
            groups.push(json!({"name": project.display_name, "monitors": services}));
        }
    }
    let mut response = json_response(
        200,
        json!({
            "title": settings.public_status_title,
            "generatedAt": now,
            "status": worst,
            "firstDay": first_day,
            "groups": groups,
        }),
    );
    response.headers.push((
        "cache-control",
        format!("public, max-age={}", PUBLIC_STATUS_TTL_MS / 1000),
    ));
    response
        .headers
        .push(("x-content-type-options", "nosniff".to_string()));
    response
}

/// The last public status answer, kept by a runtime so that a burst of
/// anonymous requests reads the store once in `PUBLIC_STATUS_TTL_MS`.
#[derive(Default)]
pub struct PublicStatusCache(Mutex<Option<(i64, ApiResponse)>>);

impl PublicStatusCache {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// The stored answer, when it was made within the reuse time before `now`.
    pub fn fresh(&self, now: i64) -> Option<ApiResponse> {
        let slot = self.0.lock().ok()?;
        let (stored_at, response) = slot.as_ref()?;
        (0..PUBLIC_STATUS_TTL_MS)
            .contains(&(now - stored_at))
            .then(|| response.clone())
    }

    /// Keeps a successful answer. Errors are never reused.
    pub fn store(&self, now: i64, response: &ApiResponse) {
        if response.status != 200 {
            return;
        }
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some((now, response.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use watchdog_core::settings::load_settings;

    fn settings(vars: &[(&str, &str)]) -> Settings {
        load_settings(|key| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string())
                .unwrap_or_default()
        })
    }

    fn header<'a>(response: &'a ApiResponse, name: &str) -> &'a str {
        response
            .headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("no {name} header"))
    }

    fn html(response: &ApiResponse) -> &str {
        std::str::from_utf8(&response.body_bytes).unwrap()
    }

    /// The text between the first `open` and the next `close`.
    fn between<'a>(text: &'a str, open: &str, close: &str) -> &'a str {
        let start = text.find(open).unwrap() + open.len();
        let end = start + text[start..].find(close).unwrap();
        &text[start..end]
    }

    #[test]
    fn the_dashboard_is_on_by_default_and_the_status_page_is_off() {
        let defaults = settings(&[]);
        assert_eq!(page(&defaults, Page::Dashboard).status, 200);
        let status = page(&defaults, Page::Status);
        assert_eq!(status.status, 404);
        assert_eq!(status.body["error"], "not_found");

        let switched = settings(&[
            ("DASHBOARD_ENABLED", "false"),
            ("PUBLIC_STATUS_PAGE", "true"),
        ]);
        assert_eq!(page(&switched, Page::Dashboard).status, 404);
        assert_eq!(page(&switched, Page::Status).status, 200);
    }

    #[test]
    fn the_policy_names_exactly_the_inline_style_and_script() {
        let response = page(&settings(&[]), Page::Dashboard);
        assert_eq!(response.content_type, HTML_CONTENT_TYPE);
        let text = html(&response);
        let policy = header(&response, "content-security-policy");
        // The hashes cover the bytes between the tags, so neither may be
        // changed without the other.
        let script = between(text, "<script>", "</script>");
        let style = between(text, "<style>", "</style>");
        assert_eq!(script, SCRIPT);
        assert_eq!(style, STYLE);
        assert!(policy.contains(&format!(
            "script-src 'sha256-{}'",
            sha256_base64(script.as_bytes())
        )));
        assert!(policy.contains(&format!(
            "style-src 'sha256-{}'",
            sha256_base64(style.as_bytes())
        )));
        assert!(policy.starts_with("default-src 'none'"));
        assert!(policy.contains("connect-src 'self'"));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(!policy.contains("unsafe"));
        assert_eq!(header(&response, "x-content-type-options"), "nosniff");
        assert_eq!(header(&response, "x-frame-options"), "DENY");
        assert_eq!(header(&response, "referrer-policy"), "no-referrer");
    }

    #[test]
    fn the_page_is_self_contained() {
        // An inline block ends at the first closing tag, whatever the
        // language around it says.
        assert!(!SCRIPT.to_ascii_lowercase().contains("</script"));
        assert!(!STYLE.to_ascii_lowercase().contains("</style"));
        for response in [
            page(&settings(&[]), Page::Dashboard),
            page(&settings(&[("PUBLIC_STATUS_PAGE", "true")]), Page::Status),
        ] {
            let text = html(&response);
            assert_eq!(text.matches("<script").count(), 1);
            assert_eq!(text.matches("<style").count(), 1);
            // Nothing is fetched from anywhere but this server.
            for needle in ["http://", "https://", "src=", "@import", "url("] {
                assert!(!text.contains(needle), "{needle}");
            }
            // The policy forbids inline handlers and style attributes; the
            // script must not depend on either, or on evaluating text.
            for needle in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "new Function",
                " style=",
                "onclick=",
            ] {
                assert!(!text.contains(needle), "{needle}");
            }
        }
    }

    #[test]
    fn each_page_names_its_view_and_only_the_status_page_may_be_indexed() {
        let dashboard = page(&settings(&[]), Page::Dashboard);
        assert!(html(&dashboard).contains("<body data-view=\"operator\">"));
        assert!(html(&dashboard).contains("<meta name=\"robots\" content=\"noindex\">"));
        assert!(html(&dashboard).contains("<title>Watchdog</title>"));

        let status = page(&settings(&[("PUBLIC_STATUS_PAGE", "true")]), Page::Status);
        assert!(html(&status).contains("<body data-view=\"public\">"));
        assert!(!html(&status).contains("noindex"));
        assert!(html(&status).contains("<title>Service status</title>"));
    }

    #[test]
    fn the_status_title_is_escaped_and_a_bad_one_falls_back() {
        let titled = settings(&[
            ("PUBLIC_STATUS_PAGE", "true"),
            ("PUBLIC_STATUS_TITLE", "  Tom & Jerry's <b>status</b>  "),
        ]);
        assert!(html(&page(&titled, Page::Status))
            .contains("<title>Tom &amp; Jerry&#39;s &lt;b&gt;status&lt;/b&gt;</title>"));

        for bad in ["", "   ", "line\nbreak", &"x".repeat(81)] {
            let fallback = settings(&[("PUBLIC_STATUS_TITLE", bad)]);
            assert_eq!(fallback.public_status_title, "Service status", "{bad:?}");
        }
        assert_eq!(
            settings(&[("PUBLIC_STATUS_TITLE", &"x".repeat(80))])
                .public_status_title
                .len(),
            80
        );
    }

    #[test]
    fn the_cache_reuses_a_good_answer_for_thirty_seconds_only() {
        let cache = PublicStatusCache::new();
        assert!(cache.fresh(1_000).is_none());

        cache.store(
            1_000,
            &json_response(503, json!({"error": "status_unavailable"})),
        );
        assert!(cache.fresh(1_000).is_none());

        cache.store(1_000, &json_response(200, json!({"status": "operational"})));
        assert_eq!(cache.fresh(1_000).unwrap().body["status"], "operational");
        assert!(cache.fresh(1_000 + PUBLIC_STATUS_TTL_MS - 1).is_some());
        assert!(cache.fresh(1_000 + PUBLIC_STATUS_TTL_MS).is_none());
        // A clock that stepped back does not make an answer from the future fresh.
        assert!(cache.fresh(999).is_none());

        // A later failure does not displace the stored answer.
        cache.store(
            2_000,
            &json_response(503, json!({"error": "status_unavailable"})),
        );
        assert!(cache.fresh(2_000).is_some());
    }
}
