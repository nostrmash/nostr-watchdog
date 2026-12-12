//! Repeating a failed check from other locations, and answering when another
//! instance asks this one to check.

use std::future::Future;
use std::time::Duration;

use futures_util::future::join_all;
use serde_json::{json, Value};
use watchdog_core::catalog::monitor_by_id;
use watchdog_core::crypto::secrets_equal;
use watchdog_core::domain::{CheckKind, CheckResult, MonitorDefinition, MonitorStatus};
use watchdog_core::locations::{needs_confirmation, peer_token, probe_peers, weigh, PriorLocation};
use watchdog_core::settings::Settings;

use crate::http_api::{json_response, ApiResponse};
use crate::probes::{probe_monitor, HttpClient, ProbeBudget, ProbeContext, ProbeRequest};

/// The longest one location is given to answer, in milliseconds. The native
/// server ends a request after ten seconds.
pub const LOCATION_TIMEOUT_MS: i64 = 8_000;

/// A confirmation is not started with less than this left in the cycle.
const MIN_CONFIRM_MS: i64 = 1_500;

/// The other places a failed check can be repeated from.
pub trait ProbeLocations {
    /// How many other locations there are.
    fn count(&self) -> usize;

    /// Asks every other location to check `monitor_id` and returns one entry
    /// for each: what it found, or `None` when it did not answer in time.
    fn confirm(
        &self,
        monitor_id: &str,
        timeout: Duration,
    ) -> impl Future<Output = Vec<Option<MonitorStatus>>>;
}

/// One location: every failure counts as it is.
pub struct NoLocations;

impl ProbeLocations for NoLocations {
    fn count(&self) -> usize {
        0
    }

    async fn confirm(&self, _: &str, _: Duration) -> Vec<Option<MonitorStatus>> {
        Vec::new()
    }
}

/// The result that counts for `local`: itself, unless it is a failure that
/// the other locations are asked about.
///
/// A heartbeat monitor is judged from what this instance stored, so there is
/// nothing another location could add. With too little of the cycle left the
/// failure stands.
pub(crate) async fn confirmed<L: ProbeLocations>(
    locations: &L,
    settings: &Settings,
    monitor: &MonitorDefinition,
    local: CheckResult,
    remaining_ms: i64,
    prior: PriorLocation,
) -> CheckResult {
    // The Primal socket needs longer than a peer confirmation is given, and a
    // peer that cannot finish it would be counted as agreeing with the failure.
    if monitor.kind == CheckKind::SignedHeartbeat
        || monitor.kind == CheckKind::PrimalWs
        || remaining_ms < MIN_CONFIRM_MS
        || !needs_confirmation(&local, settings.probe_quorum, locations.count())
    {
        return local;
    }
    let timeout = (remaining_ms - 500).min(settings.timeout_ms.max(1_000));
    let answers = locations
        .confirm(&monitor.id, Duration::from_millis(timeout as u64))
        .await;
    weigh(&local, &answers, settings.probe_quorum, prior)
}

/// Checks one monitor from this location for another instance. Nothing is
/// stored. `None` when this instance has no such monitor switched on, or the
/// monitor is a heartbeat.
pub async fn probe_once<H: HttpClient>(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    http: &H,
    monitor_id: &str,
    now: i64,
) -> Option<CheckResult> {
    let monitor = monitor_by_id(monitor_id)?;
    if matches!(
        monitor.kind,
        CheckKind::SignedHeartbeat | CheckKind::PrimalWs
    ) || get(&monitor.enable_var) != "true"
    {
        return None;
    }
    let timeout_ms = settings.timeout_ms.min(LOCATION_TIMEOUT_MS);
    Some(
        probe_monitor(
            &monitor,
            get,
            &ProbeContext {
                private_network: settings.private_network,
                budget: ProbeBudget {
                    default_timeout_ms: timeout_ms,
                    cycle_remaining_ms: timeout_ms,
                },
                now,
                stale_seconds: settings.stale_seconds,
                progress_seconds: settings.progress_seconds,
                heartbeat: None,
                dns_resolver: &settings.dns_resolver,
                pins_dns: get("WATCHDOG_RUNTIME") != "cloudflare",
            },
            http,
        )
        .await,
    )
}

/// What a location answers. It carries the outcome and no response text.
pub fn location_answer(monitor_id: &str, result: &CheckResult, now: i64) -> Value {
    json!({
        "monitorId": monitor_id,
        "status": result.status.as_str(),
        "errorClass": result.error_class,
        "latencyMs": result.latency_ms,
        "checkedAt": now,
    })
}

/// The status in a location's answer, when the answer is about `monitor_id`.
pub fn answered_status(body: &[u8], monitor_id: &str) -> Option<MonitorStatus> {
    let value: Value = serde_json::from_slice(body).ok()?;
    if value.get("monitorId")?.as_str()? != monitor_id {
        return None;
    }
    MonitorStatus::parse(value.get("status")?.as_str()?)
}

/// `POST /v1/probe/<monitorId>`: a peer asks this instance to check one of
/// its own monitors. The route does not exist without `PROBE_PEER_TOKEN`.
pub async fn peer_probe<H: HttpClient>(
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    http: &H,
    authorization: Option<&str>,
    monitor_id: &str,
    now: i64,
) -> ApiResponse {
    let configured = get("PROBE_PEER_TOKEN");
    let Some(expected) = peer_token(&configured) else {
        return json_response(404, json!({"error": "not_found"}));
    };
    let header = authorization.unwrap_or("");
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    if !secrets_equal(expected, token) {
        return json_response(401, json!({"error": "unauthorized"}));
    }
    match probe_once(settings, get, http, monitor_id, now).await {
        Some(result) => json_response(200, location_answer(monitor_id, &result, now)),
        None => json_response(404, json!({"error": "not_found"})),
    }
}

/// Peer instances, asked over HTTPS with the shared peer token.
pub struct PeerLocations<'a, H> {
    http: &'a H,
    peers: Vec<String>,
    token: String,
    allow_private: bool,
}

impl<'a, H: HttpClient> PeerLocations<'a, H> {
    /// The peers of `PROBE_PEERS`. Without a usable `PROBE_PEER_TOKEN` there
    /// are none: a peer would refuse the request.
    pub fn from_config(http: &'a H, settings: &Settings, get: &impl Fn(&str) -> String) -> Self {
        let configured = get("PROBE_PEER_TOKEN");
        let token = peer_token(&configured).unwrap_or("").to_string();
        let peers = if token.is_empty() {
            Vec::new()
        } else {
            probe_peers(&get("PROBE_PEERS"), settings.private_network)
        };
        Self {
            http,
            peers,
            token,
            allow_private: settings.private_network,
        }
    }
}

impl<H: HttpClient> ProbeLocations for PeerLocations<'_, H> {
    fn count(&self) -> usize {
        self.peers.len()
    }

    async fn confirm(&self, monitor_id: &str, timeout: Duration) -> Vec<Option<MonitorStatus>> {
        join_all(self.peers.iter().map(|peer| async move {
            let response = self
                .http
                .send(ProbeRequest {
                    method: "POST",
                    url: format!("{peer}/v1/probe/{monitor_id}"),
                    headers: [(
                        "authorization".to_string(),
                        format!("Bearer {}", self.token),
                    )]
                    .into(),
                    timeout,
                    max_bytes: 4_096,
                    allow_private: self.allow_private,
                })
                .await
                .ok()?;
            if response.status != 200 || response.too_large {
                return None;
            }
            answered_status(&response.body, monitor_id)
        }))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use watchdog_core::domain::check_result;

    #[test]
    fn an_answer_is_read_back_only_for_the_monitor_that_was_asked_about() {
        let result = check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "HTTP 503.",
            None,
            None,
        );
        let answer = location_answer("shop-page", &result, 1_000);
        assert_eq!(
            answer,
            json!({
                "monitorId": "shop-page",
                "status": "down",
                "errorClass": "http_status",
                "latencyMs": null,
                "checkedAt": 1_000,
            })
        );
        let body = answer.to_string().into_bytes();
        assert_eq!(
            answered_status(&body, "shop-page"),
            Some(MonitorStatus::Down)
        );
        assert_eq!(answered_status(&body, "shop-api"), None);
        for bad in [
            &b"not json"[..],
            br#"{"status": "down"}"#,
            br#"{"monitorId": "shop-page"}"#,
            br#"{"monitorId": "shop-page", "status": "fine"}"#,
            br#"{"monitorId": "shop-page", "status": 3}"#,
        ] {
            assert_eq!(answered_status(bad, "shop-page"), None);
        }
    }
}
