use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;
use watchdog_core::classify::{
    classify_alby, classify_btcpay, parse_alarms, parse_alby_info, parse_node_ready,
    parse_server_info, parse_synchronized,
};
use watchdog_core::clock::system_unix_ms;
use watchdog_core::domain::{
    check_result, misconfigured, network_failure, unknown_result, BlossomSpec, CheckResult,
    HttpCheckSpec, MonitorDefinition, MonitorStatus, NetCheckSpec, NostrRelaySpec,
};
use watchdog_core::heartbeat::{evaluate_heartbeat, HeartbeatRow};
use watchdog_core::http_judge::{judge_http, HttpObservation};
use watchdog_core::protocol::{judge_relay_session, nip11_auth_required};
use watchdog_core::redact::safe_version;
use watchdog_core::url_policy::{assert_probe_url, workers_websocket_url, UrlPolicy};
use watchdog_store::HeartbeatStored;

use crate::net_probes::{run_dns, run_tcp, run_tls};

/// The error a runtime returns for a kind of probe it cannot make.
pub const UNSUPPORTED: &str = "probe_unsupported";

/// The outbound network a probe may use. Every runtime sends HTTP requests.
/// A runtime that can also open sockets overrides `connect`, and one that
/// can read a server certificate overrides `certificate_expiry`.
pub trait HttpClient {
    fn send(
        &self,
        request: ProbeRequest,
    ) -> impl std::future::Future<Output = Result<ProbeResponse, String>>;

    /// Opens one TCP connection and closes it.
    fn connect(
        &self,
        request: ConnectRequest,
    ) -> impl std::future::Future<Output = Result<(), String>> {
        let _ = request;
        async { Err(UNSUPPORTED.to_string()) }
    }

    /// Completes a verified TLS handshake and returns when the server's
    /// certificate expires, as a Unix time in seconds. A certificate that
    /// fails validation is an error that starts with `certificate_`.
    fn certificate_expiry(
        &self,
        request: ConnectRequest,
    ) -> impl std::future::Future<Output = Result<i64, String>> {
        let _ = request;
        async { Err(UNSUPPORTED.to_string()) }
    }

    /// Speaks the public Primal cache socket. A runtime that cannot open it
    /// returns [`UNSUPPORTED`].
    fn primal_cache(
        &self,
        url: &str,
        note_id: &str,
        timeout: Duration,
    ) -> impl std::future::Future<Output = Result<(), String>> {
        let _ = (url, note_id, timeout);
        async { Err(UNSUPPORTED.to_string()) }
    }

    /// Opens one relay socket, sends one read-only REQ, and reads until EOSE.
    /// The implementation must not sign an AUTH challenge or publish an event.
    /// A runtime that cannot open the socket returns [`UNSUPPORTED`].
    fn relay_subscribe(
        &self,
        url: &str,
        timeout: Duration,
        allow_private: bool,
    ) -> impl std::future::Future<Output = Result<RelaySubscription, String>> {
        let _ = (url, timeout, allow_private);
        async { Err(UNSUPPORTED.to_string()) }
    }
}

/// What a read-only relay subscription observed. `latency_ms` is the time from
/// the REQ to the last frame the check read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySubscription {
    pub progress: watchdog_core::protocol::RelayProgress,
    pub latency_ms: i64,
}

/// One connection to open, after the destination rules passed.
#[derive(Clone, Debug)]
pub struct ConnectRequest {
    /// A DNS name or an IP literal.
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    /// Whether a private address is an acceptable destination.
    pub allow_private: bool,
}

#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub timeout: Duration,
    pub max_bytes: usize,
    /// Configured monitors may use the private-network profile. Discovered
    /// relays never set this.
    pub allow_private: bool,
}

#[derive(Clone, Debug)]
pub struct ProbeResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub too_large: bool,
}

#[derive(Clone, Copy)]
struct ReadinessTiming {
    timeout_ms: i64,
    deadline_ms: Option<i64>,
}

#[derive(Clone, Copy)]
pub(crate) struct ProbeBudget {
    pub default_timeout_ms: i64,
    pub cycle_remaining_ms: i64,
}

/// What one probe needs besides its monitor: limits from settings, the time
/// left in the cycle, and the stored heartbeat for a heartbeat monitor.
#[derive(Clone, Copy)]
pub(crate) struct ProbeContext<'a> {
    pub private_network: bool,
    pub budget: ProbeBudget,
    pub now: i64,
    pub stale_seconds: i64,
    pub progress_seconds: i64,
    pub heartbeat: Option<&'a HeartbeatStored>,
    /// The DNS-over-HTTPS resolver for `dns` checks.
    pub dns_resolver: &'a str,
    /// False on the Worker, which cannot pin a DNS answer. An operator URL
    /// that is still a name is not fetched there.
    pub pins_dns: bool,
}

/// Where an Alby Hub is and how to authenticate to it.
#[derive(Clone, Copy)]
struct AlbyHub<'a> {
    base_url: &'a str,
    routing_profile: &'a str,
    hub_name: &'a str,
    hub_region: &'a str,
    token: &'a str,
}

pub(crate) async fn probe_monitor<H: HttpClient>(
    monitor: &MonitorDefinition,
    get: &impl Fn(&str) -> String,
    context: &ProbeContext<'_>,
    http: &H,
) -> CheckResult {
    let ProbeContext {
        private_network,
        budget,
        now,
        stale_seconds,
        progress_seconds,
        heartbeat,
        dns_resolver,
        pins_dns,
    } = *context;
    let timeout_ms = budget.default_timeout_ms;
    match monitor.kind {
        watchdog_core::CheckKind::Tcp
        | watchdog_core::CheckKind::Dns
        | watchdog_core::CheckKind::TlsExpiry => match &monitor.net {
            Some(NetCheckSpec::Tcp(spec)) => {
                run_tcp(spec, &get(&spec.address_var), private_network, budget, http).await
            }
            Some(NetCheckSpec::Dns(spec)) => {
                run_dns(
                    spec,
                    &get(&spec.name_var),
                    dns_resolver,
                    private_network,
                    timeout_ms,
                    http,
                )
                .await
            }
            Some(NetCheckSpec::TlsExpiry(spec)) => {
                run_tls(
                    spec,
                    &get(&spec.address_var),
                    private_network,
                    budget,
                    now,
                    http,
                )
                .await
            }
            None => unknown_result("This monitor kind is not implemented.", "schema", None),
        },
        watchdog_core::CheckKind::HttpJson | watchdog_core::CheckKind::Http => {
            let Some(spec) = &monitor.http else {
                return unknown_result("This monitor kind is not implemented.", "schema", None);
            };
            if let Some(secret) = spec.bearer_secret.as_deref() {
                if get(secret).is_empty() {
                    return misconfigured("The health probe token is not configured.", None);
                }
            }
            run_http(
                spec,
                &get(&spec.url_var),
                private_network,
                pins_dns,
                budget,
                &get,
                http,
            )
            .await
        }
        watchdog_core::CheckKind::SignedHeartbeat => evaluate_heartbeat(
            heartbeat
                .map(|row| HeartbeatRow {
                    received_at: row.received_at,
                    progress_token: row.progress_token.clone(),
                    progress_changed_at: row.progress_changed_at,
                    idle: row.idle,
                    loop_at: row.loop_at,
                })
                .as_ref(),
            now,
            stale_seconds,
            progress_seconds,
        ),
        watchdog_core::CheckKind::AlbyHub => {
            run_alby(
                &AlbyHub {
                    base_url: &get("ALBY_BASE_URL"),
                    routing_profile: &get("ALBY_ROUTING_PROFILE"),
                    hub_name: &get("ALBY_HUB_NAME"),
                    hub_region: &get("ALBY_HUB_REGION"),
                    token: &get("ALBY_AUTH_TOKEN"),
                },
                private_network,
                timeout_ms,
                http,
            )
            .await
        }
        watchdog_core::CheckKind::Btcpay => {
            run_btcpay(
                &get("BTCPAY_BASE_URL"),
                &get("BTCPAY_API_KEY"),
                private_network,
                timeout_ms,
                http,
            )
            .await
        }
        watchdog_core::CheckKind::PrimalWs => {
            crate::primal::probe_primal(get, private_network, budget, http).await
        }
        watchdog_core::CheckKind::NostrRelay => {
            let Some(spec) = &monitor.nostr else {
                return unknown_result("This monitor kind is not implemented.", "schema", None);
            };
            run_nostr_relay(spec, &get(&spec.url_var), private_network, timeout_ms, http).await
        }
        watchdog_core::CheckKind::Blossom => {
            let Some(spec) = &monitor.blossom else {
                return unknown_result("This monitor kind is not implemented.", "schema", None);
            };
            run_blossom(
                spec,
                &get(&spec.url_var),
                &get(&spec.sha256_var),
                private_network,
                timeout_ms,
                http,
            )
            .await
        }
    }
}

async fn run_http<H: HttpClient>(
    spec: &HttpCheckSpec,
    url: &str,
    private_network: bool,
    pins_dns: bool,
    budget: ProbeBudget,
    get: &impl Fn(&str) -> String,
    http: &H,
) -> CheckResult {
    if url.is_empty() {
        return misconfigured("The readiness URL is not configured.", None);
    }
    if spec.url_var.starts_with("OPERATOR_URL_") && !pins_dns {
        let named = url::Url::parse(url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_string))
            .is_some_and(|host| watchdog_core::url_policy::operator_host_is_name(&host));
        if named {
            return misconfigured("The monitor URL needs a runtime that pins DNS.", None);
        }
    }
    let host = url::Url::parse(url).map(|item| item.host_str().unwrap_or("").to_string());
    let Ok(host) = host else {
        return misconfigured("The readiness URL failed the outbound policy.", None);
    };
    let Ok(target) = assert_probe_url(
        url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    ) else {
        return misconfigured("The readiness URL failed the outbound policy.", None);
    };
    if target.path() != spec.expected_path {
        return misconfigured(
            format!("The readiness URL must use {}.", spec.expected_path),
            None,
        );
    }
    let bearer = spec.bearer_secret.as_deref().map(get).unwrap_or_default();
    if spec.timeout_ms.is_none() && spec.liveness.is_none() {
        return fetch_checked(
            spec,
            target,
            private_network,
            ReadinessTiming {
                timeout_ms: budget.default_timeout_ms,
                deadline_ms: None,
            },
            &bearer,
            http,
            0,
        )
        .await;
    }
    run_budgeted(spec, target, private_network, budget, &bearer, http).await
}

/// The name summaries use for the service a check watches.
struct Subject<'a>(Option<&'a str>);

impl Subject<'_> {
    fn leading(&self) -> &str {
        self.0.unwrap_or("The service")
    }

    fn inline(&self) -> &str {
        self.0.unwrap_or("the service")
    }
}

fn duration_text(ms: i64) -> String {
    match ms {
        1_000 => "1 second".to_string(),
        ms if ms % 1_000 == 0 => format!("{} seconds", ms / 1_000),
        ms => format!("{ms} ms"),
    }
}

/// Readiness with its own timeout, bounded by what is left of the check
/// cycle, followed by the liveness fallback when readiness did not pass.
async fn run_budgeted<H: HttpClient>(
    spec: &HttpCheckSpec,
    target: url::Url,
    private_network: bool,
    budget: ProbeBudget,
    bearer: &str,
    http: &H,
) -> CheckResult {
    let subject = Subject(spec.service.as_deref());
    let full_timeout_ms = spec.timeout_ms.unwrap_or(budget.default_timeout_ms);
    let liveness_reserve_ms = spec.liveness.as_ref().map_or(0, |item| item.timeout_ms);
    let available_ms = budget.cycle_remaining_ms;
    let timeout_ms = (available_ms - liveness_reserve_ms).min(full_timeout_ms);
    if timeout_ms <= 0 {
        return unknown_result(
            format!(
                "The check cycle ran out of time for {} readiness.",
                subject.inline()
            ),
            "budget",
            None,
        );
    }
    let started = system_unix_ms();
    let mut result = fetch_checked(
        spec,
        target.clone(),
        private_network,
        ReadinessTiming {
            timeout_ms,
            deadline_ms: Some(started + timeout_ms),
        },
        bearer,
        http,
        0,
    )
    .await;
    if matches!(
        result.status,
        MonitorStatus::Healthy | MonitorStatus::Misconfigured
    ) {
        return result;
    }
    let timed_out = result.error_class.as_deref() == Some("timeout");
    if timed_out && timeout_ms < full_timeout_ms {
        result = unknown_result(
            format!(
                "The check cycle ended before {}'s full readiness timeout.",
                subject.inline()
            ),
            "budget",
            result.latency_ms,
        );
    } else if timed_out {
        result.summary = format!(
            "{} readiness timed out after {}.",
            subject.leading(),
            duration_text(full_timeout_ms)
        );
    }
    let Some(liveness) = &spec.liveness else {
        return result;
    };
    let liveness_timeout_ms = (started + available_ms - system_unix_ms()).min(liveness.timeout_ms);
    if liveness_timeout_ms > 0 {
        let mut liveness_url = target;
        liveness_url.set_path(&liveness.path);
        liveness_url.set_query(None);
        liveness_url.set_fragment(None);
        let alive = http
            .send(ProbeRequest {
                method: "GET",
                url: liveness_url.to_string(),
                headers: HashMap::from([
                    ("accept".to_string(), "text/plain".to_string()),
                    ("cache-control".to_string(), "no-cache".to_string()),
                ]),
                timeout: Duration::from_millis(liveness_timeout_ms as u64),
                max_bytes: watchdog_core::catalog::LIVENESS_MAX_BYTES,
                allow_private: private_network,
            })
            .await
            .is_ok_and(|response| {
                response.status == 200
                    && !response.too_large
                    && String::from_utf8_lossy(&response.body).trim() == liveness.expected_body
            });
        let liveness = if alive {
            format!("{} is responding.", subject.leading())
        } else {
            format!("{} liveness could not be confirmed.", subject.leading())
        };
        result.summary = format!("{} {liveness}", result.summary);
    }
    result
}

async fn fetch_checked<H: HttpClient>(
    spec: &HttpCheckSpec,
    target: url::Url,
    private_network: bool,
    timing: ReadinessTiming,
    bearer: &str,
    http: &H,
    hop: u8,
) -> CheckResult {
    let started = system_unix_ms();
    let remaining_ms = timing
        .deadline_ms
        .map_or(timing.timeout_ms, |deadline| deadline - started);
    if remaining_ms <= 0 {
        return network_failure("probe_timeout", "", timing.timeout_ms);
    }
    let mut headers = HashMap::from([
        ("accept".to_string(), "application/json".to_string()),
        ("cache-control".to_string(), "no-cache".to_string()),
    ]);
    if !bearer.is_empty() {
        headers.insert("authorization".to_string(), format!("Bearer {bearer}"));
    }
    let response = match http
        .send(ProbeRequest {
            method: "GET",
            url: target.to_string(),
            headers,
            timeout: Duration::from_millis(remaining_ms as u64),
            max_bytes: spec.max_bytes,
            allow_private: private_network,
        })
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return network_failure(
                &error,
                "",
                watchdog_core::clock::system_unix_ms().saturating_sub(started),
            )
        }
    };
    let latency = watchdog_core::clock::system_unix_ms().saturating_sub(started);
    // A redirect is followed unless the catalog expects that status itself.
    if (300..400).contains(&response.status) && !spec.expected_statuses.contains(&response.status) {
        if !bearer.is_empty() {
            return misconfigured(
                "The readiness endpoint redirected. The authenticated probe did not follow it.",
                Some(latency),
            );
        }
        if hop >= 2 {
            return misconfigured(
                "The readiness endpoint redirected too many times.",
                Some(latency),
            );
        }
        let Some(location) = response.headers.get("location") else {
            return misconfigured(
                "The readiness endpoint returned a redirect without a location.",
                Some(latency),
            );
        };
        let Ok(next) = target.join(location) else {
            return misconfigured(
                "The readiness endpoint redirected outside its allowlist.",
                Some(latency),
            );
        };
        let host = target.host_str().unwrap_or("");
        let Ok(next) = assert_probe_url(
            next.as_str(),
            UrlPolicy {
                allow_hosts: &[host],
                private_network,
            },
        ) else {
            return misconfigured(
                "The readiness endpoint redirected outside its allowlist.",
                Some(latency),
            );
        };
        return Box::pin(fetch_checked(
            spec,
            next,
            private_network,
            timing,
            bearer,
            http,
            hop + 1,
        ))
        .await;
    }
    if !spec.dependencies.is_empty() && response.status == 503 {
        return dependencies_unavailable(spec, &response, latency);
    }
    if response.too_large {
        return judge_http(
            spec,
            &HttpObservation {
                status: response.status,
                body: None,
                text: None,
                too_large: true,
                not_json: false,
                latency_ms: latency,
            },
        );
    }
    let text = String::from_utf8_lossy(&response.body);
    let (body, not_json) = if text.trim().is_empty() {
        (None, false)
    } else {
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => (Some(value), false),
            Err(_) => (None, true),
        }
    };
    judge_http(
        spec,
        &HttpObservation {
            status: response.status,
            body,
            text: spec.body_contains.as_ref().map(|_| text.to_string()),
            too_large: false,
            not_json,
            latency_ms: latency,
        },
    )
}

/// Names the failing dependencies a 503 readiness body reports. Only the
/// labels the catalog lists can appear; the body's own text never does.
fn dependencies_unavailable(
    spec: &HttpCheckSpec,
    response: &ProbeResponse,
    latency: i64,
) -> CheckResult {
    let mut failures = Vec::new();
    if let Ok(body) = parse_body(response) {
        let checks = &body["checks"];
        for dependency in &spec.dependencies {
            let listed = body["failedChecks"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item.as_str() == Some(dependency.name.as_ref()))
            });
            let reported = &checks[dependency.name.as_ref()];
            if !listed
                && reported.as_bool() != Some(false)
                && reported.as_str() != Some("unavailable")
            {
                continue;
            }
            let error = checks[format!("{}Error", dependency.name)].as_str();
            failures.push(
                dependency
                    .errors
                    .iter()
                    .find(|(code, _)| error == Some(code.as_ref()))
                    .map_or(dependency.label.as_ref(), |(_, label)| label.as_ref()),
            );
        }
    }
    let subject_name = spec.service.as_deref();
    let subject_holder = Subject(subject_name);
    let subject = subject_holder.leading();
    let summary = if failures.is_empty() {
        format!("{subject} readiness returned HTTP 503.")
    } else {
        format!(
            "{subject} readiness returned HTTP 503 ({}).",
            failures.join(", ")
        )
    };
    check_result(
        MonitorStatus::Down,
        Some("http_status"),
        summary,
        Some(latency),
        None,
    )
}

async fn run_alby<H: HttpClient>(
    hub: &AlbyHub<'_>,
    private_network: bool,
    timeout_ms: i64,
    http: &H,
) -> CheckResult {
    let AlbyHub {
        base_url,
        routing_profile,
        hub_name,
        hub_region,
        token,
    } = *hub;
    if base_url.is_empty() {
        return misconfigured("The Alby Hub base URL is not configured.", None);
    }
    let Ok(parsed) = url::Url::parse(base_url) else {
        return misconfigured("The Alby Hub URL failed the outbound policy.", None);
    };
    let host = parsed.host_str().unwrap_or("").to_string();
    let Ok(target) = assert_probe_url(
        base_url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    ) else {
        return misconfigured("The Alby Hub URL failed the outbound policy.", None);
    };
    if host == "my.albyhub.com" && routing_profile != "alby_cloud" {
        return misconfigured(
            "The shared Alby Cloud origin requires routing profile alby_cloud.",
            None,
        );
    }
    if routing_profile == "alby_cloud" && hub_name.is_empty() {
        return misconfigured("Alby Cloud routing requires ALBY_HUB_NAME.", None);
    }
    if !routing_profile.is_empty()
        && routing_profile != "self_hosted"
        && routing_profile != "alby_cloud"
    {
        return misconfigured(
            "ALBY_ROUTING_PROFILE must be self_hosted or alby_cloud.",
            None,
        );
    }
    let mut headers = HashMap::from([("accept".to_string(), "application/json".to_string())]);
    if routing_profile == "alby_cloud" {
        headers.insert("AlbyHub-Name".to_string(), hub_name.to_string());
        if !hub_region.is_empty() {
            headers.insert("AlbyHub-Region".to_string(), hub_region.to_string());
        }
    }
    if !token.is_empty() {
        headers.insert("authorization".to_string(), format!("Bearer {token}"));
    }
    let info_url = target.join("/api/info").unwrap_or(target.clone());
    let started = watchdog_core::clock::system_unix_ms();
    let info = match vendor_get(
        http,
        info_url.as_str(),
        headers.clone(),
        timeout_ms,
        32_768,
        private_network,
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            return vendor_error(
                &error,
                watchdog_core::clock::system_unix_ms().saturating_sub(started),
            )
        }
    };
    let latency = watchdog_core::clock::system_unix_ms().saturating_sub(started);
    if matches!(info.status, 401 | 403) {
        return misconfigured("The Alby Hub rejected the read-only token.", Some(latency));
    }
    let info_json = parse_body(&info);
    if info.too_large || info_json.is_err() || !(200..300).contains(&info.status) {
        if !(200..300).contains(&info.status) && info_json.is_ok() {
            return watchdog_core::check_result(
                MonitorStatus::Down,
                Some("http_status"),
                "The Alby Hub info endpoint failed.",
                Some(latency),
                None,
            );
        }
        return unknown_result(
            "The Alby Hub info response did not match the expected schema.",
            "schema",
            Some(latency),
        );
    }
    let info_value = info_json.unwrap_or(Value::Null);
    let Some(parsed_info) = parse_alby_info(&info_value) else {
        return unknown_result(
            "The Alby Hub info response did not match the expected schema.",
            "schema",
            Some(latency),
        );
    };
    let version = safe_version(Some(&parsed_info.version));
    if token.is_empty() {
        let mut result = misconfigured(
            "The Alby Hub read-only token is not configured, so node health was not checked.",
            Some(latency),
        );
        result.observed_version = version;
        return result;
    }
    let health_url = target.join("/api/health").unwrap_or(target.clone());
    let node_url = target.join("/api/node/status").unwrap_or(target.clone());
    let health = vendor_get(
        http,
        health_url.as_str(),
        headers.clone(),
        timeout_ms,
        16_384,
        private_network,
    )
    .await;
    let node = vendor_get(
        http,
        node_url.as_str(),
        headers,
        timeout_ms,
        16_384,
        private_network,
    )
    .await;
    let done = watchdog_core::clock::system_unix_ms().saturating_sub(started);
    let (Ok(health), Ok(node)) = (health, node) else {
        return vendor_error("network", done);
    };
    if matches!(health.status, 401 | 403) || matches!(node.status, 401 | 403) {
        let mut result = misconfigured(
            "The Alby Hub read-only token was rejected or has expired.",
            Some(done),
        );
        result.error_class = Some("unauthorized".to_string());
        result.observed_version = version;
        return result;
    }
    let (Ok(health_body), Ok(node_body)) = (parse_body(&health), parse_body(&node)) else {
        return unknown_result(
            "The Alby Hub health response did not match the expected schema.",
            "schema",
            Some(done),
        );
    };
    if !(200..300).contains(&health.status) || !(200..300).contains(&node.status) {
        return watchdog_core::check_result(
            MonitorStatus::Degraded,
            Some("http_status"),
            "The Alby Hub API responded, but the health or node status endpoint failed.",
            Some(done),
            version,
        );
    }
    let Ok(alarms) = parse_alarms(&health_body) else {
        return unknown_result(
            "The Alby Hub health response did not match the expected schema.",
            "schema",
            Some(done),
        );
    };
    let Ok(node_ready) = parse_node_ready(&node_body) else {
        return unknown_result(
            "The Alby Hub node status response did not match the expected schema.",
            "schema",
            Some(done),
        );
    };
    classify_alby(&parsed_info, &alarms, node_ready, done)
}

async fn run_btcpay<H: HttpClient>(
    base_url: &str,
    api_key: &str,
    private_network: bool,
    timeout_ms: i64,
    http: &H,
) -> CheckResult {
    if base_url.is_empty() {
        return misconfigured("The BTCPay base URL is not configured.", None);
    }
    let Ok(parsed) = url::Url::parse(base_url) else {
        return misconfigured("The BTCPay URL failed the outbound policy.", None);
    };
    let host = parsed.host_str().unwrap_or("").to_string();
    let Ok(target) = assert_probe_url(
        base_url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    ) else {
        return misconfigured("The BTCPay URL failed the outbound policy.", None);
    };
    let started = watchdog_core::clock::system_unix_ms();
    let health_url = target.join("/api/v1/health").unwrap_or(target.clone());
    let health = match vendor_get(
        http,
        health_url.as_str(),
        json_headers(None),
        timeout_ms,
        16_384,
        private_network,
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            return vendor_error(
                &error,
                watchdog_core::clock::system_unix_ms().saturating_sub(started),
            )
        }
    };
    let health_latency = watchdog_core::clock::system_unix_ms().saturating_sub(started);
    if matches!(health.status, 401 | 403) {
        return misconfigured(
            "The BTCPay health endpoint rejected the request.",
            Some(health_latency),
        );
    }
    let Ok(health_body) = parse_body(&health) else {
        return unknown_result(
            "The BTCPay health response did not match the expected schema.",
            "schema",
            Some(health_latency),
        );
    };
    if !(200..300).contains(&health.status) {
        return watchdog_core::check_result(
            MonitorStatus::Down,
            Some("http_status"),
            "The BTCPay health endpoint failed.",
            Some(health_latency),
            None,
        );
    }
    let Ok(synchronized) = parse_synchronized(&health_body) else {
        return unknown_result(
            "The BTCPay health response did not match the expected schema.",
            "schema",
            Some(health_latency),
        );
    };
    if api_key.is_empty() {
        return watchdog_core::check_result(
            MonitorStatus::Degraded,
            Some(if synchronized {
                "coverage_incomplete"
            } else {
                "unsynchronized"
            }),
            if synchronized {
                "BTCPay public health passed. Version, sync detail, and payment-processor status were not checked because no read-only key is configured."
            } else {
                "BTCPay public health says the server is not synchronized. Server info was not checked because no read-only key is configured."
            },
            Some(health_latency),
            None,
        );
    }
    let info_url = target.join("/api/v1/server/info").unwrap_or(target);
    let mut headers = json_headers(None);
    headers.insert("authorization".to_string(), format!("token {api_key}"));
    let info = match vendor_get(
        http,
        info_url.as_str(),
        headers,
        timeout_ms,
        32_768,
        private_network,
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            return vendor_error(
                &error,
                watchdog_core::clock::system_unix_ms().saturating_sub(started),
            )
        }
    };
    let latency = watchdog_core::clock::system_unix_ms().saturating_sub(started);
    if matches!(info.status, 401 | 403) {
        return watchdog_core::check_result(
            MonitorStatus::Misconfigured,
            Some("unauthorized"),
            if synchronized {
                "BTCPay is up, but the server info key was rejected or lacks access."
            } else {
                "BTCPay is up but not synchronized, and the server info key was rejected."
            },
            Some(latency),
            None,
        );
    }
    let Ok(info_body) = parse_body(&info) else {
        return unknown_result(
            "The BTCPay server info response did not match the expected schema.",
            "schema",
            Some(latency),
        );
    };
    if !(200..300).contains(&info.status) {
        return unknown_result(
            "The BTCPay server info response did not match the expected schema.",
            "schema",
            Some(latency),
        );
    }
    let Some(info) = parse_server_info(&info_body) else {
        return unknown_result(
            "The BTCPay server info response did not match the expected schema.",
            "schema",
            Some(latency),
        );
    };
    classify_btcpay(synchronized, &info, latency)
}

fn json_headers(extra: Option<(&str, String)>) -> HashMap<String, String> {
    let mut headers = HashMap::from([("accept".to_string(), "application/json".to_string())]);
    if let Some((key, value)) = extra {
        headers.insert(key.to_string(), value);
    }
    headers
}

async fn vendor_get<H: HttpClient>(
    http: &H,
    url: &str,
    headers: HashMap<String, String>,
    timeout_ms: i64,
    max_bytes: usize,
    allow_private: bool,
) -> Result<ProbeResponse, String> {
    let response = http
        .send(ProbeRequest {
            method: "GET",
            url: url.to_string(),
            headers,
            timeout: Duration::from_millis(timeout_ms as u64),
            max_bytes,
            allow_private,
        })
        .await?;
    if (300..400).contains(&response.status) {
        return Err("vendor redirect refused".to_string());
    }
    Ok(response)
}

async fn run_nostr_relay<H: HttpClient>(
    spec: &NostrRelaySpec,
    url: &str,
    private_network: bool,
    timeout_ms: i64,
    http: &H,
) -> CheckResult {
    let info = match relay_info_url(url) {
        Ok(info) => info,
        Err("empty") => return misconfigured("The relay URL is not configured.", None),
        Err(_) => return misconfigured("The relay URL must use wss or https.", None),
    };
    let socket_url = info.replacen("https://", "wss://", 1);
    if workers_websocket_url(&socket_url).is_err() {
        return misconfigured("The relay URL must use wss on the public TLS port.", None);
    }
    let Ok(target) = probe_target(&info, private_network) else {
        return misconfigured("The relay URL failed the outbound policy.", None);
    };
    let started = system_unix_ms();
    let response = http
        .send(ProbeRequest {
            method: "GET",
            url: target.to_string(),
            headers: HashMap::from([("accept".into(), "application/nostr+json".into())]),
            timeout: Duration::from_millis(timeout_ms.max(1) as u64),
            max_bytes: 65_536,
            allow_private: private_network,
        })
        .await;
    let latency = system_unix_ms().saturating_sub(started);
    let response = match response {
        Ok(response) => response,
        Err(error) => return network_failure(&error, "", latency),
    };
    if response.too_large {
        return check_result(
            MonitorStatus::Down,
            Some("response_limit"),
            "The relay information document is larger than the check allows.",
            Some(latency),
            None,
        );
    }
    if response.status != 200 {
        return check_result(
            MonitorStatus::Down,
            Some("http"),
            "The relay information request did not succeed.",
            Some(latency),
            None,
        );
    }
    let document = watchdog_core::protocol::judge_nip11(
        &response.body,
        &spec.require_nips,
        latency,
        spec.max_latency_ms,
    );
    if !matches!(
        document.status,
        MonitorStatus::Healthy | MonitorStatus::Degraded
    ) {
        return document;
    }
    let session = http
        .relay_subscribe(
            &socket_url,
            Duration::from_millis(timeout_ms.max(1) as u64),
            private_network,
        )
        .await;
    let session = match session {
        Ok(session) => session,
        Err(error) if error == UNSUPPORTED => {
            return unknown_result(
                "This runtime cannot open a relay socket.",
                "unsupported",
                Some(latency),
            );
        }
        Err(error) if error == "relay_response_too_large" => {
            return check_result(
                MonitorStatus::Down,
                Some("response_limit"),
                "The relay subscription is larger than the check allows.",
                Some(latency),
                None,
            );
        }
        Err(error) => return network_failure(&error, "", latency),
    };
    judge_relay_session(
        document.status == MonitorStatus::Degraded,
        &session.progress,
        nip11_auth_required(&response.body),
        spec.expect_auth,
        session.latency_ms,
        spec.max_latency_ms,
    )
}

async fn run_blossom<H: HttpClient>(
    spec: &BlossomSpec,
    url: &str,
    expected_sha256: &str,
    private_network: bool,
    timeout_ms: i64,
    http: &H,
) -> CheckResult {
    if url.is_empty() {
        return misconfigured("The blob URL is not configured.", None);
    }
    if !is_sha256(expected_sha256) {
        return misconfigured("The expected blob SHA-256 is not configured.", None);
    }
    let Ok(target) = probe_target(url, private_network) else {
        return misconfigured("The blob URL failed the outbound policy.", None);
    };
    let started = system_unix_ms();
    let response = http
        .send(ProbeRequest {
            method: "GET",
            url: target.to_string(),
            headers: HashMap::new(),
            timeout: Duration::from_millis(timeout_ms.max(1) as u64),
            max_bytes: spec.max_bytes,
            allow_private: private_network,
        })
        .await;
    let latency = system_unix_ms().saturating_sub(started);
    let response = match response {
        Ok(response) => response,
        Err(error) => return network_failure(&error, "", latency),
    };
    watchdog_core::protocol::judge_blossom(
        response.status,
        &response.body,
        response.too_large,
        expected_sha256,
        latency,
    )
}

/// `wss` becomes the HTTPS URL of the NIP-11 document. `ws` and `http` are rejected.
fn relay_info_url(raw: &str) -> Result<String, &'static str> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("empty");
    }
    if let Some(rest) = url.strip_prefix("wss://") {
        return Ok(format!("https://{rest}"));
    }
    if url.starts_with("https://") {
        return Ok(url.to_string());
    }
    Err("scheme")
}

fn probe_target(url: &str, private_network: bool) -> Result<url::Url, ()> {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|item| item.host_str().map(str::to_string))
        .ok_or(())?;
    assert_probe_url(
        url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    )
    .map_err(|_| ())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn parse_body(response: &ProbeResponse) -> Result<Value, ()> {
    if response.too_large || response.body.is_empty() {
        return Err(());
    }
    serde_json::from_slice(&response.body).map_err(|_| ())
}

fn vendor_error(error: &str, latency_ms: i64) -> CheckResult {
    if error.contains("redirect") {
        misconfigured(
            "The vendor endpoint redirected. The probe did not follow it.",
            Some(latency_ms),
        )
    } else {
        network_failure(error, "", latency_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use watchdog_core::catalog::monitor_by_id;
    use watchdog_core::protocol::RelayProgress;

    struct ScriptedHttp {
        responses: RefCell<VecDeque<Result<ProbeResponse, String>>>,
        requests: RefCell<Vec<ProbeRequest>>,
        subscription: RefCell<Result<RelaySubscription, String>>,
        subscribed: Cell<bool>,
    }

    impl HttpClient for ScriptedHttp {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            self.requests.borrow_mut().push(request);
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected HTTP request")
        }

        async fn relay_subscribe(
            &self,
            url: &str,
            timeout: Duration,
            allow_private: bool,
        ) -> Result<RelaySubscription, String> {
            let _ = (url, timeout, allow_private);
            self.subscribed.set(true);
            self.subscription.borrow().clone()
        }
    }

    fn answered() -> Result<RelaySubscription, String> {
        Ok(RelaySubscription {
            progress: RelayProgress {
                eose: true,
                auth_challenged: false,
                malformed: false,
            },
            latency_ms: 15,
        })
    }

    fn response(status: u16, body: &str) -> Result<ProbeResponse, String> {
        Ok(ProbeResponse {
            status,
            headers: HashMap::new(),
            body: body.as_bytes().to_vec(),
            too_large: false,
        })
    }

    fn scripted(
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
    ) -> ScriptedHttp {
        scripted_session(responses, answered())
    }

    fn scripted_session(
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
        subscription: Result<RelaySubscription, String>,
    ) -> ScriptedHttp {
        ScriptedHttp {
            responses: RefCell::new(responses.into_iter().collect()),
            requests: RefCell::default(),
            subscription: RefCell::new(subscription),
            subscribed: Cell::new(false),
        }
    }

    #[tokio::test]
    async fn alby_distinguishes_node_health_alarms_credentials_and_schema_drift() {
        let info = r#"{"version":"1.2.3","running":true,"unlocked":true}"#;
        for (alarms, node, status, error) in [
            (
                r#"{"alarms":[]}"#,
                r#"{"isReady":true,"internalNodeStatus":"private detail"}"#,
                MonitorStatus::Healthy,
                None,
            ),
            (
                "{}",
                r#"{"isReady":false}"#,
                MonitorStatus::Degraded,
                Some("node_not_ready"),
            ),
            (
                r#"{"alarms":[{"kind":"channels_offline"}]}"#,
                r#"{"isReady":true}"#,
                MonitorStatus::Degraded,
                Some("channels_offline"),
            ),
            (
                r#"{"alarms":["channels_offline"]}"#,
                r#"{"node_ready":true}"#,
                MonitorStatus::Degraded,
                Some("channels_offline"),
            ),
            (
                r#"{"alarms":[{"kind":"unrecognized"}]}"#,
                r#"{"isReady":true}"#,
                MonitorStatus::Unknown,
                Some("schema"),
            ),
            (
                r#"{"alarms":[{}]}"#,
                r#"{"isReady":true}"#,
                MonitorStatus::Unknown,
                Some("schema"),
            ),
        ] {
            let http = scripted([
                response(200, info),
                response(200, alarms),
                response(200, node),
            ]);
            let check = run_alby(
                &AlbyHub {
                    base_url: "https://hub.example",
                    routing_profile: "self_hosted",
                    hub_name: "",
                    hub_region: "",
                    token: "fixture",
                },
                false,
                1000,
                &http,
            )
            .await;
            assert_eq!(
                (check.status, check.error_class.as_deref()),
                (status, error)
            );
            assert!(!check.summary.contains("private detail"));
            assert!(http.responses.borrow().is_empty());
        }
        let http = scripted([response(200, info)]);
        let no_key = run_alby(
            &AlbyHub {
                base_url: "https://hub.example",
                routing_profile: "self_hosted",
                hub_name: "",
                hub_region: "",
                token: "",
            },
            false,
            1000,
            &http,
        )
        .await;
        assert_eq!(no_key.status, MonitorStatus::Misconfigured);
        assert_eq!(no_key.observed_version.as_deref(), Some("1.2.3"));
        let http = scripted([
            response(200, info),
            response(401, "{}"),
            response(401, "{}"),
        ]);
        let expired = run_alby(
            &AlbyHub {
                base_url: "https://hub.example",
                routing_profile: "self_hosted",
                hub_name: "",
                hub_region: "",
                token: "fixture",
            },
            false,
            1000,
            &http,
        )
        .await;
        assert_eq!(expired.error_class.as_deref(), Some("unauthorized"));
    }

    #[tokio::test]
    async fn alby_names_the_chain_source_without_its_address() {
        let secret = "ssl://secret.example:50002";
        let cases = [
            (
                format!(
                    r#"{{"version":"1.2.3","running":true,"unlocked":true,"backendType":"LDK","chainDataSourceType":"esplora","chainDataSourceAddress":"{secret}"}}"#
                ),
                MonitorStatus::Healthy,
                None,
                Some("Esplora"),
            ),
            (
                r#"{"version":"1.2.3","running":true,"unlocked":true,"backendType":"LDK","chainDataSourceType":"electrum"}"#
                    .into(),
                MonitorStatus::Healthy,
                None,
                Some("Electrum"),
            ),
            (
                r#"{"version":"1.2.3","running":true,"unlocked":true,"backendType":"LDK"}"#.into(),
                MonitorStatus::Degraded,
                Some("chain_source"),
                None,
            ),
            (
                r#"{"version":"1.2.3","running":true,"unlocked":true,"backendType":"CASHU","chainDataSourceType":"esplora"}"#
                    .into(),
                MonitorStatus::Degraded,
                Some("lightning_backend"),
                None,
            ),
            (
                r#"{"version":"1.2.3","running":true,"unlocked":true,"backendType":"wallet"}"#
                    .into(),
                MonitorStatus::Unknown,
                Some("schema"),
                None,
            ),
        ];
        for (info, status, error, source) in cases {
            let http = scripted([
                response(200, &info),
                response(200, r#"{"alarms":[]}"#),
                response(200, r#"{"isReady":true}"#),
            ]);
            let check = run_alby(
                &AlbyHub {
                    base_url: "https://hub.example",
                    routing_profile: "self_hosted",
                    hub_name: "",
                    hub_region: "",
                    token: "fixture",
                },
                false,
                1000,
                &http,
            )
            .await;
            assert_eq!(
                (check.status, check.error_class.as_deref()),
                (status, error)
            );
            if let Some(source) = source {
                assert!(check.summary.contains(source));
            }
            assert!(!check.summary.contains(secret));
            assert!(!check.summary.contains("secret.example"));
        }
    }

    #[tokio::test]
    async fn btcpay_distinguishes_lightning_from_the_on_chain_processor() {
        let health = r#"{"synchronized":true}"#;
        for (info, error) in [
            (
                r#"{"version":"2.4.2","fullySynched":true,"syncStatus":[{"paymentMethodId":"BTC-LN","available":false}]}"#,
                Some("lightning_unavailable"),
            ),
            (
                r#"{"version":"2.4.2","fullySynched":true,"syncStatus":[{"paymentMethodId":"BTC-CHAIN","available":false}]}"#,
                Some("chain_unavailable"),
            ),
            (
                r#"{"version":"2.4.2","fullySynched":true,"syncStatus":[{"paymentMethodId":"BTC-LN","available":false},{"paymentMethodId":"BTC-CHAIN","available":false}]}"#,
                Some("processor_unavailable"),
            ),
            (
                r#"{"version":"2.4.2","fullySynched":true,"syncStatus":[{"paymentMethodId":"BTC-LN","available":true},{"paymentMethodId":"BTC-CHAIN","available":true}]}"#,
                None,
            ),
        ] {
            let http = scripted([response(200, health), response(200, info)]);
            let check = run_btcpay("https://pay.example", "fixture", false, 1000, &http).await;
            assert_eq!(check.error_class.as_deref(), error);
            assert!(!check.summary.contains("BTC-"));
            assert_eq!(http.requests.borrow()[1].method, "GET");
        }
    }

    #[tokio::test]
    async fn btcpay_requires_processor_coverage_for_a_healthy_result() {
        let health = r#"{"synchronized":true}"#;
        let http = scripted([response(200, health)]);
        let no_key = run_btcpay("https://pay.example", "", false, 1000, &http).await;
        assert_eq!(no_key.error_class.as_deref(), Some("coverage_incomplete"));
        for (code, info, status, error) in [
            (
                200,
                r#"{"version":"2.4.2","fullySynched":true}"#,
                MonitorStatus::Healthy,
                None,
            ),
            (
                200,
                r#"{"version":"2.4.2","fullySynched":false}"#,
                MonitorStatus::Degraded,
                Some("unsynchronized"),
            ),
            (
                200,
                r#"{"version":"2.4.2","syncStatus":[{"available":false}]}"#,
                MonitorStatus::Degraded,
                Some("processor_unavailable"),
            ),
            (
                200,
                r#"{"version":"2.4.2","fullySynched":"yes"}"#,
                MonitorStatus::Unknown,
                Some("schema"),
            ),
            (
                403,
                "{}",
                MonitorStatus::Misconfigured,
                Some("unauthorized"),
            ),
        ] {
            let http = scripted([response(200, health), response(code, info)]);
            let check = run_btcpay("https://pay.example", "fixture", false, 1000, &http).await;
            assert_eq!(
                (check.status, check.error_class.as_deref()),
                (status, error)
            );
            let requests = http.requests.borrow();
            assert!(!requests[0].headers.contains_key("authorization"));
            assert_eq!(requests[1].headers["authorization"], "token fixture");
        }
    }

    #[tokio::test]
    async fn authenticated_gateway_probes_stop_at_a_redirect() {
        let monitor = monitor_by_id("nostrmash-read-gateway-deep").unwrap();
        let http = scripted([Ok(ProbeResponse {
            status: 302,
            headers: HashMap::from([(
                "location".into(),
                "https://other.example/health/deep".into(),
            )]),
            body: Vec::new(),
            too_large: false,
        })]);
        let check = run_http(
            &monitor.http.unwrap(),
            "https://gateway.example/health/deep",
            false,
            true,
            ProbeBudget {
                default_timeout_ms: 1000,
                cycle_remaining_ms: 5000,
            },
            &|_| "fixture".into(),
            &http,
        )
        .await;
        assert_eq!(check.status, MonitorStatus::Misconfigured);
        let requests = http.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].headers["authorization"], "Bearer fixture");
    }

    async fn probe_spec(
        spec: HttpCheckSpec,
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
        cycle_remaining_ms: i64,
    ) -> (CheckResult, Vec<ProbeRequest>) {
        let http = scripted(responses);
        let result = run_http(
            &spec,
            "https://orders.example/ready",
            false,
            true,
            ProbeBudget {
                default_timeout_ms: 5_000,
                cycle_remaining_ms,
            },
            &|_| String::new(),
            &http,
        )
        .await;
        assert!(http.responses.borrow().is_empty());
        (result, http.requests.into_inner())
    }

    fn plain_spec() -> HttpCheckSpec {
        let spec = monitor_by_id("sfs-blastr").unwrap().http.unwrap();
        assert!(spec.timeout_ms.is_none() && spec.liveness.is_none());
        spec
    }

    #[tokio::test]
    async fn any_check_can_ask_for_a_liveness_fallback() {
        let mut spec = plain_spec();
        spec.liveness = Some(watchdog_core::LivenessFallback {
            path: "/livez".into(),
            expected_body: "alive".into(),
            timeout_ms: 500,
        });
        let (result, requests) = probe_spec(
            spec,
            [Err("probe_timeout".into()), response(200, " alive\n")],
            20_000,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(
            result.summary,
            "The service readiness timed out after 5 seconds. The service is responding."
        );
        assert_eq!(requests[0].timeout.as_millis(), 5_000);
        assert_eq!(requests[1].url, "https://orders.example/livez");
        assert!(requests[1].timeout.as_millis() <= 500);
    }

    #[tokio::test]
    async fn a_check_can_set_its_own_timeout_without_a_liveness_fallback() {
        let mut spec = plain_spec();
        spec.timeout_ms = Some(8_000);
        spec.service = Some("Orders".into());
        let (result, requests) =
            probe_spec(spec.clone(), [Err("probe_timeout".into())], 20_000).await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(
            result.summary,
            "Orders readiness timed out after 8 seconds."
        );
        assert_eq!(requests.len(), 1);
        assert!(requests[0].timeout.as_millis() > 5_000);
        assert!(requests[0].timeout.as_millis() <= 8_000);

        // A cycle that ends first reports that, not an outage.
        let (result, requests) = probe_spec(spec, [Err("probe_timeout".into())], 3_000).await;
        assert_eq!(result.status, MonitorStatus::Unknown);
        assert_eq!(result.error_class.as_deref(), Some("budget"));
        assert!(requests[0].timeout.as_millis() <= 3_000);
    }

    #[tokio::test]
    async fn a_503_names_only_the_dependencies_the_catalog_lists() {
        let mut spec = plain_spec();
        spec.dependencies = vec![watchdog_core::DependencyCheck {
            name: "queue".into(),
            label: "job queue unavailable".into(),
            errors: vec![("timeout".into(), "job queue timed out".into())],
        }];
        let (result, requests) = probe_spec(
            spec.clone(),
            [response(
                503,
                r#"{"checks":{"queue":false,"queueError":"timeout","cache":false},"failedChecks":["secret detail"]}"#,
            )],
            20_000,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(
            result.summary,
            "The service readiness returned HTTP 503 (job queue timed out)."
        );
        assert_eq!(requests.len(), 1);

        let (result, _) = probe_spec(
            spec,
            [response(503, r#"{"failedChecks":["queue"]}"#)],
            20_000,
        )
        .await;
        assert_eq!(
            result.summary,
            "The service readiness returned HTTP 503 (job queue unavailable)."
        );
    }

    async fn blossom(
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
        cycle_remaining_ms: i64,
    ) -> (CheckResult, Vec<ProbeRequest>) {
        let http = scripted(responses);
        let monitor = monitor_by_id("sfs-blossom").unwrap();
        let get = |_: &str| "https://blossom.example.com/ready?source=watchdog".to_string();
        let result = probe_monitor(
            &monitor,
            &get,
            &ProbeContext {
                private_network: false,
                budget: ProbeBudget {
                    default_timeout_ms: 5_000,
                    cycle_remaining_ms,
                },
                now: 0,
                stale_seconds: 0,
                progress_seconds: 0,
                heartbeat: None,
                dns_resolver: "",
                pins_dns: true,
            },
            &http,
        )
        .await;
        assert!(http.responses.borrow().is_empty());
        (result, http.requests.into_inner())
    }

    #[tokio::test]
    async fn blossom_uses_a_longer_ready_timeout_and_checks_liveness_on_failure() {
        let (result, requests) =
            blossom([Err("probe_timeout".into()), response(200, "OK")], 13_000).await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(result.error_class.as_deref(), Some("timeout"));
        assert_eq!(
            result.summary,
            "Blossom readiness timed out after 10 seconds. Blossom is responding."
        );
        assert!(requests[0].timeout.as_millis() > 5_000);
        assert!(requests[0].timeout.as_millis() <= 10_000);
        assert_eq!(requests[1].url, "https://blossom.example.com/health");
        assert!(requests[1].timeout.as_millis() <= 1_000);
        assert!(!requests[1].headers.contains_key("authorization"));
    }

    #[tokio::test]
    async fn blossom_reports_allowlisted_dependencies_and_requires_a_real_liveness_response() {
        let (result, _) = blossom([
            response(503, r#"{"status":"not_ready","checks":{"storage":false,"storageError":"access_denied","policy":"unavailable","policyError":"timeout"},"failedChecks":["pending_commits","sensitive response text"]}"#),
            response(200, "proxy error page"),
        ], 13_000).await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert!(result
            .summary
            .contains("R2 storage access denied, upload policy timed out, pending commit backlog"));
        assert!(result.summary.contains("liveness could not be confirmed"));
        assert!(!result.summary.contains("sensitive response text"));
    }

    #[tokio::test]
    async fn blossom_distinguishes_a_short_check_cycle_from_a_full_timeout() {
        let (result, requests) =
            blossom([Err("probe_timeout".into()), response(200, "OK")], 7_000).await;
        assert_eq!(result.status, MonitorStatus::Unknown);
        assert_eq!(result.error_class.as_deref(), Some("budget"));
        assert!(requests[0].timeout.as_millis() <= 6_000);
    }

    #[tokio::test]
    async fn blossom_skips_liveness_after_a_successful_readiness_probe() {
        let (result, requests) = blossom([response(200, r#"{"status":"ready"}"#)], 11_000).await;
        assert_eq!(result.status, MonitorStatus::Healthy);
        assert_eq!(requests.len(), 1);
    }

    fn protocol_monitor(
        kind: watchdog_core::CheckKind,
        nostr: Option<NostrRelaySpec>,
        blossom: Option<BlossomSpec>,
    ) -> MonitorDefinition {
        MonitorDefinition {
            id: "shop-check".into(),
            project_id: "shop".into(),
            kind,
            display_name: "Shop check".into(),
            enable_var: "ENABLE_SHOP_CHECK".into(),
            interval_seconds: 60,
            failure_threshold: 2,
            recovery_threshold: 2,
            unknown_threshold: 2,
            severity: watchdog_core::Severity::Warning,
            incident_on_degraded: false,
            runbook_path: "/shop".into(),
            http: None,
            net: None,
            nostr,
            blossom,
            version_vendor: None,
            public: false,
        }
    }

    async fn probe_protocol(
        monitor: MonitorDefinition,
        get: impl Fn(&str) -> String,
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
    ) -> (CheckResult, Vec<ProbeRequest>) {
        let http = scripted(responses);
        let result = probe_monitor(
            &monitor,
            &get,
            &ProbeContext {
                private_network: false,
                budget: ProbeBudget {
                    default_timeout_ms: 5_000,
                    cycle_remaining_ms: 20_000,
                },
                now: 0,
                stale_seconds: 0,
                progress_seconds: 0,
                heartbeat: None,
                dns_resolver: "",
                pins_dns: true,
            },
            &http,
        )
        .await;
        (result, http.requests.into_inner())
    }

    #[tokio::test]
    async fn a_relay_check_reads_nip11_over_https_and_rejects_ws() {
        let monitor = protocol_monitor(
            watchdog_core::CheckKind::NostrRelay,
            Some(NostrRelaySpec {
                url_var: "RELAY_URL".into(),
                require_nips: vec![11],
                max_latency_ms: None,
                expect_auth: None,
            }),
            None,
        );
        let (result, requests) = probe_protocol(
            monitor.clone(),
            |key| {
                if key == "RELAY_URL" {
                    "wss://relay.example".into()
                } else {
                    String::new()
                }
            },
            [response(200, r#"{"supported_nips":[1,11]}"#)],
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Healthy);
        assert!(result.summary.contains("EOSE"));
        assert!(result.summary.contains("AUTH is not required"));
        assert_eq!(requests[0].url, "https://relay.example/");
        assert_eq!(
            requests[0].headers.get("accept").map(String::as_str),
            Some("application/nostr+json")
        );
        let (insecure, requests) = probe_protocol(
            monitor,
            |_| "ws://relay.example".into(),
            [response(200, "{}")],
        )
        .await;
        assert_eq!(insecure.status, MonitorStatus::Misconfigured);
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn a_relay_http_failure_is_not_a_protocol_failure() {
        let monitor = protocol_monitor(
            watchdog_core::CheckKind::NostrRelay,
            Some(NostrRelaySpec {
                url_var: "RELAY_URL".into(),
                require_nips: vec![1],
                max_latency_ms: None,
                expect_auth: None,
            }),
            None,
        );
        let (transport, _) = probe_protocol(
            monitor.clone(),
            |_| "https://relay.example".into(),
            [response(500, "upstream")],
        )
        .await;
        assert_eq!(transport.error_class.as_deref(), Some("http"));
        let (protocol, _) = probe_protocol(
            monitor,
            |_| "https://relay.example".into(),
            [response(200, "<html></html>")],
        )
        .await;
        assert_eq!(protocol.error_class.as_deref(), Some("protocol"));
    }

    fn quiet_subscription() -> Result<RelaySubscription, String> {
        Ok(RelaySubscription {
            progress: RelayProgress::default(),
            latency_ms: 12,
        })
    }

    #[tokio::test]
    async fn a_relay_without_eose_is_not_healthy_and_a_connect_failure_is_transport() {
        let monitor = protocol_monitor(
            watchdog_core::CheckKind::NostrRelay,
            Some(NostrRelaySpec {
                url_var: "RELAY_URL".into(),
                require_nips: vec![1],
                max_latency_ms: None,
                expect_auth: None,
            }),
            None,
        );
        let get = |_: &str| "wss://relay.example".to_string();
        let open = scripted_session(
            [response(200, r#"{"supported_nips":[1]}"#)],
            quiet_subscription(),
        );
        let result = probe_monitor(&monitor, &get, &protocol_context(), &open).await;
        assert_eq!(result.error_class.as_deref(), Some("protocol"));
        assert!(result.summary.contains("EOSE"));
        assert_ne!(result.status, MonitorStatus::Healthy);
        let failed = scripted_session(
            [response(200, r#"{"supported_nips":[1]}"#)],
            Err("relay_connect_failed".into()),
        );
        let transport = probe_monitor(&monitor, &get, &protocol_context(), &failed).await;
        assert_eq!(transport.error_class.as_deref(), Some("network"));
        let mismatched = scripted_session(
            [response(
                200,
                r#"{"supported_nips":[1],"limitation":{"auth_required":true}}"#,
            )],
            answered(),
        );
        let mut expecting = monitor;
        expecting.nostr.as_mut().unwrap().expect_auth = Some(false);
        let auth = probe_monitor(&expecting, &get, &protocol_context(), &mismatched).await;
        assert!(auth.summary.contains("does not match"));
    }

    fn protocol_context() -> ProbeContext<'static> {
        ProbeContext {
            private_network: false,
            budget: ProbeBudget {
                default_timeout_ms: 5_000,
                cycle_remaining_ms: 20_000,
            },
            now: 0,
            stale_seconds: 0,
            progress_seconds: 0,
            heartbeat: None,
            dns_resolver: "",
            pins_dns: true,
        }
    }

    #[tokio::test]
    async fn a_blossom_check_compares_the_body_to_the_expected_digest() {
        let digest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let monitor = protocol_monitor(
            watchdog_core::CheckKind::Blossom,
            None,
            Some(BlossomSpec {
                url_var: "BLOB_URL".into(),
                sha256_var: "BLOB_SHA256".into(),
                max_bytes: 1024,
            }),
        );
        let get = |key: &str| match key {
            "BLOB_URL" => "https://cdn.example/blob".into(),
            "BLOB_SHA256" => digest.into(),
            _ => String::new(),
        };
        let (result, requests) =
            probe_protocol(monitor.clone(), get, [response(200, "hello")]).await;
        assert_eq!(result.status, MonitorStatus::Healthy);
        assert_eq!(requests[0].url, "https://cdn.example/blob");
        let (wrong, _) = probe_protocol(
            monitor,
            |key| match key {
                "BLOB_URL" => "https://cdn.example/blob".into(),
                _ => "ab".repeat(32),
            },
            [response(200, "hello")],
        )
        .await;
        assert_eq!(wrong.error_class.as_deref(), Some("content_integrity"));
    }
}
