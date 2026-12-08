//! The `tcp`, `dns` and `tls_expiry` checks.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::Value;
use watchdog_core::clock::system_unix_ms;
use watchdog_core::domain::{
    check_result, misconfigured, network_failure, unknown_result, CheckResult, DnsCheckSpec,
    MonitorStatus, TcpCheckSpec, TlsCheckSpec,
};
use watchdog_core::net_judge::{judge_certificate, judge_dns};
use watchdog_core::url_policy::{
    assert_dns_name, assert_probe_address, assert_probe_url, UrlPolicy,
};

use crate::probes::{ConnectRequest, HttpClient, ProbeBudget, ProbeRequest, UNSUPPORTED};

/// A resolver answer is a few hundred bytes. This bounds a wrong endpoint.
const DNS_ANSWER_MAX_BYTES: usize = 65_536;

fn unsupported() -> CheckResult {
    unknown_result(
        "This runtime cannot run this kind of check.",
        "unsupported",
        None,
    )
}

/// The time one connection may take: the check's own timeout when it has
/// one, never more than what is left of the cycle.
fn connect_timeout_ms(own: Option<i64>, budget: ProbeBudget) -> i64 {
    own.map_or(budget.default_timeout_ms, |timeout| {
        timeout.min(budget.cycle_remaining_ms)
    })
}

pub(crate) async fn run_tcp<H: HttpClient>(
    spec: &TcpCheckSpec,
    address: &str,
    private_network: bool,
    budget: ProbeBudget,
    http: &H,
) -> CheckResult {
    if address.is_empty() {
        return misconfigured("The TCP address is not configured.", None);
    }
    let Ok(target) = assert_probe_address(address, None, private_network) else {
        return misconfigured("The TCP address failed the outbound policy.", None);
    };
    let timeout_ms = connect_timeout_ms(spec.timeout_ms, budget);
    if timeout_ms <= 0 {
        return unknown_result(
            "The check cycle ran out of time for the TCP check.",
            "budget",
            None,
        );
    }
    let started = system_unix_ms();
    let outcome = http
        .connect(ConnectRequest {
            host: target.host,
            port: target.port,
            timeout: Duration::from_millis(timeout_ms as u64),
            allow_private: private_network,
        })
        .await;
    let latency = system_unix_ms().saturating_sub(started);
    match outcome {
        Ok(()) => check_result(
            MonitorStatus::Healthy,
            None,
            "The port accepted a connection.",
            Some(latency),
            None,
        ),
        Err(error) if error == UNSUPPORTED => unsupported(),
        Err(error) => network_failure(&error, "", latency),
    }
}

pub(crate) async fn run_dns<H: HttpClient>(
    spec: &DnsCheckSpec,
    name: &str,
    resolver: &str,
    private_network: bool,
    timeout_ms: i64,
    http: &H,
) -> CheckResult {
    if name.is_empty() {
        return misconfigured("The DNS name is not configured.", None);
    }
    let Ok(name) = assert_dns_name(name) else {
        return misconfigured("The DNS name is not valid.", None);
    };
    let host = url::Url::parse(resolver)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default();
    let Ok(mut url) = assert_probe_url(
        resolver,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    ) else {
        return misconfigured("The DNS resolver URL failed the outbound policy.", None);
    };
    url.set_fragment(None);
    url.query_pairs_mut()
        .clear()
        .append_pair("name", &name)
        .append_pair("type", spec.record_type.as_str());
    let started = system_unix_ms();
    let response = http
        .send(ProbeRequest {
            method: "GET",
            url: url.to_string(),
            headers: HashMap::from([
                ("accept".to_string(), "application/dns-json".to_string()),
                ("cache-control".to_string(), "no-cache".to_string()),
            ]),
            timeout: Duration::from_millis(timeout_ms.max(1) as u64),
            max_bytes: DNS_ANSWER_MAX_BYTES,
            allow_private: private_network,
        })
        .await;
    let latency = system_unix_ms().saturating_sub(started);
    // A resolver that cannot be reached says nothing about the name.
    let unanswered = |summary: &str| unknown_result(summary, "resolver", Some(latency));
    let response = match response {
        Ok(response) => response,
        Err(_) => return unanswered("The DNS resolver could not be reached."),
    };
    if response.status != 200 || response.too_large {
        return unanswered("The DNS resolver did not answer the query.");
    }
    match serde_json::from_slice::<Value>(&response.body) {
        Ok(answer) => judge_dns(spec, &answer, latency),
        Err(_) => unanswered("The DNS resolver did not answer the query."),
    }
}

pub(crate) async fn run_tls<H: HttpClient>(
    spec: &TlsCheckSpec,
    address: &str,
    private_network: bool,
    budget: ProbeBudget,
    now: i64,
    http: &H,
) -> CheckResult {
    if address.is_empty() {
        return misconfigured("The TLS address is not configured.", None);
    }
    let Ok(target) = assert_probe_address(address, Some(443), private_network) else {
        return misconfigured("The TLS address failed the outbound policy.", None);
    };
    let timeout_ms = connect_timeout_ms(None, budget);
    let started = system_unix_ms();
    let outcome = http
        .certificate_expiry(ConnectRequest {
            host: target.host,
            port: target.port,
            timeout: Duration::from_millis(timeout_ms.max(1) as u64),
            allow_private: private_network,
        })
        .await;
    let latency = system_unix_ms().saturating_sub(started);
    match outcome {
        Ok(not_after_seconds) => judge_certificate(spec.warn_days, not_after_seconds, now, latency),
        Err(error) if error == UNSUPPORTED => unsupported(),
        Err(error) if error == "certificate_expired" => check_result(
            MonitorStatus::Down,
            Some("tls"),
            "The certificate has expired.",
            Some(latency),
            None,
        ),
        Err(error) if error.starts_with("certificate_") => check_result(
            MonitorStatus::Down,
            Some("tls"),
            "The certificate failed validation.",
            Some(latency),
            None,
        ),
        Err(error) => network_failure(&error, "", latency),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use watchdog_core::domain::DnsRecordType;

    use super::*;
    use crate::probes::ProbeResponse;

    /// Answers every call with one scripted result and records what was asked.
    #[derive(Default)]
    struct Net {
        connect: Option<Result<(), String>>,
        expiry: Option<Result<i64, String>>,
        resolver: Option<Result<ProbeResponse, String>>,
        connects: RefCell<Vec<ConnectRequest>>,
        requests: RefCell<Vec<ProbeRequest>>,
    }

    impl HttpClient for Net {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            self.requests.borrow_mut().push(request);
            self.resolver.clone().expect("unexpected HTTP request")
        }

        async fn connect(&self, request: ConnectRequest) -> Result<(), String> {
            self.connects.borrow_mut().push(request);
            self.connect.clone().expect("unexpected TCP connection")
        }

        async fn certificate_expiry(&self, request: ConnectRequest) -> Result<i64, String> {
            self.connects.borrow_mut().push(request);
            self.expiry.clone().expect("unexpected TLS connection")
        }
    }

    /// Implements only `send`, as a runtime without sockets does.
    struct HttpOnly;

    impl HttpClient for HttpOnly {
        async fn send(&self, _: ProbeRequest) -> Result<ProbeResponse, String> {
            unreachable!()
        }
    }

    const BUDGET: ProbeBudget = ProbeBudget {
        default_timeout_ms: 5_000,
        cycle_remaining_ms: 20_000,
    };

    fn tcp(timeout_ms: Option<i64>) -> TcpCheckSpec {
        TcpCheckSpec {
            address_var: "ADDRESS_FIXTURE".into(),
            timeout_ms,
        }
    }

    fn seen(result: &CheckResult) -> (MonitorStatus, &str) {
        (result.status, result.error_class.as_deref().unwrap_or(""))
    }

    #[tokio::test]
    async fn a_port_that_accepts_a_connection_is_healthy() {
        let net = Net {
            connect: Some(Ok(())),
            ..Net::default()
        };

        let result = run_tcp(&tcp(Some(800)), "db.example:5432", false, BUDGET, &net).await;

        assert_eq!(seen(&result), (MonitorStatus::Healthy, ""));
        assert_eq!(result.summary, "The port accepted a connection.");
        assert!(result.latency_ms.is_some());
        let connects = net.connects.borrow();
        assert_eq!(connects.len(), 1);
        assert_eq!(
            (connects[0].host.as_str(), connects[0].port),
            ("db.example", 5432)
        );
        assert_eq!(connects[0].timeout, Duration::from_millis(800));
        assert!(!connects[0].allow_private);
    }

    #[tokio::test]
    async fn a_refused_or_slow_port_is_down_with_the_reason() {
        for (error, class, summary) in [
            (
                "probe_connect_failed",
                "network",
                "The probe could not connect.",
            ),
            ("probe_timeout", "timeout", "The probe timed out."),
            ("dns_failed", "dns", "The probe could not resolve the host."),
            (
                "destination_blocked",
                "network",
                "The probe could not connect.",
            ),
        ] {
            let net = Net {
                connect: Some(Err(error.to_string())),
                ..Net::default()
            };
            let result = run_tcp(&tcp(None), "db.example:5432", false, BUDGET, &net).await;
            assert_eq!(seen(&result), (MonitorStatus::Down, class), "{error}");
            assert_eq!(result.summary, summary, "{error}");
            // Without its own timeout the check uses the runtime's.
            assert_eq!(
                net.connects.borrow()[0].timeout,
                Duration::from_millis(5_000)
            );
        }
    }

    #[tokio::test]
    async fn a_tcp_check_is_bounded_by_the_cycle_and_by_the_destination_rules() {
        let net = Net {
            connect: Some(Ok(())),
            ..Net::default()
        };
        let short = ProbeBudget {
            default_timeout_ms: 5_000,
            cycle_remaining_ms: 300,
        };
        run_tcp(&tcp(Some(8_000)), "db.example:5432", false, short, &net).await;
        assert_eq!(net.connects.borrow()[0].timeout, Duration::from_millis(300));

        let spent = ProbeBudget {
            default_timeout_ms: 5_000,
            cycle_remaining_ms: 0,
        };
        let result = run_tcp(&tcp(Some(8_000)), "db.example:5432", false, spent, &net).await;
        assert_eq!(seen(&result), (MonitorStatus::Unknown, "budget"));

        // None of these opens a connection.
        for (address, private) in [
            ("", false),
            ("db.example", false),
            ("127.0.0.1:5432", false),
            ("10.0.0.5:5432", false),
            ("localhost:5432", false),
            ("not a host:1", true),
        ] {
            let result = run_tcp(&tcp(None), address, private, BUDGET, &net).await;
            assert_eq!(
                seen(&result),
                (MonitorStatus::Misconfigured, "misconfigured"),
                "{address}"
            );
        }
        assert_eq!(net.connects.borrow().len(), 1);

        // The private profile reaches a private address and says so to the runtime.
        run_tcp(&tcp(None), "10.0.0.5:5432", true, BUDGET, &net).await;
        assert!(net.connects.borrow()[1].allow_private);
    }

    #[tokio::test]
    async fn a_runtime_without_sockets_reports_the_check_as_unknown() {
        let result = run_tcp(&tcp(None), "db.example:5432", false, BUDGET, &HttpOnly).await;
        assert_eq!(seen(&result), (MonitorStatus::Unknown, "unsupported"));

        let spec = TlsCheckSpec {
            address_var: "ADDRESS_FIXTURE".into(),
            warn_days: 14,
        };
        let result = run_tls(&spec, "app.example", false, BUDGET, 0, &HttpOnly).await;
        assert_eq!(seen(&result), (MonitorStatus::Unknown, "unsupported"));
    }

    fn dns(expected: &[&'static str]) -> DnsCheckSpec {
        DnsCheckSpec {
            name_var: "NAME_FIXTURE".into(),
            record_type: DnsRecordType::A,
            expected: expected.iter().copied().map(Into::into).collect(),
        }
    }

    fn answer(status: u16, body: &str) -> Option<Result<ProbeResponse, String>> {
        Some(Ok(ProbeResponse {
            status,
            headers: HashMap::new(),
            body: body.as_bytes().to_vec(),
            too_large: false,
        }))
    }

    const RESOLVER: &str = "https://resolver.example/dns-query";

    #[tokio::test]
    async fn a_dns_check_asks_the_resolver_for_the_name_and_type() {
        let net = Net {
            resolver: answer(
                200,
                r#"{"Status":0,"Answer":[{"name":"www.example.com","type":1,"data":"192.0.2.10"}]}"#,
            ),
            ..Net::default()
        };

        let result = run_dns(
            &dns(&["192.0.2.10"]),
            "WWW.Example.com.",
            RESOLVER,
            false,
            4_000,
            &net,
        )
        .await;

        assert_eq!(seen(&result), (MonitorStatus::Healthy, ""));
        let requests = net.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].url,
            "https://resolver.example/dns-query?name=www.example.com&type=A"
        );
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].headers["accept"], "application/dns-json");
        assert_eq!(requests[0].timeout, Duration::from_millis(4_000));
        assert!(!requests[0].headers.contains_key("authorization"));
    }

    #[tokio::test]
    async fn a_wrong_record_is_down_and_a_silent_resolver_is_unknown() {
        let mismatch = Net {
            resolver: answer(
                200,
                r#"{"Status":0,"Answer":[{"type":1,"data":"192.0.2.99"}]}"#,
            ),
            ..Net::default()
        };
        let result = run_dns(
            &dns(&["192.0.2.10"]),
            "www.example.com",
            RESOLVER,
            false,
            4_000,
            &mismatch,
        )
        .await;
        assert_eq!(seen(&result), (MonitorStatus::Down, "dns_mismatch"));

        for resolver in [
            Some(Err("probe_timeout".to_string())),
            answer(500, "{}"),
            answer(200, "<html>"),
            Some(Ok(ProbeResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
                too_large: true,
            })),
        ] {
            let net = Net {
                resolver,
                ..Net::default()
            };
            let result = run_dns(&dns(&[]), "www.example.com", RESOLVER, false, 4_000, &net).await;
            assert_eq!(seen(&result), (MonitorStatus::Unknown, "resolver"));
        }
    }

    #[tokio::test]
    async fn a_dns_check_refuses_a_bad_name_or_resolver_without_a_request() {
        let net = Net::default();
        for (name, resolver) in [
            ("", RESOLVER),
            ("localhost", RESOLVER),
            ("www.example.com/x", RESOLVER),
            ("www.example.com", "http://resolver.example/dns-query"),
            ("www.example.com", "https://127.0.0.1/dns-query"),
            ("www.example.com", "not a url"),
        ] {
            let result = run_dns(&dns(&[]), name, resolver, false, 4_000, &net).await;
            assert_eq!(
                seen(&result),
                (MonitorStatus::Misconfigured, "misconfigured"),
                "{name} {resolver}"
            );
        }
        assert!(net.requests.borrow().is_empty());
    }

    fn tls(warn_days: i64) -> TlsCheckSpec {
        TlsCheckSpec {
            address_var: "ADDRESS_FIXTURE".into(),
            warn_days,
        }
    }

    #[tokio::test]
    async fn a_certificate_check_reports_the_days_left() {
        let now = 1_780_000_000_000;
        let day = 86_400;
        for (not_after, status, class, summary) in [
            (
                now / 1_000 + 60 * day,
                MonitorStatus::Healthy,
                "",
                "The certificate is valid for 60 more days.",
            ),
            (
                now / 1_000 + 5 * day + 60,
                MonitorStatus::Degraded,
                "certificate_expiring",
                "The certificate expires in 5 days.",
            ),
        ] {
            let net = Net {
                expiry: Some(Ok(not_after)),
                ..Net::default()
            };
            let result = run_tls(&tls(14), "app.example", false, BUDGET, now, &net).await;
            assert_eq!(seen(&result), (status, class));
            assert_eq!(result.summary, summary);
            // The port defaults to 443.
            let connects = net.connects.borrow();
            assert_eq!(
                (connects[0].host.as_str(), connects[0].port),
                ("app.example", 443)
            );
        }
    }

    #[tokio::test]
    async fn a_certificate_that_fails_validation_is_down() {
        for (error, class, summary) in [
            ("certificate_expired", "tls", "The certificate has expired."),
            (
                "certificate_invalid",
                "tls",
                "The certificate failed validation.",
            ),
            ("probe_timeout", "timeout", "The probe timed out."),
            (
                "probe_connect_failed",
                "network",
                "The probe could not connect.",
            ),
        ] {
            let net = Net {
                expiry: Some(Err(error.to_string())),
                ..Net::default()
            };
            let result = run_tls(&tls(14), "app.example:8443", false, BUDGET, 0, &net).await;
            assert_eq!(seen(&result), (MonitorStatus::Down, class), "{error}");
            assert_eq!(result.summary, summary, "{error}");
            assert_eq!(net.connects.borrow()[0].port, 8443);
        }
        let net = Net::default();
        for address in ["", "10.0.0.5", "app.example:0"] {
            let result = run_tls(&tls(14), address, false, BUDGET, 0, &net).await;
            assert_eq!(
                seen(&result),
                (MonitorStatus::Misconfigured, "misconfigured"),
                "{address}"
            );
        }
        assert!(net.connects.borrow().is_empty());
    }
}
