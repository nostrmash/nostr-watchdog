//! The probe HTTP client: pinned DNS, no redirects, no proxy, bounded bodies.

use std::collections::HashMap;
use std::time::Duration;

use watchdog_engine::{
    ConnectRequest, HttpClient, PrimalSocket, ProbeRequest, ProbeResponse, RelaySubscription,
};

use crate::{net, tls};

pub struct ReqwestClient;

/// Resolves the destination under the same rules as an HTTP probe and
/// returns the address with what is left of the request's time.
async fn pinned(
    request: &ConnectRequest,
) -> Result<(std::net::SocketAddr, std::time::Duration), String> {
    let started = std::time::Instant::now();
    let address = net::resolve_pinned(
        &request.host,
        request.port,
        request.allow_private,
        request.timeout,
    )
    .await?;
    let remaining = request.timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err("probe_timeout".to_string());
    }
    Ok((address, remaining))
}

impl HttpClient for ReqwestClient {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        let url = reqwest::Url::parse(&request.url).map_err(|_| "probe_url_invalid".to_string())?;
        let host = url
            .host_str()
            .ok_or_else(|| "probe_url_invalid".to_string())?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let started = std::time::Instant::now();
        let address =
            net::resolve_pinned(&host, port, request.allow_private, request.timeout).await?;
        let remaining = request.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err("probe_timeout".to_string());
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .resolve(&host, address)
            .timeout(remaining)
            .build()
            .map_err(|_| "probe_client_failed".to_string())?;
        let mut builder = client.request(
            reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|_| "probe_method_invalid".to_string())?,
            url,
        );
        builder = builder.timeout(remaining);
        for (key, value) in &request.headers {
            builder = builder.header(key, value);
        }
        let response = builder.send().await.map_err(|error| network_code(&error))?;
        let status = response.status().as_u16();
        let mut headers = HashMap::new();
        for name in [
            "location",
            "etag",
            "retry-after",
            "x-ratelimit-reset",
            "x-ratelimit-remaining",
            "cf-mitigated",
        ] {
            if let Some(value) = response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
            {
                headers.insert(name.to_string(), value.to_string());
            }
        }
        let encoded = response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_some();
        if !encoded
            && response
                .content_length()
                .is_some_and(|len| len > request.max_bytes as u64)
        {
            return Ok(ProbeResponse {
                status,
                headers,
                body: Vec::new(),
                too_large: true,
            });
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
            let chunk = chunk.map_err(|_| "probe_failed".to_string())?;
            if body.len().saturating_add(chunk.len()) > request.max_bytes {
                return Ok(ProbeResponse {
                    status,
                    headers,
                    body: Vec::new(),
                    too_large: true,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(ProbeResponse {
            status,
            headers,
            body,
            too_large: false,
        })
    }

    async fn connect(&self, request: ConnectRequest) -> Result<(), String> {
        let (address, remaining) = pinned(&request).await?;
        match tokio::time::timeout(remaining, tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err("probe_connect_failed".to_string()),
            Err(_) => Err("probe_timeout".to_string()),
        }
    }

    async fn certificate_expiry(&self, request: ConnectRequest) -> Result<i64, String> {
        let (address, remaining) = pinned(&request).await?;
        tls::certificate_not_after(&request.host, address, tls::public_roots(), remaining).await
    }

    async fn primal_cache(
        &self,
        url: &str,
        note_id: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        crate::primal::NativePrimal
            .converse(url, note_id, timeout)
            .await
    }

    async fn relay_subscribe(
        &self,
        url: &str,
        timeout: Duration,
        allow_private: bool,
    ) -> Result<RelaySubscription, String> {
        let timeout_ms = i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX);
        crate::relay::read_relay_subscription(url, allow_private, timeout_ms).await
    }
}

pub fn network_code(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "probe_timeout".to_string()
    } else if error.is_connect() {
        "probe_connect_failed".to_string()
    } else {
        "probe_failed".to_string()
    }
}
