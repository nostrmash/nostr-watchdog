//! Outbound HTTP with a time limit, a size limit and no redirects.

use std::collections::HashMap;
use std::time::Duration;

use futures_util::{future::Either, StreamExt};
use serde_json::Value;
use watchdog_engine::{
    ConnectRequest, HttpClient, PrimalSocket, ProbeRequest, ProbeResponse, RelaySubscription,
};
use worker::{
    AbortController, Delay, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Result,
    Socket,
};

use super::now_ms;

pub(super) struct WorkerHttp;

impl HttpClient for WorkerHttp {
    async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
        bounded_http(
            request.method,
            &request.url,
            &request.headers,
            None,
            request.timeout,
            request.max_bytes,
        )
        .await
    }

    /// Workers open TCP sockets with `connect()`. The caller has already
    /// refused a literal private address, and a name resolves on Cloudflare's
    /// network, not the operator's, so `allow_private` is not consulted.
    /// `certificate_expiry` keeps its default: a Worker cannot read the
    /// certificate of a socket it opens.
    async fn connect(&self, request: ConnectRequest) -> std::result::Result<(), String> {
        let mut socket = Socket::builder()
            .connect(request.host, request.port)
            .map_err(|_| "probe_connect_failed".to_string())?;
        let outcome = {
            let opened = socket.opened();
            futures_util::pin_mut!(opened);
            match futures_util::future::select(
                opened,
                Delay::from(request.timeout.max(Duration::from_millis(1))),
            )
            .await
            {
                Either::Left((Ok(_), _)) => Ok(()),
                Either::Left((Err(_), _)) => Err("probe_connect_failed".to_string()),
                Either::Right(_) => Err("probe_timeout".to_string()),
            }
        };
        // A socket that never opened may never report that it closed.
        let close = socket.close();
        futures_util::pin_mut!(close);
        let _ = futures_util::future::select(close, Delay::from(Duration::from_millis(250))).await;
        outcome
    }

    async fn primal_cache(
        &self,
        url: &str,
        note_id: &str,
        timeout: Duration,
    ) -> std::result::Result<(), String> {
        crate::primal::WorkerPrimal
            .converse(url, note_id, timeout)
            .await
    }

    async fn relay_subscribe(
        &self,
        url: &str,
        timeout: Duration,
        allow_private: bool,
    ) -> std::result::Result<RelaySubscription, String> {
        let _ = allow_private;
        let timeout_ms = i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX);
        super::relay::read_subscription(url, timeout_ms).await
    }
}

pub(super) async fn bounded_http(
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<String>,
    timeout: Duration,
    max_bytes: usize,
) -> std::result::Result<ProbeResponse, String> {
    let method = match method.to_ascii_uppercase().as_str() {
        "GET" => Method::Get,
        "POST" => Method::Post,
        "HEAD" => Method::Head,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        _ => return Err("probe_method_invalid".to_string()),
    };
    let header_set = Headers::new();
    for (key, value) in headers {
        header_set
            .set(key, value)
            .map_err(|_| "probe_failed".to_string())?;
    }
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(header_set)
        .with_redirect(RequestRedirect::Manual);
    if let Some(body) = body {
        init.with_body(Some(wasm_bindgen::JsValue::from_str(&body)));
    }
    let http_request =
        Request::new_with_init(url, &init).map_err(|_| "probe_url_invalid".to_string())?;
    let deadline = now_ms() + timeout.as_millis() as i64;
    let controller = AbortController::default();
    let signal = controller.signal();
    let fetch_handle = Fetch::Request(http_request);
    let fetch = fetch_handle.send_with_signal(&signal);
    futures_util::pin_mut!(fetch);
    let mut response = match futures_util::future::select(
        fetch,
        Delay::from(Duration::from_millis(
            deadline.saturating_sub(now_ms()).max(1) as u64,
        )),
    )
    .await
    {
        Either::Left((Ok(response), _)) => response,
        Either::Left((Err(_), _)) => return Err("probe_failed".to_string()),
        Either::Right(_) => {
            controller.abort();
            return Err("probe_timeout".to_string());
        }
    };
    let status = response.status_code();
    let mut kept = HashMap::new();
    for name in [
        "location",
        "etag",
        "retry-after",
        "x-ratelimit-reset",
        "x-ratelimit-remaining",
        "cf-mitigated",
    ] {
        if let Ok(Some(value)) = response.headers().get(name) {
            kept.insert(name.to_string(), value);
        }
    }
    if let Ok(Some(length)) = response.headers().get("content-length") {
        if length
            .parse::<usize>()
            .ok()
            .is_some_and(|len| len > max_bytes)
        {
            return Ok(ProbeResponse {
                status,
                headers: kept,
                body: Vec::new(),
                too_large: true,
            });
        }
    }
    let mut body = Vec::new();
    let mut stream = response.stream().map_err(|_| "probe_failed".to_string())?;
    loop {
        let remaining = deadline.saturating_sub(now_ms());
        if remaining == 0 {
            controller.abort();
            return Err("probe_timeout".to_string());
        }
        let next = stream.next();
        futures_util::pin_mut!(next);
        let chunk = match futures_util::future::select(
            next,
            Delay::from(Duration::from_millis(remaining as u64)),
        )
        .await
        {
            Either::Left((Some(Ok(chunk)), _)) => chunk,
            Either::Left((Some(Err(_)), _)) => return Err("probe_failed".to_string()),
            Either::Left((None, _)) => break,
            Either::Right((_, _)) => return Err("probe_timeout".to_string()),
        };
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Ok(ProbeResponse {
                status,
                headers: kept,
                body: Vec::new(),
                too_large: true,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(ProbeResponse {
        status,
        headers: kept,
        body,
        too_large: false,
    })
}

pub(super) fn encode_body(body: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(body).map_err(|error| worker::Error::RustError(error.to_string()))
}

pub(super) async fn read_limited(
    req: &mut Request,
    limit: usize,
) -> std::result::Result<Vec<u8>, &'static str> {
    if let Some(value) = req.headers().get("content-length").ok().flatten() {
        if value.parse::<usize>().unwrap_or(usize::MAX) > limit {
            return Err("payload_too_large");
        }
    }
    let mut stream = req.stream().map_err(|_| "payload_invalid")?;
    let mut body = Vec::new();
    let started = now_ms();
    while let Some(chunk) = stream.next().await {
        if now_ms().saturating_sub(started) > 5_000 {
            return Err("payload_timeout");
        }
        let chunk = chunk.map_err(|_| "payload_invalid")?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Err("payload_too_large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
