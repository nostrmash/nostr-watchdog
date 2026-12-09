//! Public NostrMash Primal cache probe.
//!
//! Readiness and note discovery are ordinary HTTP calls. The socket then
//! speaks the iOS cache sequence: zlib setup, default app settings, and the
//! discovered note. Frame judgment lives here so both runtimes share it.

use std::time::Duration;

use serde_json::{json, Value};
use watchdog_core::clock::system_unix_ms;
use watchdog_core::domain::{
    check_result, misconfigured, network_failure, unknown_result, CheckResult, MonitorStatus,
};
use watchdog_core::url_policy::{assert_probe_url, assert_wss_url, UrlPolicy};

use crate::probes::{HttpClient, ProbeBudget, ProbeRequest};

const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const HTTP_TIMEOUT_MS: i64 = 2_500;
const SOCKET_MAX_MS: i64 = 8_000;
const MIN_SOCKET_MS: i64 = 3_000;
const MIN_TOTAL_MS: i64 = HTTP_TIMEOUT_MS * 2 + MIN_SOCKET_MS;
const READY_BYTES: usize = 512 * 1024;

struct Step {
    verb: &'static str,
    kind: Option<i64>,
}

const STEPS: [Step; 3] = [
    Step {
        verb: "set_primal_protocol",
        kind: None,
    },
    Step {
        verb: "get_default_app_settings",
        kind: Some(10000103),
    },
    Step {
        verb: "events",
        kind: Some(1),
    },
];

enum Effect {
    Wait,
    Advance,
    Done,
}

struct Session {
    note: String,
    index: usize,
    matched: bool,
}

impl Session {
    fn new(note: &str) -> Self {
        Self {
            note: note.to_string(),
            index: 0,
            matched: STEPS[0].kind.is_none(),
        }
    }

    fn request(&self) -> String {
        let step = &STEPS[self.index];
        let args = match self.index {
            0 => json!({ "compression": "zlib" }),
            1 => json!({ "client": "primal-ios" }),
            _ => json!({ "event_ids": [self.note] }),
        };
        json!([
            "REQ",
            format!("availability-{}", self.index),
            { "cache": [step.verb, args] }
        ])
        .to_string()
    }

    fn on_frame(&mut self, frame: PrimalFrame) -> Result<Effect, String> {
        let (compressed, text) = match frame {
            PrimalFrame::Closed(_) => return Err("primal_closed".to_string()),
            PrimalFrame::Text(text) => {
                if text.len() > MAX_FRAME_BYTES {
                    return Err("primal_invalid_frame".to_string());
                }
                (false, text)
            }
            PrimalFrame::Binary(bytes) => (
                true,
                String::from_utf8(
                    inflate_zlib(&bytes).map_err(|_| "primal_invalid_frame".to_string())?,
                )
                .map_err(|_| "primal_invalid_frame".to_string())?,
            ),
        };
        let value: Value =
            serde_json::from_str(&text).map_err(|_| "primal_invalid_frame".to_string())?;
        let Some(items) = value.as_array() else {
            return Err("primal_invalid_frame".to_string());
        };
        let kind = items.first().and_then(Value::as_str).unwrap_or("");
        let id = items.get(1).and_then(Value::as_str).unwrap_or("");
        let step = &STEPS[self.index];
        let subscription = format!("availability-{}", self.index);
        if kind == "NOTICE" || (kind == "CLOSED" && id == subscription) {
            return Err(format!("primal_rejected:{}", step.verb));
        }
        if id != subscription {
            return Ok(Effect::Wait);
        }
        if compressed && kind == "EVENTS" {
            if let Some(events) = items.get(2).and_then(Value::as_array) {
                if let Some(expected) = step.kind {
                    if events
                        .iter()
                        .any(|event| event_matches(event, expected, &self.note))
                    {
                        self.matched = true;
                    }
                }
            }
        }
        if kind != "EOSE" {
            return Ok(Effect::Wait);
        }
        if !self.matched {
            return Err(format!("primal_uncompressed:{}", step.verb));
        }
        self.index += 1;
        if self.index == STEPS.len() {
            return Ok(Effect::Done);
        }
        self.matched = STEPS[self.index].kind.is_none();
        Ok(Effect::Advance)
    }
}

fn event_matches(event: &Value, kind: i64, note: &str) -> bool {
    event.get("kind").and_then(Value::as_i64) == Some(kind)
        && (kind != 1 || event.get("id").and_then(Value::as_str) == Some(note))
}

fn inflate_zlib(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.is_empty() || input.len() > MAX_FRAME_BYTES {
        return Err(());
    }
    let mut decoder = flate2::read::ZlibDecoder::new(std::io::Cursor::new(input));
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = std::io::Read::read(&mut decoder, &mut buf).map_err(|_| ())?;
        if read == 0 {
            break;
        }
        if out.len().saturating_add(read) > MAX_FRAME_BYTES {
            return Err(());
        }
        out.extend_from_slice(&buf[..read]);
    }
    Ok(out)
}

/// One decoded socket message. Binary frames are still compressed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrimalFrame {
    Text(String),
    Binary(Vec<u8>),
    Closed(u16),
}

/// Socket half used by [`run_primal_socket`]. The runtime owns the connection.
pub trait PrimalIo {
    fn send(&mut self, text: &str) -> impl std::future::Future<Output = Result<(), String>>;
    fn recv(
        &mut self,
        timeout: Duration,
    ) -> impl std::future::Future<Output = Result<PrimalFrame, String>>;
    fn close(&mut self) -> impl std::future::Future<Output = ()>;
}

/// Opens the public cache socket and drives the iOS request sequence.
pub trait PrimalSocket {
    fn converse(
        &self,
        url: &str,
        note_id: &str,
        timeout: Duration,
    ) -> impl std::future::Future<Output = Result<(), String>>;
}

/// Next request to send after a frame, or the end of the three-step sequence.
#[derive(Debug, PartialEq, Eq)]
pub enum PrimalProgress {
    Wait,
    Send(String),
    Done,
}

/// Protocol state for one cache socket. Runtimes own the connection.
pub struct PrimalExchange {
    session: Session,
}

impl PrimalExchange {
    /// Returns the exchange and the first `REQ` frame.
    pub fn start(note_id: &str) -> (Self, String) {
        let session = Session::new(note_id);
        let first = session.request();
        (Self { session }, first)
    }

    pub fn on_frame(&mut self, frame: PrimalFrame) -> Result<PrimalProgress, String> {
        match self.session.on_frame(frame)? {
            Effect::Wait => Ok(PrimalProgress::Wait),
            Effect::Advance => Ok(PrimalProgress::Send(self.session.request())),
            Effect::Done => Ok(PrimalProgress::Done),
        }
    }
}

/// Sends the three cache requests and waits until each one reaches `EOSE`.
pub async fn run_primal_socket<I: PrimalIo>(
    io: &mut I,
    note_id: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = system_unix_ms().saturating_add(timeout.as_millis() as i64);
    let (mut exchange, first) = PrimalExchange::start(note_id);
    io.send(&first)
        .await
        .map_err(|_| "primal_send_failed".to_string())?;
    let result = async {
        loop {
            let remaining = deadline.saturating_sub(system_unix_ms());
            if remaining <= 0 {
                return Err("primal_timeout".to_string());
            }
            let frame = io.recv(Duration::from_millis(remaining as u64)).await?;
            match exchange.on_frame(frame)? {
                PrimalProgress::Wait => {}
                PrimalProgress::Send(next) => {
                    io.send(&next)
                        .await
                        .map_err(|_| "primal_send_failed".to_string())?;
                }
                PrimalProgress::Done => return Ok(()),
            }
        }
    }
    .await;
    io.close().await;
    result
}

pub(crate) async fn probe_primal<H: HttpClient>(
    get: &impl Fn(&str) -> String,
    private_network: bool,
    budget: ProbeBudget,
    http: &H,
) -> CheckResult {
    if budget.cycle_remaining_ms < MIN_TOTAL_MS {
        return unknown_result(
            "The check cycle ran out of time for the Primal probe.",
            "budget",
            None,
        );
    }
    let started = system_unix_ms();
    let deadline = started.saturating_add(budget.cycle_remaining_ms.min(12_000));
    let ready_url = get("NOSTRMASH_API_READY_URL");
    let Some((ready, discovery, socket)) = primal_urls(&ready_url, private_network) else {
        return if ready_url.is_empty() {
            misconfigured("The NostrMash API URL is not configured.", None)
        } else {
            misconfigured("The Primal probe URL failed the outbound policy.", None)
        };
    };
    let ready_body = match get_json(http, &ready, private_network, HTTP_TIMEOUT_MS).await {
        Ok(body) => body,
        Err(failure) => return finish(failure, started),
    };
    if ready_body.get("status").and_then(Value::as_str) != Some("ready") {
        return finish(
            check_result(
                MonitorStatus::Down,
                Some("protocol"),
                "NostrMash did not report ready.",
                None,
                None,
            ),
            started,
        );
    }
    let notes = match get_json(http, &discovery, private_network, HTTP_TIMEOUT_MS).await {
        Ok(body) => body,
        Err(failure) => return finish(failure, started),
    };
    let Some(note) = notes
        .get("notes")
        .and_then(Value::as_array)
        .and_then(|notes| notes.first())
        .and_then(|note| note.get("event_id"))
        .and_then(Value::as_str)
        .filter(|id| is_event_id(id))
        .map(str::to_string)
    else {
        return finish(
            check_result(
                MonitorStatus::Down,
                Some("protocol"),
                "NostrMash note discovery returned no stored note.",
                None,
                None,
            ),
            started,
        );
    };
    let socket_budget = deadline.saturating_sub(system_unix_ms()).min(SOCKET_MAX_MS);
    if socket_budget < MIN_SOCKET_MS {
        return unknown_result(
            "The check cycle ran out of time for the Primal socket.",
            "budget",
            Some(system_unix_ms().saturating_sub(started)),
        );
    }
    match http
        .primal_cache(&socket, &note, Duration::from_millis(socket_budget as u64))
        .await
    {
        Ok(()) => finish(
            check_result(
                MonitorStatus::Healthy,
                None,
                "The public Primal cache returned the stored note.",
                None,
                None,
            ),
            started,
        ),
        Err(code) if code == crate::probes::UNSUPPORTED => unknown_result(
            "This runtime cannot open the Primal cache socket.",
            "unsupported",
            Some(system_unix_ms().saturating_sub(started)),
        ),
        Err(code) if code == "primal_timeout" && socket_budget < SOCKET_MAX_MS => unknown_result(
            "The check cycle ended before the Primal socket's full timeout.",
            "budget",
            Some(system_unix_ms().saturating_sub(started)),
        ),
        Err(code) => finish(primal_failure(&code), started),
    }
}

fn finish(mut result: CheckResult, started: i64) -> CheckResult {
    result.latency_ms = Some(system_unix_ms().saturating_sub(started));
    result
}

fn primal_urls(ready_url: &str, private_network: bool) -> Option<(String, String, String)> {
    if ready_url.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(ready_url).ok()?;
    let host = parsed.host_str().unwrap_or("").to_string();
    let ready = assert_probe_url(
        ready_url,
        UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        },
    )
    .ok()?;
    if ready.path() != "/ready" {
        return None;
    }
    let mut discovery = ready.clone();
    discovery.set_path("/api/v1/discovery/notes/trending");
    discovery.set_query(Some("limit=1"));
    discovery.set_fragment(None);
    let mut socket = ready;
    socket.set_scheme("wss").ok()?;
    socket.set_path("/primal/ws/v1");
    socket.set_query(None);
    socket.set_fragment(None);
    assert_wss_url(socket.as_str()).ok()?;
    Some((
        ready_url.to_string(),
        discovery.to_string(),
        socket.to_string(),
    ))
}

fn is_event_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

async fn get_json<H: HttpClient>(
    http: &H,
    url: &str,
    allow_private: bool,
    timeout_ms: i64,
) -> Result<Value, CheckResult> {
    let started = system_unix_ms();
    let response = match http
        .send(ProbeRequest {
            method: "GET",
            url: url.to_string(),
            headers: [
                ("accept".to_string(), "application/json".to_string()),
                ("cache-control".to_string(), "no-store".to_string()),
            ]
            .into(),
            timeout: Duration::from_millis(timeout_ms as u64),
            max_bytes: READY_BYTES,
            allow_private,
        })
        .await
    {
        Ok(response) => response,
        Err(error) => {
            return Err(network_failure(
                &error,
                "",
                system_unix_ms().saturating_sub(started),
            ))
        }
    };
    let latency = system_unix_ms().saturating_sub(started);
    if response
        .headers
        .get("cf-mitigated")
        .is_some_and(|value| value == "challenge")
    {
        return Err(check_result(
            MonitorStatus::Down,
            Some("challenge"),
            "Cloudflare challenged the Primal probe.",
            Some(latency),
            None,
        ));
    }
    if (300..400).contains(&response.status) {
        return Err(check_result(
            MonitorStatus::Down,
            Some("redirect"),
            "The Primal probe was redirected.",
            Some(latency),
            None,
        ));
    }
    if response.too_large {
        return Err(check_result(
            MonitorStatus::Down,
            Some("protocol"),
            "The Primal probe response was too large.",
            Some(latency),
            None,
        ));
    }
    if response.status != 200 {
        return Err(check_result(
            MonitorStatus::Down,
            Some("http"),
            format!("The Primal probe received HTTP {}.", response.status),
            Some(latency),
            None,
        ));
    }
    serde_json::from_slice(&response.body).map_err(|_| {
        check_result(
            MonitorStatus::Down,
            Some("protocol"),
            "The Primal probe returned invalid JSON.",
            Some(latency),
            None,
        )
    })
}

fn primal_failure(code: &str) -> CheckResult {
    let (class, summary) = if code == "primal_timeout" {
        ("timeout", "The Primal socket timed out.")
    } else if code.starts_with("primal_rejected:") {
        ("protocol", "Primal rejected the cache request.")
    } else if code.starts_with("primal_uncompressed:") {
        (
            "protocol",
            "Primal did not return compressed data for the cache request.",
        )
    } else if code == "primal_invalid_frame" {
        ("protocol", "Primal returned an invalid frame.")
    } else if code == "primal_closed" {
        ("network", "The Primal socket closed early.")
    } else {
        ("network", "The Primal socket could not be opened.")
    };
    check_result(MonitorStatus::Down, Some(class), summary, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Write;

    use crate::probes::{ProbeBudget, ProbeResponse};

    const NOTE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct ScriptedHttp {
        responses: RefCell<VecDeque<Result<ProbeResponse, String>>>,
        requests: RefCell<Vec<String>>,
        frames: RefCell<VecDeque<PrimalFrame>>,
        sent: RefCell<Vec<String>>,
        url: RefCell<Option<String>>,
    }

    impl HttpClient for ScriptedHttp {
        async fn send(&self, request: ProbeRequest) -> Result<ProbeResponse, String> {
            self.requests.borrow_mut().push(request.url);
            self.responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected HTTP request")
        }

        async fn primal_cache(
            &self,
            url: &str,
            note_id: &str,
            timeout: Duration,
        ) -> Result<(), String> {
            *self.url.borrow_mut() = Some(url.to_string());
            let mut io = QueueIo {
                frames: &self.frames,
                sent: &self.sent,
            };
            run_primal_socket(&mut io, note_id, timeout).await
        }
    }

    struct QueueIo<'a> {
        frames: &'a RefCell<VecDeque<PrimalFrame>>,
        sent: &'a RefCell<Vec<String>>,
    }

    impl PrimalIo for QueueIo<'_> {
        async fn send(&mut self, text: &str) -> Result<(), String> {
            self.sent.borrow_mut().push(text.to_string());
            Ok(())
        }
        async fn recv(&mut self, _: Duration) -> Result<PrimalFrame, String> {
            self.frames
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| "primal_closed".to_string())
        }
        async fn close(&mut self) {}
    }

    fn json_response(body: &str) -> Result<ProbeResponse, String> {
        Ok(ProbeResponse {
            status: 200,
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
            too_large: false,
        })
    }

    fn zlib(value: &Value) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(value.to_string().as_bytes()).unwrap();
        encoder.finish().unwrap()
    }

    fn text_frame(value: &Value) -> PrimalFrame {
        PrimalFrame::Text(value.to_string())
    }

    fn success_frames() -> VecDeque<PrimalFrame> {
        let settings = json!(["EVENTS", "availability-1", [{ "kind": 10000103 }]]);
        let note = json!(["EVENTS", "availability-2", [{ "kind": 1, "id": NOTE }]]);
        VecDeque::from([
            text_frame(&json!(["EOSE", "availability-0"])),
            PrimalFrame::Binary(zlib(&settings)),
            text_frame(&json!(["EOSE", "availability-1"])),
            PrimalFrame::Binary(zlib(&note)),
            text_frame(&json!(["EOSE", "availability-2"])),
        ])
    }

    fn http(
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
        frames: VecDeque<PrimalFrame>,
    ) -> ScriptedHttp {
        ScriptedHttp {
            responses: RefCell::new(responses.into_iter().collect()),
            requests: RefCell::default(),
            frames: RefCell::new(frames),
            sent: RefCell::default(),
            url: RefCell::default(),
        }
    }

    fn ready_url(key: &str) -> String {
        if key == "NOSTRMASH_API_READY_URL" {
            "https://api.example/ready".to_string()
        } else {
            String::new()
        }
    }

    async fn run(
        responses: impl IntoIterator<Item = Result<ProbeResponse, String>>,
        frames: VecDeque<PrimalFrame>,
        remaining_ms: i64,
    ) -> (CheckResult, ScriptedHttp) {
        let http = http(responses, frames);
        let result = probe_primal(
            &ready_url,
            false,
            ProbeBudget {
                default_timeout_ms: 5_000,
                cycle_remaining_ms: remaining_ms,
            },
            &http,
        )
        .await;
        (result, http)
    }

    #[tokio::test]
    async fn primal_probe_accepts_compressed_settings_and_the_stored_note() {
        let (result, http) = run(
            [
                json_response(r#"{"status":"ready"}"#),
                json_response(&format!(r#"{{"notes":[{{"event_id":"{NOTE}"}}]}}"#)),
            ],
            success_frames(),
            12_000,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Healthy);
        assert!(result.summary.contains("stored note"));
        assert!(!result.summary.contains(NOTE));
        assert_eq!(
            http.requests.borrow().as_slice(),
            [
                "https://api.example/ready",
                "https://api.example/api/v1/discovery/notes/trending?limit=1"
            ]
        );
        assert_eq!(
            http.url.borrow().as_deref(),
            Some("wss://api.example/primal/ws/v1")
        );
        let sent = http.sent.borrow();
        assert_eq!(sent.len(), 3);
        assert!(sent[0].contains("set_primal_protocol"));
        assert!(sent[1].contains("primal-ios"));
        assert!(sent[2].contains(NOTE));
    }

    #[tokio::test]
    async fn primal_probe_rejects_uncompressed_events() {
        let frames = VecDeque::from([
            text_frame(&json!(["EOSE", "availability-0"])),
            text_frame(&json!(["EVENTS", "availability-1", [{ "kind": 10000103 }]])),
            text_frame(&json!(["EOSE", "availability-1"])),
        ]);
        let (result, _) = run(
            [
                json_response(r#"{"status":"ready"}"#),
                json_response(&format!(r#"{{"notes":[{{"event_id":"{NOTE}"}}]}}"#)),
            ],
            frames,
            12_000,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(result.error_class.as_deref(), Some("protocol"));
        assert!(result.summary.contains("compressed"));
        assert!(!result.summary.contains(NOTE));
    }

    #[tokio::test]
    async fn primal_probe_reports_a_rejected_request_without_the_note() {
        let frames = VecDeque::from([text_frame(&json!(["NOTICE", "availability-0", "nope"]))]);
        let (result, _) = run(
            [
                json_response(r#"{"status":"ready"}"#),
                json_response(&format!(r#"{{"notes":[{{"event_id":"{NOTE}"}}]}}"#)),
            ],
            frames,
            12_000,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert!(result.summary.contains("rejected"));
        assert!(!result.summary.contains("nope"));
        assert!(!result.summary.contains(NOTE));
    }

    #[tokio::test]
    async fn primal_probe_stays_unknown_when_the_cycle_is_short() {
        let (result, http) = run([], VecDeque::new(), 1_000).await;
        assert_eq!(result.status, MonitorStatus::Unknown);
        assert_eq!(result.error_class.as_deref(), Some("budget"));
        assert!(http.requests.borrow().is_empty());
        assert!(http.url.borrow().is_none());
    }

    #[tokio::test]
    async fn primal_probe_requires_the_readiness_url() {
        let http = http([], VecDeque::new());
        let result = probe_primal(
            &|_| String::new(),
            false,
            ProbeBudget {
                default_timeout_ms: 5_000,
                cycle_remaining_ms: 12_000,
            },
            &http,
        )
        .await;
        assert_eq!(result.status, MonitorStatus::Misconfigured);
    }

    #[tokio::test]
    async fn a_challenge_on_readiness_is_down() {
        let challenged = Ok(ProbeResponse {
            status: 403,
            headers: [("cf-mitigated".to_string(), "challenge".to_string())].into(),
            body: Vec::new(),
            too_large: false,
        });
        let (result, http) = run([challenged], VecDeque::new(), 12_000).await;
        assert_eq!(result.status, MonitorStatus::Down);
        assert_eq!(result.error_class.as_deref(), Some("challenge"));
        assert!(http.url.borrow().is_none());
    }
}
