//! One bounded WebSocket exchange with a Nostr relay.

use std::time::Duration;

use futures_util::{future::Either, StreamExt};
use serde_json::Value;
use watchdog_engine::{InboxFrames, RelayIo};
use watchdog_notify::{
    auth_event_id, auth_frame, parse_relay_frame, AuthPolicy, AuthSession, RelayControl,
    SessionStep,
};
use worker::{Delay, WebSocket};

use super::now_ms;

pub(super) struct WorkerRelay;

impl RelayIo for WorkerRelay {
    async fn query_inbox(
        &self,
        relay: &str,
        author: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> std::result::Result<InboxFrames, String> {
        let sub = format!("{:032x}", now_ms() as u64);
        let request =
            serde_json::json!(["REQ", sub, {"kinds": [10050], "authors": [author], "limit": 5}])
                .to_string();
        let frames =
            relay_exchange(relay, &request, signer, timeout_ms, Exchange::Query { sub }).await?;
        match frames {
            ExchangeResult::Inbox(frames) => Ok(frames),
            ExchangeResult::Published(_) => Err("relay_malformed".to_string()),
        }
    }

    async fn publish(
        &self,
        relay: &str,
        event_json: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> std::result::Result<bool, String> {
        let event: Value =
            serde_json::from_str(event_json).map_err(|_| "envelope_invalid".to_string())?;
        let id = event
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let frame = serde_json::json!(["EVENT", event]).to_string();
        if frame.len() > 65_536 {
            return Err("relay_frame_too_large".to_string());
        }
        let frames = relay_exchange(
            relay,
            &frame,
            signer,
            timeout_ms,
            Exchange::Publish { event_id: id },
        )
        .await?;
        match frames {
            ExchangeResult::Published(accepted) => Ok(accepted),
            ExchangeResult::Inbox(_) => Err("relay_malformed".to_string()),
        }
    }
}

pub(super) enum Exchange {
    Query { sub: String },
    Publish { event_id: String },
}

pub(super) enum ExchangeResult {
    Inbox(InboxFrames),
    Published(bool),
}

pub(super) async fn relay_exchange(
    relay: &str,
    frame: &str,
    signer: Option<&str>,
    timeout_ms: i64,
    goal: Exchange,
) -> std::result::Result<ExchangeResult, String> {
    let url = watchdog_core::url_policy::workers_websocket_url(relay)
        .map_err(|error| error.message.to_string())?;
    let url = url.replacen("https://", "wss://", 1);
    let parsed = url.parse().map_err(|_| "relay_url_invalid".to_string())?;
    let deadline = now_ms() + timeout_ms.max(1);
    let connect = WebSocket::connect(parsed);
    futures_util::pin_mut!(connect);
    let socket = match futures_util::future::select(
        connect,
        Delay::from(Duration::from_millis(
            deadline.saturating_sub(now_ms()).max(1) as u64,
        )),
    )
    .await
    {
        Either::Left((Ok(socket), _)) => socket,
        Either::Left((Err(_), _)) => return Err("relay_connect_failed".to_string()),
        Either::Right((_, _)) => return Err("relay_timeout".to_string()),
    };
    // Register the listener before accept so an immediate AUTH or OK is kept.
    let mut events = socket.events().map_err(|_| "relay_closed".to_string())?;
    socket
        .accept()
        .map_err(|_| "relay_connect_failed".to_string())?;
    socket
        .send_with_str(frame)
        .map_err(|_| "relay_closed".to_string())?;
    let mut seen = Vec::new();
    let mut eose = false;
    let mut accepted = false;
    let mut total = 0usize;
    let policy = match &goal {
        Exchange::Query { .. } => AuthPolicy::Discovery,
        Exchange::Publish { .. } => AuthPolicy::Publication,
    };
    let original_id = match &goal {
        Exchange::Query { sub } => sub.clone(),
        Exchange::Publish { event_id } => event_id.clone(),
    };
    let mut session = AuthSession::new(policy);
    loop {
        let remaining = deadline.saturating_sub(now_ms());
        if remaining == 0 {
            let _ = socket.close(Some(1000), Some("timeout"));
            return Err("relay_timeout".to_string());
        }
        let next = events.next();
        futures_util::pin_mut!(next);
        let event = match futures_util::future::select(
            next,
            Delay::from(Duration::from_millis(remaining as u64)),
        )
        .await
        {
            Either::Left((Some(Ok(event)), _)) => event,
            Either::Left((Some(Err(_)), _)) => {
                let _ = socket.close(Some(1000), Some("error"));
                return Err("relay_closed".to_string());
            }
            Either::Left((None, _)) => break,
            Either::Right((_, _)) => {
                let _ = socket.close(Some(1000), Some("timeout"));
                return Err("relay_timeout".to_string());
            }
        };
        let message = match event {
            worker::WebsocketEvent::Close(_) => {
                let _ = socket.close(Some(1000), Some("closed"));
                return Err("relay_closed".to_string());
            }
            worker::WebsocketEvent::Message(message) => message,
        };
        let Some(text) = message.text() else {
            continue;
        };
        if text.len() > 65_536 {
            let _ = socket.close(Some(1009), Some("frame"));
            return Err("relay_frame_too_large".to_string());
        }
        total = total.saturating_add(text.len());
        if total > 262_144 {
            let _ = socket.close(Some(1009), Some("size"));
            return Err("relay_response_too_large".to_string());
        }
        let control = parse_relay_frame(&text);
        if let RelayControl::Event {
            subscription,
            event_json,
        } = &control
        {
            if let Exchange::Query { sub } = &goal {
                if subscription == sub {
                    if seen.len() >= 32 {
                        let _ = socket.close(Some(1009), Some("events"));
                        return Err("relay_event_limit".to_string());
                    }
                    seen.push(event_json.clone());
                    continue;
                }
            }
        }
        if let RelayControl::Eose { subscription } = &control {
            if let Exchange::Query { sub } = &goal {
                if subscription == sub {
                    eose = true;
                    break;
                }
            }
        }
        match session.on_frame(&control, &original_id) {
            SessionStep::Sign { challenge } => {
                if !matches!(policy, AuthPolicy::Publication) {
                    let _ = socket.close(Some(1008), Some("auth"));
                    return Err("relay_auth_required".to_string());
                }
                let Some(nsec) = signer else {
                    let _ = socket.close(Some(1008), Some("auth"));
                    return Err("relay_auth_required".to_string());
                };
                let auth = auth_frame(nsec, &challenge, relay)
                    .map_err(|_| "relay_auth_required".to_string())?;
                if let Some(auth_id) = auth_event_id(&auth) {
                    session.note_auth_sent(&auth_id);
                }
                socket
                    .send_with_str(&auth)
                    .map_err(|_| "relay_closed".to_string())?;
            }
            SessionStep::ResendOriginal => {
                socket
                    .send_with_str(frame)
                    .map_err(|_| "relay_closed".to_string())?;
            }
            SessionStep::Accepted => {
                accepted = true;
                break;
            }
            SessionStep::Rejected => {
                accepted = false;
                break;
            }
            SessionStep::Failed(error) => {
                let _ = socket.close(Some(1008), Some("auth"));
                return Err(error.to_string());
            }
            SessionStep::Continue => {}
        }
    }
    let _ = socket.close(Some(1000), Some("done"));
    Ok(match goal {
        Exchange::Query { .. } => ExchangeResult::Inbox(InboxFrames { events: seen, eose }),
        Exchange::Publish { .. } => ExchangeResult::Published(accepted),
    })
}

/// One read-only REQ. An AUTH challenge is recorded and is not signed.
pub(super) async fn read_subscription(
    relay: &str,
    timeout_ms: i64,
) -> std::result::Result<watchdog_engine::RelaySubscription, String> {
    use watchdog_core::protocol::{note_relay_frame, subscription_request, RelayProgress};

    let url = watchdog_core::url_policy::workers_websocket_url(relay)
        .map_err(|error| error.message.to_string())?;
    let url = url.replacen("https://", "wss://", 1);
    let parsed = url.parse().map_err(|_| "relay_url_invalid".to_string())?;
    let deadline = now_ms() + timeout_ms.max(1);
    let connect = WebSocket::connect(parsed);
    futures_util::pin_mut!(connect);
    let socket = match futures_util::future::select(
        connect,
        Delay::from(Duration::from_millis(
            deadline.saturating_sub(now_ms()).max(1) as u64,
        )),
    )
    .await
    {
        Either::Left((Ok(socket), _)) => socket,
        Either::Left((Err(_), _)) => return Err("relay_connect_failed".to_string()),
        Either::Right((_, _)) => return Err("relay_timeout".to_string()),
    };
    let mut events = socket.events().map_err(|_| "relay_closed".to_string())?;
    socket
        .accept()
        .map_err(|_| "relay_connect_failed".to_string())?;
    let sub = format!("{:032x}", now_ms() as u64);
    socket
        .send_with_str(subscription_request(&sub))
        .map_err(|_| "relay_closed".to_string())?;
    let started = now_ms();
    let mut progress = RelayProgress::default();
    let mut total = 0usize;
    loop {
        let remaining = deadline.saturating_sub(now_ms());
        if remaining == 0 {
            break;
        }
        let next = events.next();
        futures_util::pin_mut!(next);
        let event = match futures_util::future::select(
            next,
            Delay::from(Duration::from_millis(remaining as u64)),
        )
        .await
        {
            Either::Left((Some(Ok(event)), _)) => event,
            Either::Left((Some(Err(_)), _)) | Either::Left((None, _)) => break,
            Either::Right((_, _)) => break,
        };
        let text = match event {
            worker::WebsocketEvent::Close(_) => break,
            worker::WebsocketEvent::Message(message) => {
                let Some(text) = message.text() else {
                    continue;
                };
                text
            }
        };
        if text.len() > 65_536 {
            progress.malformed = true;
            break;
        }
        total = total.saturating_add(text.len());
        if total > 262_144 {
            let _ = socket.close(Some(1009), Some("size"));
            return Err("relay_response_too_large".to_string());
        }
        if note_relay_frame(&mut progress, &sub, &text) {
            break;
        }
    }
    let latency_ms = now_ms().saturating_sub(started);
    let _ = socket.send_with_str(format!("[\"CLOSE\",\"{sub}\"]"));
    let _ = socket.close(Some(1000), Some("done"));
    Ok(watchdog_engine::RelaySubscription {
        progress,
        latency_ms,
    })
}
