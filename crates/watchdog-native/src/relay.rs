//! Native relay sockets. Frame size is enforced by the WebSocket library
//! before the message is allocated, and every phase shares one deadline.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{
    client_async_tls_with_config, tungstenite::Message, MaybeTlsStream, WebSocketStream,
};
use url::Url;
use watchdog_core::protocol::{note_relay_frame, subscription_request, RelayProgress};
use watchdog_core::url_policy::workers_websocket_url;
use watchdog_engine::{InboxFrames, RelayIo, RelaySubscription};
use watchdog_notify::{
    auth_event_id, auth_frame, parse_relay_frame, AuthPolicy, AuthSession, RelayControl,
    SessionStep,
};

const MAX_FRAME_BYTES: usize = 65_536;
const MAX_SESSION_BYTES: usize = 262_144;
const MAX_EVENTS: usize = 32;

pub struct NativeRelay;

impl RelayIo for NativeRelay {
    async fn query_inbox(
        &self,
        relay: &str,
        author: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> Result<InboxFrames, String> {
        query_inbox(relay, author, signer, timeout_ms).await
    }

    async fn publish(
        &self,
        relay: &str,
        event_json: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> Result<bool, String> {
        publish(relay, event_json, signer, timeout_ms).await
    }
}

pub async fn query_inbox(
    relay: &str,
    author: &str,
    signer: Option<&str>,
    timeout_ms: i64,
) -> Result<InboxFrames, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
    let socket = connect(relay, false, deadline).await?;
    // Discovery never signs, even when the caller has a key.
    let _ = signer;
    query_inbox_on(socket, author, deadline).await
}

/// The inbox query on an open socket.
async fn query_inbox_on<S>(
    mut socket: WebSocketStream<S>,
    author: &str,
    deadline: Instant,
) -> Result<InboxFrames, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sub = uuid_like();
    let request =
        serde_json::json!(["REQ", sub, {"kinds": [10050], "authors": [author], "limit": 5}])
            .to_string();
    send_text(&mut socket, &request, deadline).await?;
    let mut events = Vec::new();
    let mut eose = false;
    let mut total = 0usize;
    let mut session = AuthSession::new(AuthPolicy::Discovery);
    let read = async {
        while let Some(message) = socket.next().await {
            if Instant::now() >= deadline {
                return Err("relay_timeout".to_string());
            }
            let message = message.map_err(|_| "relay_malformed".to_string())?;
            if matches!(message, Message::Close(_)) {
                return Err("relay_closed".to_string());
            }
            let Message::Text(text) = message else {
                continue;
            };
            total = total.saturating_add(text.len());
            if total > MAX_SESSION_BYTES {
                return Err("relay_response_too_large".to_string());
            }
            let control = parse_relay_frame(&text);
            match &control {
                RelayControl::Event {
                    subscription,
                    event_json,
                } if subscription == &sub => {
                    if events.len() >= MAX_EVENTS {
                        return Err("relay_event_limit".to_string());
                    }
                    events.push(event_json.clone());
                }
                RelayControl::Eose { subscription } if subscription == &sub => {
                    eose = true;
                    break;
                }
                _ => match session.on_frame(&control, &sub) {
                    SessionStep::Failed(error) => return Err(error.to_string()),
                    SessionStep::Sign { .. } => return Err("relay_auth_required".to_string()),
                    _ => {}
                },
            }
        }
        Ok(())
    };
    let read = timeout_until(deadline, read).await;
    let _ = send_text(&mut socket, &format!("[\"CLOSE\",\"{sub}\"]"), deadline).await;
    let _ = timeout_until(deadline, socket.close(None)).await;
    read??;
    Ok(InboxFrames { events, eose })
}

pub async fn publish(
    relay: &str,
    event_json: &str,
    signer: Option<&str>,
    timeout_ms: i64,
) -> Result<bool, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
    let socket = connect(relay, false, deadline).await?;
    publish_on(socket, relay, event_json, signer, deadline).await
}

/// Reads one public subscription. The socket is not authenticated and no event is published.
pub async fn read_relay_subscription(
    relay: &str,
    allow_private: bool,
    timeout_ms: i64,
) -> Result<RelaySubscription, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
    let socket = connect(relay, allow_private, deadline).await?;
    subscription_on(socket, deadline).await
}

async fn subscription_on<S>(
    mut socket: WebSocketStream<S>,
    deadline: Instant,
) -> Result<RelaySubscription, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sub = uuid_like();
    let request = subscription_request(&sub);
    let started = Instant::now();
    send_text(&mut socket, &request, deadline).await?;
    let mut progress = RelayProgress::default();
    let mut total = 0usize;
    let read = async {
        while let Some(message) = socket.next().await {
            if Instant::now() >= deadline {
                break;
            }
            let message = message.map_err(|_| "relay_malformed".to_string())?;
            if matches!(message, Message::Close(_)) {
                break;
            }
            let Message::Text(text) = message else {
                continue;
            };
            total = total.saturating_add(text.len());
            if total > MAX_SESSION_BYTES {
                return Err("relay_response_too_large".to_string());
            }
            if note_relay_frame(&mut progress, &sub, &text) {
                break;
            }
        }
        Ok(())
    };
    let read = timeout_until(deadline, read).await;
    let latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let _ = send_text(&mut socket, &format!("[\"CLOSE\",\"{sub}\"]"), deadline).await;
    let _ = timeout_until(deadline, socket.close(None)).await;
    if let Ok(Err(error)) = read {
        return Err(error);
    }
    Ok(RelaySubscription {
        progress,
        latency_ms,
    })
}

/// The publication on an open socket. `relay` is the URL an AUTH event names.
async fn publish_on<S>(
    mut socket: WebSocketStream<S>,
    relay: &str,
    event_json: &str,
    signer: Option<&str>,
    deadline: Instant,
) -> Result<bool, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let event: Value =
        serde_json::from_str(event_json).map_err(|_| "envelope_invalid".to_string())?;
    let id = event
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let frame = serde_json::json!(["EVENT", event]).to_string();
    if frame.len() > MAX_FRAME_BYTES {
        return Err("relay_frame_too_large".to_string());
    }
    send_text(&mut socket, &frame, deadline).await?;
    let mut accepted = false;
    let mut total = 0usize;
    let mut session = AuthSession::new(AuthPolicy::Publication);
    let read = async {
        while let Some(message) = socket.next().await {
            if Instant::now() >= deadline {
                return Err("relay_timeout".to_string());
            }
            let message = message.map_err(|_| "relay_malformed".to_string())?;
            if matches!(message, Message::Close(_)) {
                return Err("relay_closed".to_string());
            }
            let Message::Text(text) = message else {
                continue;
            };
            total = total.saturating_add(text.len());
            if total > MAX_SESSION_BYTES {
                return Err("relay_response_too_large".to_string());
            }
            let control = parse_relay_frame(&text);
            match session.on_frame(&control, &id) {
                SessionStep::Sign { challenge } => {
                    let Some(nsec) = signer else {
                        return Err("relay_auth_required".to_string());
                    };
                    let auth = auth_frame(nsec, &challenge, relay)
                        .map_err(|_| "relay_auth_required".to_string())?;
                    if let Some(auth_id) = auth_event_id(&auth) {
                        session.note_auth_sent(&auth_id);
                    }
                    send_text(&mut socket, &auth, deadline).await?;
                }
                SessionStep::ResendOriginal => {
                    send_text(&mut socket, &frame, deadline).await?;
                }
                SessionStep::Accepted => {
                    accepted = true;
                    break;
                }
                SessionStep::Rejected => {
                    accepted = false;
                    break;
                }
                SessionStep::Failed(error) => return Err(error.to_string()),
                SessionStep::Continue => {}
            }
        }
        Ok(())
    };
    let read = timeout_until(deadline, read).await;
    let _ = timeout_until(deadline, socket.close(None)).await;
    read??;
    Ok(accepted)
}

async fn send_text<S>(
    socket: &mut WebSocketStream<S>,
    text: &str,
    deadline: Instant,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout_until(
        deadline,
        socket.send(Message::Text(text.to_string().into())),
    )
    .await?
    .map_err(|_| "relay_closed".to_string())
}

/// Opens a TLS socket to a relay that passes the outbound policy.
async fn connect(
    relay: &str,
    allow_private: bool,
    deadline: Instant,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, String> {
    let https = workers_websocket_url(relay).map_err(|error| error.message.to_string())?;
    let url = https.replacen("https://", "wss://", 1);
    let parsed = Url::parse(&url).map_err(|_| "relay_url_invalid".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "relay_url_invalid".to_string())?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let address = timeout_until(
        deadline,
        crate::net::resolve_pinned(&host, port, allow_private, remaining),
    )
    .await??;
    let stream = timeout_until(deadline, TcpStream::connect(address))
        .await?
        .map_err(|_| "relay_connect_failed".to_string())?;
    let (socket, _) = timeout_until(
        deadline,
        client_async_tls_with_config(&url, stream, Some(socket_config()), None),
    )
    .await?
    .map_err(|_| "relay_connect_failed".to_string())?;
    Ok(socket)
}

/// The library refuses a frame above the limit before allocating it.
fn socket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_frame_size(Some(MAX_FRAME_BYTES))
        .max_message_size(Some(MAX_FRAME_BYTES))
}

async fn timeout_until<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("relay_timeout".to_string());
    }
    timeout(remaining, future)
        .await
        .map_err(|_| "relay_timeout".to_string())
}

fn uuid_like() -> String {
    format!(
        "{:032x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    )
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_tungstenite::{accept_async, client_async_with_config};

    use super::*;

    type Socket = WebSocketStream<TcpStream>;

    const AUTHOR: &str = "aa";
    const EVENT_ID: &str = "e1";
    /// The secret key 1, which is valid on secp256k1.
    const SIGNER: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    /// Connects a client socket to an in-process relay that runs `script`.
    async fn relay<F, Fut>(script: F) -> (Socket, JoinHandle<()>)
    where
        F: FnOnce(Socket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            script(accept_async(stream).await.unwrap()).await;
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let (client, _) =
            client_async_with_config(format!("ws://{address}"), stream, Some(socket_config()))
                .await
                .unwrap();
        (client, server)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    async fn read(socket: &mut Socket) -> Value {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Text(text) => return serde_json::from_str(&text).unwrap(),
                Message::Close(_) => panic!("client closed before the expected frame"),
                _ => {}
            }
        }
    }

    async fn write(socket: &mut Socket, frame: Value) {
        socket
            .send(Message::Text(frame.to_string().into()))
            .await
            .unwrap();
    }

    /// Reads the REQ and returns its subscription id.
    async fn subscription(socket: &mut Socket) -> String {
        let request = read(socket).await;
        assert_eq!(request[0], "REQ");
        assert_eq!(
            request[2],
            json!({"kinds": [10050], "authors": [AUTHOR], "limit": 5})
        );
        request[1].as_str().unwrap().to_string()
    }

    fn event() -> String {
        json!({"id": EVENT_ID, "kind": 1059, "content": "sealed"}).to_string()
    }

    #[tokio::test]
    async fn an_inbox_query_collects_its_own_events_until_eose_and_closes_the_subscription() {
        let (client, server) = relay(|mut socket| async move {
            let sub = subscription(&mut socket).await;
            write(&mut socket, json!(["EVENT", sub, {"id": "one"}])).await;
            write(&mut socket, json!(["EVENT", "another", {"id": "stray"}])).await;
            write(&mut socket, json!(["NOTICE", "slow down"])).await;
            write(&mut socket, json!(["AUTH", "challenge"])).await;
            write(&mut socket, json!(["EVENT", sub, {"id": "two"}])).await;
            write(&mut socket, json!(["EOSE", sub])).await;
            assert_eq!(read(&mut socket).await, json!(["CLOSE", sub]));
        })
        .await;
        let frames = query_inbox_on(client, AUTHOR, soon()).await.unwrap();
        server.await.unwrap();
        assert!(frames.eose);
        let ids: Vec<Value> = frames
            .events
            .iter()
            .map(|event| serde_json::from_str::<Value>(event).unwrap()["id"].clone())
            .collect();
        assert_eq!(ids, vec![json!("one"), json!("two")]);
    }

    #[tokio::test]
    async fn an_inbox_query_never_signs_for_a_relay_that_demands_authentication() {
        let (client, server) = relay(|mut socket| async move {
            let sub = subscription(&mut socket).await;
            write(&mut socket, json!(["AUTH", "challenge"])).await;
            write(
                &mut socket,
                json!(["CLOSED", sub, "auth-required: sign in"]),
            )
            .await;
            // The client must not answer the challenge.
            assert_eq!(read(&mut socket).await[0], "CLOSE");
        })
        .await;
        assert_eq!(
            query_inbox_on(client, AUTHOR, soon()).await.unwrap_err(),
            "relay_auth_required"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn an_inbox_query_stops_at_the_event_limit() {
        let (client, server) = relay(|mut socket| async move {
            let sub = subscription(&mut socket).await;
            for index in 0..=MAX_EVENTS {
                write(&mut socket, json!(["EVENT", sub, {"id": index}])).await;
            }
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        assert_eq!(
            query_inbox_on(client, AUTHOR, soon()).await.unwrap_err(),
            "relay_event_limit"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_session_is_bounded_in_total_bytes_and_in_frame_size() {
        let (client, server) = relay(|mut socket| async move {
            let _ = subscription(&mut socket).await;
            let filler = "x".repeat(60_000);
            for _ in 0..5 {
                write(&mut socket, json!(["NOTICE", filler])).await;
            }
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        assert_eq!(
            query_inbox_on(client, AUTHOR, soon()).await.unwrap_err(),
            "relay_response_too_large"
        );
        server.await.unwrap();

        let (client, server) = relay(|mut socket| async move {
            let _ = subscription(&mut socket).await;
            let oversized = "x".repeat(MAX_FRAME_BYTES + 1);
            let _ = socket
                .send(Message::Text(
                    json!(["NOTICE", oversized]).to_string().into(),
                ))
                .await;
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        assert_eq!(
            query_inbox_on(client, AUTHOR, soon()).await.unwrap_err(),
            "relay_malformed"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_silent_or_closing_relay_ends_the_query_with_a_reason() {
        let (client, server) = relay(|mut socket| async move {
            let _ = subscription(&mut socket).await;
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        let started = Instant::now();
        let deadline = started + Duration::from_millis(200);
        assert_eq!(
            query_inbox_on(client, AUTHOR, deadline).await.unwrap_err(),
            "relay_timeout"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        server.abort();

        let (client, server) = relay(|mut socket| async move {
            let _ = subscription(&mut socket).await;
            let _ = socket.close(None).await;
        })
        .await;
        assert_eq!(
            query_inbox_on(client, AUTHOR, soon()).await.unwrap_err(),
            "relay_closed"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_publication_reports_the_relay_s_answer_for_its_own_event() {
        for (accepted, message) in [(true, ""), (false, "blocked: not on the allowlist")] {
            let (client, server) = relay(move |mut socket| async move {
                let frame = read(&mut socket).await;
                assert_eq!(frame[0], "EVENT");
                assert_eq!(frame[1]["id"], EVENT_ID);
                write(&mut socket, json!(["OK", "someone-else", !accepted, ""])).await;
                write(&mut socket, json!(["OK", EVENT_ID, accepted, message])).await;
                while let Some(Ok(_)) = socket.next().await {}
            })
            .await;
            let result = publish_on(client, "wss://relay.example", &event(), None, soon()).await;
            assert_eq!(result, Ok(accepted));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_publication_signs_a_challenge_and_resends_the_event_once() {
        let (client, server) = relay(|mut socket| async move {
            assert_eq!(read(&mut socket).await[0], "EVENT");
            write(&mut socket, json!(["AUTH", "challenge-1"])).await;
            let auth = read(&mut socket).await;
            assert_eq!(auth[0], "AUTH");
            assert_eq!(auth[1]["kind"], 22242);
            let tags = auth[1]["tags"].to_string();
            assert!(tags.contains("challenge-1") && tags.contains("relay.example"));
            write(&mut socket, json!(["OK", auth[1]["id"], true, ""])).await;
            let resent = read(&mut socket).await;
            assert_eq!(resent[0], "EVENT");
            assert_eq!(resent[1]["id"], EVENT_ID);
            write(&mut socket, json!(["OK", EVENT_ID, true, ""])).await;
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        let result = publish_on(
            client,
            "wss://relay.example",
            &event(),
            Some(SIGNER),
            soon(),
        )
        .await;
        assert_eq!(result, Ok(true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_publication_without_a_signer_fails_when_the_relay_requires_authentication() {
        for frame in [
            json!(["AUTH", "challenge-1"]),
            json!(["OK", EVENT_ID, false, "auth-required: sign in"]),
        ] {
            let (client, server) = relay(move |mut socket| async move {
                assert_eq!(read(&mut socket).await[0], "EVENT");
                write(&mut socket, frame).await;
                while let Some(Ok(_)) = socket.next().await {}
            })
            .await;
            let result = publish_on(client, "wss://relay.example", &event(), None, soon()).await;
            assert_eq!(result.unwrap_err(), "relay_auth_required");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_invalid_or_oversized_event_is_refused_before_it_is_sent() {
        for (event, error) in [
            ("not json".to_string(), "envelope_invalid"),
            (
                json!({"id": EVENT_ID, "content": "x".repeat(MAX_FRAME_BYTES)}).to_string(),
                "relay_frame_too_large",
            ),
        ] {
            let (client, server) = relay(|mut socket| async move {
                // Nothing but the close handshake may arrive.
                while let Some(Ok(message)) = socket.next().await {
                    assert!(!message.is_text(), "the client sent a frame");
                }
            })
            .await;
            let result = publish_on(client, "wss://relay.example", &event, None, soon()).await;
            assert_eq!(result.unwrap_err(), error);
            drop(server);
        }
    }

    #[tokio::test]
    async fn only_public_tls_relays_are_dialled() {
        for relay in [
            "ws://relay.example",
            "https://relay.example",
            "wss://127.0.0.1:9",
            "wss://localhost:9",
            "not a url",
        ] {
            assert!(
                publish(relay, &event(), None, 500).await.is_err(),
                "{relay}"
            );
            assert!(
                query_inbox(relay, AUTHOR, None, 500).await.is_err(),
                "{relay}"
            );
            assert!(
                read_relay_subscription(relay, false, 500).await.is_err(),
                "{relay}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_only_subscription_reaches_eose_without_publishing_or_signing() {
        let (client, server) = relay(|mut socket| async move {
            let request = read(&mut socket).await;
            assert_eq!(request[0], "REQ");
            assert_eq!(request[2]["limit"], 1);
            let sub = request[1].as_str().unwrap().to_string();
            write(&mut socket, json!(["AUTH", "challenge"])).await;
            write(
                &mut socket,
                json!(["EVENT", sub, {"id": "one", "kind": 1, "content": ""}]),
            )
            .await;
            write(&mut socket, json!(["EOSE", sub])).await;
            assert_eq!(read(&mut socket).await[0], "CLOSE");
        })
        .await;
        let result = subscription_on(client, soon()).await.unwrap();
        server.await.unwrap();
        assert!(result.progress.eose);
        assert!(result.progress.auth_challenged);
        assert!(!result.progress.malformed);
    }
}
