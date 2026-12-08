//! Native socket for the NostrMash Primal cache probe.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{client_async_tls_with_config, tungstenite::Message};
use url::Url;
use watchdog_engine::{run_primal_socket, PrimalFrame, PrimalIo, PrimalSocket};

const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

pub struct NativePrimal;

impl PrimalSocket for NativePrimal {
    async fn converse(&self, url: &str, note_id: &str, budget: Duration) -> Result<(), String> {
        let deadline = Instant::now() + budget;
        let mut socket = connect(url, deadline).await?;
        let mut io = NativeSocket {
            socket: &mut socket,
        };
        run_primal_socket(
            &mut io,
            note_id,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
    }
}

struct NativeSocket<'a> {
    socket:
        &'a mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
}

impl PrimalIo for NativeSocket<'_> {
    async fn send(&mut self, text: &str) -> Result<(), String> {
        self.socket
            .send(Message::Text(text.to_string().into()))
            .await
            .map_err(|_| "primal_send_failed".to_string())
    }

    async fn recv(&mut self, budget: Duration) -> Result<PrimalFrame, String> {
        let deadline = Instant::now() + budget;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("primal_timeout".to_string());
            }
            let message = timeout(remaining, self.socket.next())
                .await
                .map_err(|_| "primal_timeout".to_string())?
                .ok_or_else(|| "primal_closed".to_string())?
                .map_err(|_| "primal_closed".to_string())?;
            match message {
                Message::Text(text) => return Ok(PrimalFrame::Text(text.to_string())),
                Message::Binary(bytes) => return Ok(PrimalFrame::Binary(bytes.to_vec())),
                Message::Close(_) => return Ok(PrimalFrame::Closed(1000)),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Frame(_) => return Err("primal_invalid_frame".to_string()),
            }
        }
    }

    async fn close(&mut self) {
        let _ = self.socket.close(None).await;
    }
}

async fn connect(
    url: &str,
    deadline: Instant,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>, String>
{
    let parsed = Url::parse(url).map_err(|_| "primal_connect_failed".to_string())?;
    if parsed.scheme() != "wss" {
        return Err("primal_connect_failed".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "primal_connect_failed".to_string())?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let address = timeout_until(
        deadline,
        crate::net::resolve_pinned(&host, port, false, remaining),
    )
    .await??;
    let stream = timeout_until(deadline, TcpStream::connect(address))
        .await?
        .map_err(|_| "primal_connect_failed".to_string())?;
    let config = WebSocketConfig::default()
        .max_frame_size(Some(MAX_FRAME_BYTES))
        .max_message_size(Some(MAX_FRAME_BYTES));
    let (socket, _) = timeout_until(
        deadline,
        client_async_tls_with_config(url, stream, Some(config), None),
    )
    .await?
    .map_err(|_| "primal_connect_failed".to_string())?;
    Ok(socket)
}

async fn timeout_until<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("primal_timeout".to_string());
    }
    timeout(remaining, future)
        .await
        .map_err(|_| "primal_timeout".to_string())
}
