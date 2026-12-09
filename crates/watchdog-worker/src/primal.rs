//! Workers socket for the NostrMash Primal cache probe.

use std::time::Duration;

use futures_util::{future::Either, StreamExt};
use watchdog_engine::{PrimalExchange, PrimalFrame, PrimalProgress, PrimalSocket};
use worker::{Delay, WebSocket, WebsocketEvent};

pub struct WorkerPrimal;

impl PrimalSocket for WorkerPrimal {
    async fn converse(&self, url: &str, note_id: &str, timeout: Duration) -> Result<(), String> {
        let deadline = now_ms().saturating_add(timeout.as_millis() as i64);
        let parsed = worker::Url::parse(url).map_err(|_| "primal_connect_failed".to_string())?;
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
            Either::Left((Err(_), _)) => return Err("primal_connect_failed".to_string()),
            Either::Right((_, _)) => return Err("primal_timeout".to_string()),
        };
        socket
            .as_ref()
            .set_binary_type(worker::web_sys::BinaryType::Arraybuffer);
        // Register the listener before accept so an immediate frame is kept.
        let mut events = socket
            .events()
            .map_err(|_| "primal_connect_failed".to_string())?;
        socket
            .accept()
            .map_err(|_| "primal_connect_failed".to_string())?;
        let result = drive(&socket, &mut events, note_id, deadline).await;
        let _ = socket.close(Some(1000), Some("done"));
        result
    }
}

async fn drive(
    socket: &WebSocket,
    events: &mut worker::EventStream<'_>,
    note_id: &str,
    deadline: i64,
) -> Result<(), String> {
    let (mut exchange, first) = PrimalExchange::start(note_id);
    socket
        .send_with_str(&first)
        .map_err(|_| "primal_send_failed".to_string())?;
    loop {
        let remaining = deadline.saturating_sub(now_ms());
        if remaining <= 0 {
            return Err("primal_timeout".to_string());
        }
        let frame = recv(events, Duration::from_millis(remaining as u64)).await?;
        match exchange.on_frame(frame)? {
            PrimalProgress::Wait => {}
            PrimalProgress::Send(next) => {
                socket
                    .send_with_str(&next)
                    .map_err(|_| "primal_send_failed".to_string())?;
            }
            PrimalProgress::Done => return Ok(()),
        }
    }
}

async fn recv(
    events: &mut worker::EventStream<'_>,
    timeout: Duration,
) -> Result<PrimalFrame, String> {
    let next = events.next();
    futures_util::pin_mut!(next);
    let event = match futures_util::future::select(next, Delay::from(timeout)).await {
        Either::Left((Some(Ok(event)), _)) => event,
        Either::Left((Some(Err(_)), _)) | Either::Left((None, _)) => {
            return Err("primal_closed".to_string());
        }
        Either::Right((_, _)) => return Err("primal_timeout".to_string()),
    };
    match event {
        WebsocketEvent::Close(close) => Ok(PrimalFrame::Closed(close.code())),
        WebsocketEvent::Message(message) => {
            if let Some(text) = message.text() {
                return Ok(PrimalFrame::Text(text));
            }
            if let Some(bytes) = message.bytes() {
                return Ok(PrimalFrame::Binary(bytes));
            }
            Err("primal_invalid_frame".to_string())
        }
    }
}

fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}
