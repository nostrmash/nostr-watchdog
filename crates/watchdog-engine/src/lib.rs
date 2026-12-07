//! Shared monitoring loop. Platform crates supply HTTP and notification I/O.

mod cycle;
mod delivery;
mod history_api;
mod http_api;
mod maintenance_api;
mod metrics;
mod net_probes;
mod nip17;
mod probes;
mod ui;
mod updates;
mod webhook;

pub use cycle::{run_check_cycle, Engine};
pub use delivery::{
    dispatch_due, dispatch_transport, settle_due, DeliveryOutcome, Dispatch, DispatchKind, Notifier,
};
pub use http_api::{
    handle, monitor_diagnostics, ApiError, ApiRequest, ApiResponse, MarmotControl,
    UnconnectedMarmot, JSON_CONTENT_TYPE,
};
pub use nip17::{deliver_nip17, InboxFrames, RelayIo};
pub use probes::{ConnectRequest, HttpClient, ProbeRequest, ProbeResponse, UNSUPPORTED};
pub use ui::{page, Page, PublicStatusCache, DAILY_DAYS, HTML_CONTENT_TYPE, PUBLIC_STATUS_TTL_MS};
pub use updates::run_update_cycle;
pub use watchdog_core::webhook::WebhookRequest;
