//! Shared monitoring loop. Platform crates supply HTTP and notification I/O.

mod cycle;
mod delivery;
mod email;
mod history_api;
mod http_api;
mod locations;
mod maintenance_api;
mod metrics;
mod net_probes;
mod nip17;
mod primal;
mod probes;
mod ui;
mod updates;
mod webhook;

pub use cycle::{run_check_cycle, run_check_cycle_fenced, run_check_cycle_with, Engine};
pub use delivery::{
    dispatch_due, dispatch_transport, settle_due, DeliveryOutcome, Dispatch, DispatchKind, Notifier,
};
pub use http_api::{
    handle, monitor_diagnostics, ApiError, ApiRequest, ApiResponse, MarmotControl,
    UnconnectedMarmot, JSON_CONTENT_TYPE,
};
pub use locations::{
    answered_status, location_answer, peer_probe, probe_once, NoLocations, PeerLocations,
    ProbeLocations, LOCATION_TIMEOUT_MS,
};
pub use nip17::{deliver_nip17, InboxFrames, RelayIo};
pub use primal::{
    run_primal_socket, PrimalExchange, PrimalFrame, PrimalIo, PrimalProgress, PrimalSocket,
};
pub use probes::{
    ConnectRequest, HttpClient, ProbeRequest, ProbeResponse, RelaySubscription, UNSUPPORTED,
};
pub use ui::{page, Page, PublicStatusCache, DAILY_DAYS, HTML_CONTENT_TYPE, PUBLIC_STATUS_TTL_MS};
pub use updates::run_update_cycle;
pub use watchdog_core::webhook::WebhookRequest;
