//! Shared monitoring loop. Platform crates supply HTTP and notification I/O.

mod cycle;
mod http_api;
mod nip17;
mod probes;
mod updates;

pub use cycle::{
    dispatch_due, dispatch_transport, run_check_cycle, DeliveryOutcome, Dispatch, DispatchKind,
    Engine, Notifier,
};
pub use http_api::{
    handle, monitor_diagnostics, ApiError, ApiRequest, ApiResponse, MarmotControl,
    UnconnectedMarmot,
};
pub use nip17::{deliver_nip17, InboxFrames, RelayIo};
pub use probes::{HttpClient, ProbeRequest, ProbeResponse};
pub use updates::run_update_cycle;
