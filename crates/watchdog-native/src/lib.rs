//! Native Watchdog. No Cloudflare account is required.

use std::collections::HashMap;

use watchdog_store::SqliteStore;

pub mod config;
pub mod http_client;
pub mod loops;
pub mod marmot;
pub mod net;
pub mod notifier;
pub mod operator;
mod primal;
pub mod relay;
pub mod routes;
pub mod tls;

use http_client::ReqwestClient;

pub struct AppState {
    pub store: SqliteStore,
    pub vars: HashMap<String, String>,
    pub http: ReqwestClient,
    /// The last public status answer. See `routes::public_status`.
    pub public_status: watchdog_engine::PublicStatusCache,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}
