//! The `nostr-watchdog` binary: load configuration, open SQLite, serve the
//! API and run the background loops until a termination signal.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tracing::info;
use watchdog_native::http_client::ReqwestClient;
use watchdog_native::{config, loops, marmot, now_ms, routes, AppState};
use watchdog_store::{OperationalStore, SqliteStore};

#[tokio::main]
async fn main() {
    routes::mark_started();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let vars = config::load_vars().expect("configuration");
    let database = vars
        .get("DATABASE_PATH")
        .cloned()
        .unwrap_or_else(|| "data/watchdog.sqlite".to_string());
    let store = SqliteStore::open(PathBuf::from(&database).as_path()).expect("open sqlite");
    if let Some(document) = store
        .active_catalog_document()
        .expect("read the stored catalog")
    {
        config::reload_preferred(&vars, Some(&document)).expect("stored catalog");
    }
    let state = Arc::new(AppState {
        store,
        vars,
        http: ReqwestClient,
        public_status: Default::default(),
    });
    let app = routes::router(state.clone());
    let addr: SocketAddr = match state.vars.get("LISTEN_ADDR") {
        Some(value) => value.parse().unwrap_or_else(|_| {
            panic!("LISTEN_ADDR is not a valid socket address");
        }),
        None => "127.0.0.1:8787".parse().expect("default listen address"),
    };
    let listener = TcpListener::bind(addr).await.expect("bind");
    info!(%addr, "nostr-watchdog listening");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runtime_id = Arc::new(format!("native-{}", std::process::id()));
    let mut jobs = loops::spawn_all(&state, &stop, &runtime_id);
    axum::serve(listener, app)
        .with_graceful_shutdown(loops::shutdown(stop.clone()))
        .await
        .expect("serve");
    let drain = async { while jobs.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(25), drain)
        .await
        .is_err()
    {
        jobs.abort_all();
        tracing::warn!("shutdown grace elapsed");
    }
    let _ = OperationalStore::release_open_claims(&state.store, &runtime_id, now_ms()).await;
    marmot::shutdown_helper();
}
