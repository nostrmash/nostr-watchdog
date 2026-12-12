//! Worker fetch, scheduled monitoring, and notification I/O.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;
use watchdog_core::clock::SystemClock;
use watchdog_core::settings::{config_alias, load_settings, marmot_enabled_for, CONFIG_KEYS};
use watchdog_engine::{
    handle, page, run_update_cycle, ApiRequest, Engine, Page, PublicStatusCache,
};
use watchdog_store::CatalogFence;
use worker::{console_log, Env, Method, Request, Response, Result, ScheduledEvent};

use crate::d1_store::{self, D1Store};
use crate::transport_health;

mod api;
mod catalog_route;
mod cycle;
mod http;
mod locations;
mod marmot_client;
mod marmot_routes;
mod notifier;
mod operator_route;
mod relay;

use api::{api_request, exact_response, operator_authorized, runtime_fence, schema_error};
use cycle::{drive_marmot_lifecycle, observe_transport_health, run_operational_cycle};
use http::{encode_body, WorkerHttp};
use locations::HintedLocations;
use marmot_routes::{cloudflare_migrate, cloudflare_onboard, inspect_marmot_operation};
use notifier::WorkerNotifier;

/// The last public status answer of this isolate.
static PUBLIC_STATUS: PublicStatusCache = PublicStatusCache::new();

pub async fn fetch(mut req: Request, env: Env) -> Result<Response> {
    let path = req.path();
    if req.method() == Method::Get && path == "/healthz" {
        return Response::from_json(&serde_json::json!({
            "status": "ok",
            "service": "nostr-watchdog",
            "runtime": "cloudflare",
            "live": true
        }));
    }
    if req.method() == Method::Get && path == "/" {
        let Ok(loaded) = read_config(&env).await else {
            return Response::error("catalog_configuration_invalid", 503);
        };
        let settings = load_settings(|key| loaded.vars.get(key).cloned().unwrap_or_default());
        if !settings.dashboard {
            return Response::error("not_found", 404);
        }
        let mut url = req.url()?;
        url.set_path("/dashboard");
        url.set_query(None);
        url.set_fragment(None);
        return Response::redirect_with_status(url, 307);
    }
    // The pages need no schema check. A published catalog is still read, so
    // the dashboard follows the stored revision. Anyone may ask for the
    // public status, and a fresh answer is returned without another read.
    if req.method() == Method::Get
        && matches!(
            path.as_str(),
            "/dashboard" | "/setup" | "/status" | "/v1/public/status"
        )
    {
        let Ok(loaded) = read_config(&env).await else {
            return Response::error("catalog_configuration_invalid", 503);
        };
        let settings = load_settings(|key| loaded.vars.get(key).cloned().unwrap_or_default());
        match path.as_str() {
            "/dashboard" => return exact_response(page(&settings, Page::Dashboard)),
            "/setup" => return exact_response(page(&settings, Page::Setup)),
            "/status" => return exact_response(page(&settings, Page::Status)),
            _ if settings.public_status_page => {
                if let Some(cached) = PUBLIC_STATUS.fresh(now_ms()) {
                    return exact_response(cached);
                }
            }
            _ => {}
        }
    }
    // Another instance asks this one to repeat a check. Nothing is stored.
    if let (Method::Post, Some(monitor_id)) = (req.method(), path.strip_prefix("/v1/probe/")) {
        let Ok(loaded) = read_config(&env).await else {
            return Response::error("catalog_configuration_invalid", 503);
        };
        let get = |key: &str| loaded.vars.get(key).cloned().unwrap_or_default();
        let settings = load_settings(get);
        let authorization = req.headers().get("authorization").ok().flatten();
        return exact_response(
            watchdog_engine::peer_probe(
                &settings,
                &get,
                &WorkerHttp,
                authorization.as_deref(),
                monitor_id,
                now_ms(),
            )
            .await,
        );
    }
    let Ok(db) = env.d1("DB") else {
        if req.method() == Method::Get && path == "/readyz" {
            return Ok(Response::from_json(&serde_json::json!({
                "ready": false,
                "database": "unconfigured"
            }))?
            .with_status(503));
        }
        return Response::error("database_unconfigured", 503);
    };
    if let Err(error) = d1_store::schema_ready(&db).await {
        return Response::error(schema_error(&error), 503);
    }
    if req.method() == Method::Post
        && matches!(path.as_str(), "/v1/catalog" | "/v1/catalog/rollback")
    {
        return catalog_route::handle(&mut req, &env, &db).await;
    }
    if path.starts_with("/v1/operator") {
        return operator_route::handle(&mut req, &env, &db).await;
    }
    let loaded = match read_config(&env).await {
        Ok(loaded) => loaded,
        Err(_) => return Response::error("catalog_configuration_invalid", 503),
    };
    let vars = loaded.vars;
    let secrets = operator_route::opened_secrets(&env, &db).await;
    let get = |key: &str| {
        watchdog_core::operator::resolve_setting(
            key,
            &|name| vars.get(name).cloned().unwrap_or_default(),
            &watchdog_core::catalog::overlay_map(),
            &secrets,
        )
    };
    let settings = load_settings(get);
    let store = D1Store::new(&db);
    let marmot = env.durable_object("MARMOT_SENDER").ok();
    let marmot_supported = marmot.is_some()
        && vars
            .get("MARMOT_OPERATOR_TOKEN")
            .is_some_and(|token| !token.is_empty());
    let notifier = WorkerNotifier {
        db: env.d1("DB")?,
        vars: vars.clone(),
        secrets: secrets.clone(),
        timeout_ms: settings.timeout_ms as u64,
        deadline_ms: Cell::new(i64::MAX),
        marmot,
    };
    if req.method() == Method::Get && path == "/v1/diagnostics/monitors" {
        let authorization = req.headers().get("authorization").ok().flatten();
        if !operator_authorized(&authorization, &get("OPERATOR_TOKEN")) {
            return Response::error("unauthorized", 401);
        }
        let Ok(observations) = store.monitor_observations().await else {
            return Response::error("monitor_status_unavailable", 503);
        };
        return Response::from_json(&watchdog_engine::monitor_diagnostics(
            &settings,
            &get,
            &observations,
        ));
    }
    if req.method() == Method::Get && path == "/v1/status/transports" {
        let authorization = req.headers().get("authorization").ok().flatten();
        if !operator_authorized(&authorization, &get("OPERATOR_TOKEN")) {
            return Response::error("unauthorized", 401);
        }
        return match transport_health::status(&store, now_ms()).await {
            Ok(view) => Response::from_json(&view),
            Err(_) => Response::error("transport_status_unavailable", 503),
        };
    }
    if let (Method::Get, ["", "v1", "outbox", id, "authority"]) =
        (req.method(), path.split('/').collect::<Vec<_>>().as_slice())
    {
        let authorization = req.headers().get("authorization").ok().flatten();
        if !operator_authorized(&authorization, &get("OPERATOR_TOKEN")) {
            return Response::error("unauthorized", 401);
        }
        return inspect_marmot_operation(&store, &notifier, id).await;
    }
    if req.method() == Method::Post && path == "/v1/diagnostics/runtime-fence" {
        if get("ENVIRONMENT") != "test" {
            return Response::error("not_found", 404);
        }
        let authorization = req.headers().get("authorization").ok().flatten();
        if !operator_authorized(&authorization, &get("OPERATOR_TOKEN")) {
            return Response::error("unauthorized", 401);
        }
        return runtime_fence(&store, now_ms()).await;
    }
    if req.method() == Method::Post && path == "/v1/diagnostics/catalog-race" {
        if get("ENVIRONMENT") != "test" {
            return Response::error("not_found", 404);
        }
        let authorization = req.headers().get("authorization").ok().flatten();
        if !operator_authorized(&authorization, &get("OPERATOR_TOKEN")) {
            return Response::error("unauthorized", 401);
        }
        let drill = d1_store::stale_publisher_drill(&db, now_ms())
            .await
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        return Response::from_json(&serde_json::json!({
            "staleConflict": drill.stale_conflict,
            "rollbackConflict": drill.rollback_conflict,
            "unexpectedConflict": drill.unexpected_conflict,
            "documents": drill.documents,
            "headDocument": drill.head_document,
            "headGeneration": drill.head_generation,
            "auditRevisions": drill.audit_revisions,
        }));
    }
    if req.method() == Method::Get && path == "/readyz" {
        let mut response = handle(
            &Engine {
                store: &store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            ApiRequest::Ready {
                marmot_supported,
                startup_grace: false,
            },
            now_ms(),
        )
        .await;
        let projects = watchdog_core::catalog::projects();
        let observations = futures_util::future::join_all(
            projects
                .iter()
                .filter(|project| marmot_enabled_for(&settings, &get, &project.id))
                .map(|project| notifier.marmot_evidence(&project.id)),
        )
        .await;
        if !observations.is_empty() {
            let conversations_ready = observations
                .iter()
                .all(|view| view["conversationReady"] == true);
            let connected = observations
                .iter()
                .all(|view| view["binding"] == "authenticated");
            let tokens_ready = observations
                .iter()
                .all(|view| view["recipientTokenReady"] == true);
            response.body["transports"]["marmot"] = serde_json::json!(if conversations_ready {
                "ready"
            } else if connected {
                "waiting"
            } else {
                "unavailable"
            });
            response.body["pushTokens"] =
                serde_json::json!(if tokens_ready { "ready" } else { "missing" });
            response.body["conversationReady"] = serde_json::json!(conversations_ready);
            response.body["recipientTokenReady"] = serde_json::json!(tokens_ready);
            response.body["storageIntegrity"] = serde_json::json!(if observations
                .iter()
                .all(|view| view["storageIntegrity"] == "checked")
            {
                "checked"
            } else {
                "unknown"
            });
            if !conversations_ready {
                response.status = 503;
                response.body["ready"] = serde_json::json!(false);
            }
            response.body_bytes = encode_body(&response.body)?;
        } else {
            response.body["conversationReady"] = serde_json::json!("not_configured");
            response.body["recipientTokenReady"] = serde_json::json!("not_configured");
            response.body["storageIntegrity"] = serde_json::json!("not_configured");
            response.body_bytes = encode_body(&response.body)?;
        }
        return exact_response(response);
    }
    let request = match api_request(&mut req, &get("OPERATOR_TOKEN"), marmot_supported).await {
        Some(request) => request,
        None => return Response::error("not_found", 404),
    };
    if let ApiRequest::Onboard {
        authorization,
        body,
    } = &request
    {
        if operator_authorized(authorization, &get("OPERATOR_TOKEN")) {
            if let Ok(value) = serde_json::from_slice::<Value>(body) {
                if value.get("migration").is_some() {
                    return cloudflare_migrate(&notifier, &value).await;
                }
            }
        }
    }
    let mut response = handle(
        &Engine {
            store: &store,
            settings: &settings,
            get: &get,
            notifier: &notifier,
            clock: &SystemClock,
        },
        request.clone(),
        now_ms(),
    )
    .await;
    match request {
        ApiRequest::PublicStatus => PUBLIC_STATUS.store(now_ms(), &response),
        ApiRequest::Onboard { body, .. } if response.status == 202 => {
            response = cloudflare_onboard(&store, &notifier, &body, response).await;
            response.body_bytes = encode_body(&response.body)?;
        }
        ApiRequest::MarmotDiagnostic { project, .. } if response.status == 200 => {
            response.body["authority"] = notifier.marmot_evidence(&project).await;
            if let Ok(health) = transport_health::project_view(&store, &project, now_ms()).await {
                response.body["transportHealth"] = health;
            }
            if response.body["authority"]["binding"] == "authenticated" {
                response
                    .body
                    .as_object_mut()
                    .expect("diagnostics object")
                    .remove("dependency");
            }
            response.body_bytes = encode_body(&response.body)?;
        }
        _ => {}
    }
    exact_response(response)
}

pub async fn scheduled(event: ScheduledEvent, env: Env) -> Result<()> {
    let db = env.d1("DB")?;
    d1_store::schema_ready(&db)
        .await
        .map_err(|error| worker::Error::RustError(schema_error(&error).to_string()))?;
    let loaded = read_config(&env).await?;
    let catalog = loaded.catalog;
    let vars = loaded.vars;
    let secrets = operator_route::opened_secrets(&env, &db).await;
    let get = |key: &str| {
        watchdog_core::operator::resolve_setting(
            key,
            &|name| vars.get(name).cloned().unwrap_or_default(),
            &watchdog_core::catalog::overlay_map(),
            &secrets,
        )
    };
    let settings = load_settings(get);
    let store = D1Store::new(&db);
    let notifier = WorkerNotifier {
        db: env.d1("DB")?,
        vars: vars.clone(),
        secrets: secrets.clone(),
        timeout_ms: settings.timeout_ms as u64,
        deadline_ms: Cell::new(i64::MAX),
        marmot: env.durable_object("MARMOT_SENDER").ok(),
    };
    let http = WorkerHttp;
    let started = now_ms();
    let hourly = event.cron().starts_with("0 ");
    if hourly {
        // Four feeds, and a release list that has to be fetched again at a
        // smaller page, need more than one check timeout.
        let deadline = started + 25_000;
        if let Err(error) = run_update_cycle(
            &Engine {
                store: &store,
                settings: &settings,
                get: &get,
                notifier: &notifier,
                clock: &SystemClock,
            },
            &http,
            started,
            deadline,
        )
        .await
        {
            console_log!("vendor cycle failed: {error}");
        }
        if now_ms() < deadline {
            let _ = store.prune(now_ms()).await;
        }
        return Ok(());
    }
    let locations = HintedLocations::from_env(&env, &get);
    futures_util::join!(
        run_operational_cycle(&store, &notifier, &locations, &settings, &get, started, catalog),
        drive_marmot_lifecycle(&store, &notifier, &settings, &get, started),
        observe_transport_health(&store, &notifier, &settings, &get, started),
    );
    Ok(())
}

struct InstalledCatalog {
    revision_id: Option<i64>,
    source: Option<String>,
}

fn catalog_cache() -> &'static Mutex<Option<InstalledCatalog>> {
    static CACHE: Mutex<Option<InstalledCatalog>> = Mutex::new(None);
    &CACHE
}

fn environment_catalog(env: &Env) -> Result<Option<String>> {
    let binding = js_sys::Reflect::get(env, &"WATCHDOG_CATALOG".into())?;
    if binding.is_undefined() {
        Ok(None)
    } else if let Some(text) = binding.as_string() {
        Ok(Some(text))
    } else {
        Ok(Some(
            env.object_var::<Value>("WATCHDOG_CATALOG")?.to_string(),
        ))
    }
}

async fn published_revision(env: &Env) -> Result<d1_store::CatalogSnapshot> {
    let Ok(db) = env.d1("DB") else {
        return Ok(d1_store::CatalogSnapshot {
            fence: CatalogFence::NONE,
            document: None,
        });
    };
    d1_store::catalog_snapshot(&db)
        .await
        .map_err(|error| worker::Error::RustError(error.to_string()))
}

struct RuntimeConfig {
    vars: HashMap<String, String>,
    catalog: CatalogFence,
}

fn install_catalog(
    revision_id: Option<i64>,
    stored: Option<&str>,
    base: Option<&str>,
) -> Result<()> {
    let mut cache = catalog_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let active = watchdog_core::catalog::active_source();
    if let Some(installed) = cache.as_ref() {
        if installed.revision_id == revision_id && installed.source == active {
            return Ok(());
        }
    }
    if stored == Some("") {
        return Err(worker::Error::RustError(
            "stored catalog revision is empty".into(),
        ));
    }
    watchdog_core::catalog::reload_layered(
        stored,
        base,
        watchdog_core::catalog::Runtime::Cloudflare,
    )
    .map_err(worker::Error::RustError)?;
    *cache = Some(InstalledCatalog {
        revision_id,
        source: watchdog_core::catalog::active_source(),
    });
    Ok(())
}

async fn read_config(env: &Env) -> Result<RuntimeConfig> {
    let environment = environment_catalog(env)?;
    let published = published_revision(env).await?;
    let revision_id = (published.fence.revision_id != 0).then_some(published.fence.revision_id);
    crate::logic::catalog::preferred_catalog(published.document.as_deref(), environment.as_deref())
        .map_err(|error| worker::Error::RustError(error.into()))?;
    install_catalog(
        revision_id,
        published.document.as_deref(),
        environment.as_deref(),
    )?;
    let mut vars = HashMap::new();
    let mut keys: std::collections::BTreeSet<String> =
        CONFIG_KEYS.iter().map(|s| s.to_string()).collect();
    keys.extend(["STATUS_READER_TOKEN".into(), "STATUS_SIGNING_KEY".into()]);
    if !watchdog_core::catalog::uses_builtin_catalog() {
        for p in watchdog_core::catalog::projects() {
            keys.insert(p.sender_secret.into());
            let project = p.id.to_ascii_uppercase().replace('-', "_");
            for channel in ["MARMOT", "NIP17", "TELEGRAM", "WEBHOOK"] {
                keys.insert(format!("NOTIFY_{project}_{channel}"));
            }
            keys.insert(format!("MARMOT_{project}_GROUP_NAME"));
            keys.insert(format!("MARMOT_{project}_CONVERSATION_MODE"));
        }
        for m in watchdog_core::catalog::monitors() {
            keys.insert(m.enable_var.into());
            if let Some(h) = m.http {
                keys.insert(h.url_var.into());
                keys.extend(h.bearer_secret.as_deref().map(str::to_string));
            }
            match m.net {
                Some(watchdog_core::NetCheckSpec::Tcp(tcp)) => keys.insert(tcp.address_var.into()),
                Some(watchdog_core::NetCheckSpec::Dns(dns)) => keys.insert(dns.name_var.into()),
                Some(watchdog_core::NetCheckSpec::TlsExpiry(tls)) => {
                    keys.insert(tls.address_var.into())
                }
                None => false,
            };
        }
    }
    for key in keys {
        let value = if let Ok(secret) = env.secret(&key) {
            secret.to_string()
        } else if let Ok(value) = env.var(&key) {
            value.to_string()
        } else {
            continue;
        };
        let canonical = config_alias(&key).unwrap_or(&key);
        vars.entry(canonical.to_string()).or_insert(value);
    }
    vars.insert("WATCHDOG_RUNTIME".into(), "cloudflare".into());
    Ok(RuntimeConfig {
        vars,
        catalog: published.fence,
    })
}

fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}

/// The time left before `deadline_ms`, capped at the configured request timeout.
fn remaining_timeout(deadline_ms: i64, configured_ms: u64) -> u64 {
    crate::logic::remaining_ms(deadline_ms, now_ms(), configured_ms)
}
