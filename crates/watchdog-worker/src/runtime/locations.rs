//! Repeating a failed check from other Cloudflare locations.
//!
//! Each location is one `ProbeLocation` Durable Object, created with a
//! location hint. Cloudflare places the object near the hint when it is first
//! created; the hint is a preference and not a guarantee.

use std::time::Duration;

use futures_util::future::{join_all, Either};
use futures_util::StreamExt;
use watchdog_core::domain::MonitorStatus;
use watchdog_core::locations::location_hints;
use watchdog_core::settings::load_settings;
use watchdog_engine::{answered_status, location_answer, probe_once, ProbeLocations};
use worker::{
    durable_object, Delay, DurableObject, Env, Method, ObjectNamespace, Request, RequestInit,
    Response, Result, State,
};

use super::http::WorkerHttp;
use super::{now_ms, read_config};

/// The binding of the `ProbeLocation` class.
const BINDING: &str = "PROBE_LOCATION";

/// The most bytes read from a location's answer.
const ANSWER_BYTES: usize = 4_096;

/// The locations named by `PROBE_LOCATIONS`. There are none unless the
/// `PROBE_LOCATION` Durable Object is bound.
pub(super) struct HintedLocations {
    namespace: Option<ObjectNamespace>,
    hints: Vec<&'static str>,
}

impl HintedLocations {
    pub(super) fn from_env(env: &Env, get: &impl Fn(&str) -> String) -> Self {
        let hints = location_hints(&get("PROBE_LOCATIONS"));
        let namespace = if hints.is_empty() {
            None
        } else {
            env.durable_object(BINDING).ok()
        };
        Self { namespace, hints }
    }
}

async fn ask(namespace: &ObjectNamespace, hint: &str, monitor_id: &str) -> Option<MonitorStatus> {
    let stub = namespace
        .get_by_name_with_location_hint(&format!("probe-{hint}"), hint)
        .ok()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let request =
        Request::new_with_init(&format!("https://probe-location/probe/{monitor_id}"), &init)
            .ok()?;
    let mut response = stub.fetch_with_request(request).await.ok()?;
    if response.status_code() != 200 {
        return None;
    }
    let mut stream = response.stream().ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if bytes.len().saturating_add(chunk.len()) > ANSWER_BYTES {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    answered_status(&bytes, monitor_id)
}

impl ProbeLocations for HintedLocations {
    fn count(&self) -> usize {
        match self.namespace {
            Some(_) => self.hints.len(),
            None => 0,
        }
    }

    async fn confirm(&self, monitor_id: &str, timeout: Duration) -> Vec<Option<MonitorStatus>> {
        let Some(namespace) = &self.namespace else {
            return Vec::new();
        };
        join_all(self.hints.iter().map(|hint| async move {
            let call = ask(namespace, hint, monitor_id);
            futures_util::pin_mut!(call);
            match futures_util::future::select(call, Delay::from(timeout)).await {
                Either::Left((answer, _)) => answer,
                Either::Right(_) => None,
            }
        }))
        .await
    }
}

/// One location. It checks a monitor of this Worker's own catalog when the
/// Worker asks, and keeps nothing. Only the Worker's binding reaches it.
#[durable_object]
pub struct ProbeLocation {
    env: Env,
}

impl DurableObject for ProbeLocation {
    fn new(_state: State, env: Env) -> Self {
        Self { env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let path = req.path();
        let monitor_id = match path.strip_prefix("/probe/") {
            Some(id) if req.method() == Method::Post && !id.is_empty() => id,
            _ => return Response::error("not_found", 404),
        };
        let Ok(loaded) = read_config(&self.env).await else {
            return Response::error("catalog_configuration_invalid", 503);
        };
        let get = |key: &str| loaded.vars.get(key).cloned().unwrap_or_default();
        let settings = load_settings(get);
        let now = now_ms();
        match probe_once(&settings, &get, &WorkerHttp, monitor_id, now).await {
            Some(result) => Response::from_json(&location_answer(monitor_id, &result, now)),
            None => Response::error("not_found", 404),
        }
    }
}
