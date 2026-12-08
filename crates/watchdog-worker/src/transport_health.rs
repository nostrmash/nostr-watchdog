//! Transport health on Cloudflare: gathers the evidence from D1 and the
//! Marmot authority, and stores what [`crate::logic::transport_health`] decides.

use serde_json::{json, Value};
use watchdog_core::catalog::projects;
use watchdog_core::settings::Settings;
use watchdog_core::ProjectDefinition;
use watchdog_store::StoreError;

use crate::d1_store::D1Store;
pub(crate) use crate::logic::transport_health::subjects;
use crate::logic::transport_health::{
    assess, cache_key, failure_threshold, view_at, Evidence, Subject,
};

async fn cached(store: &D1Store<'_>, project: &str) -> Result<Value, StoreError> {
    Ok(store
        .read_upstream(&cache_key(project))
        .await?
        .and_then(|row| row.payload_json)
        .and_then(|payload| serde_json::from_str(&payload).ok())
        .unwrap_or_default())
}

pub(crate) async fn project_view(
    store: &D1Store<'_>,
    project: &str,
    now: i64,
) -> Result<Value, StoreError> {
    let view = cached(store, project).await?["view"].take();
    Ok(view_at(view, project, now))
}

pub(crate) async fn status(store: &D1Store<'_>, now: i64) -> Result<Value, StoreError> {
    let catalog = projects();
    let projects = futures_util::future::try_join_all(
        catalog
            .iter()
            .map(|project| project_view(store, &project.id, now)),
    )
    .await?;
    Ok(json!({"contract": "watchdog-transport-health-v1", "projects": projects}))
}

pub(crate) async fn sample(
    store: &D1Store<'_>,
    settings: &Settings,
    get: &impl Fn(&str) -> String,
    project: &ProjectDefinition,
    subjects: &[Subject],
    authority: &Value,
    now: i64,
) -> Result<(), StoreError> {
    let (observations, previous, marmot) = futures_util::try_join!(
        store.transport_observations(&project.id, failure_threshold(get)),
        cached(store, &project.id),
        store.marmot_project(&project.id),
    )?;
    let assessment = assess(
        settings,
        get,
        project,
        subjects,
        &Evidence {
            observations: &observations,
            previous: &previous,
            last_sync: marmot.and_then(|row| row.last_sync_at),
            authority,
            now,
        },
        || format!("alt_{}", uuid::Uuid::new_v4()),
    );
    store
        .record_transport_observation(
            &cache_key(&project.id),
            &assessment.payload,
            &assessment.notices,
            now,
        )
        .await
}
