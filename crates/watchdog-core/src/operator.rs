//! The operator catalog layer.
//!
//! A stored layer is merged onto the file or built-in catalog. It does not
//! replace those monitors. Environment and file configuration stay the
//! advanced path. The layer names credential ids and public URLs; it never
//! contains a secret.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::catalog::Runtime;
use crate::domain::{
    CheckKind, HttpCheckSpec, JsonPredicate, MonitorDefinition, ProjectDefinition, Severity,
};
use crate::url_policy::{assert_operator_url, operator_host_is_name};

const LAYER: &str = "operator";

/// Whether a stored catalog document is the operator layer rather than a
/// full self-hosted catalog.
pub fn is_operator_layer(raw: &str) -> bool {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|value| {
            value
                .get("layer")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some(LAYER)
}

/// An empty layer. Publishing it changes nothing about the base catalog.
pub fn blank_layer() -> String {
    layer_text(&Layer::default())
}

/// A credential the operator may reference. The secret stays out of this view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownCredential {
    pub id: String,
    pub project_id: String,
    pub purpose: String,
    pub usable: bool,
}

/// Base catalog ids the layer may pause or remove without copying them.
#[derive(Clone, Debug)]
pub struct BaseIndex {
    pub projects: BTreeSet<String>,
    pub monitors: BTreeMap<String, String>,
}

/// Merged catalog plus the values that must overlay environment bindings.
#[derive(Clone, Debug)]
pub struct MergedCatalog {
    pub projects: Vec<ProjectDefinition>,
    pub monitors: Vec<MonitorDefinition>,
    pub overlay: BTreeMap<String, String>,
}

pub fn validate_layer(raw: &str, runtime: Runtime) -> Result<(), String> {
    let layer = parse(raw)?;
    check_layer(&layer, runtime, &[])
}

pub fn create_project(raw: &str, id: &str, name: &str, base: &BaseIndex) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if !id_ok(id) || !name_ok(name) {
        return Err("project is invalid".into());
    }
    if base.projects.contains(id) || layer.projects.iter().any(|project| project.id == id) {
        return Err("project already exists".into());
    }
    layer.projects.push(LayerProject {
        id: id.to_string(),
        name: name.to_string(),
        sender_credential: String::new(),
    });
    finish(layer)
}

pub fn set_project_sender(
    raw: &str,
    project_id: &str,
    credential_id: &str,
    known: &[KnownCredential],
) -> Result<String, String> {
    let mut layer = parse(raw)?;
    let project = layer
        .projects
        .iter_mut()
        .find(|project| project.id == project_id)
        .ok_or_else(|| "project is missing".to_string())?;
    require_credential(known, credential_id, project_id, "nostr_sender")?;
    project.sender_credential = credential_id.to_string();
    finish(layer)
}

pub fn add_monitor(
    raw: &str,
    draft: MonitorDraft<'_>,
    base: &BaseIndex,
    runtime: Runtime,
) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if base.monitors.contains_key(draft.id)
        || layer.monitors.iter().any(|monitor| monitor.id == draft.id)
    {
        return Err("monitor already exists".into());
    }
    let monitor = draft.into_monitor()?;
    if !layer
        .projects
        .iter()
        .any(|project| project.id == monitor.project)
        && !base.projects.contains(&monitor.project)
    {
        return Err("project is missing".into());
    }
    layer.bindings.insert(on_key(&monitor.id), "true".into());
    layer
        .bindings
        .insert(url_key(&monitor.id), monitor.url.clone());
    layer.monitors.push(monitor);
    check_layer(&layer, runtime, &[])?;
    finish(layer)
}

pub fn edit_monitor(
    raw: &str,
    draft: MonitorDraft<'_>,
    base: &BaseIndex,
    runtime: Runtime,
) -> Result<String, String> {
    let mut layer = parse(raw)?;
    let monitor = draft.into_monitor()?;
    if !base.monitors.contains_key(&monitor.id)
        && !layer.monitors.iter().any(|row| row.id == monitor.id)
    {
        return Err("monitor is missing".into());
    }
    if !layer
        .projects
        .iter()
        .any(|project| project.id == monitor.project)
        && !base.projects.contains(&monitor.project)
    {
        return Err("project is missing".into());
    }
    layer.monitors.retain(|row| row.id != monitor.id);
    layer.bindings.insert(on_key(&monitor.id), "true".into());
    layer
        .bindings
        .insert(url_key(&monitor.id), monitor.url.clone());
    layer.removed_monitors.retain(|id| id != &monitor.id);
    layer.monitors.push(monitor);
    check_layer(&layer, runtime, &[])?;
    finish(layer)
}

pub fn pause_monitor(raw: &str, id: &str, base: &BaseIndex) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if !known_monitor(&layer, base, id) {
        return Err("monitor is missing".into());
    }
    if !layer.paused.iter().any(|paused| paused == id) {
        layer.paused.push(id.to_string());
    }
    if let Some(enable) = base.monitors.get(id) {
        layer.bindings.insert(enable.clone(), "false".into());
    }
    layer.bindings.insert(on_key(id), "false".into());
    finish(layer)
}

pub fn resume_monitor(raw: &str, id: &str, base: &BaseIndex) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if !known_monitor(&layer, base, id) {
        return Err("monitor is missing".into());
    }
    layer.paused.retain(|paused| paused != id);
    if let Some(enable) = base.monitors.get(id) {
        layer.bindings.insert(enable.clone(), "true".into());
    }
    layer.bindings.insert(on_key(id), "true".into());
    finish(layer)
}

pub fn remove_monitor(raw: &str, id: &str, base: &BaseIndex) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if !known_monitor(&layer, base, id) {
        return Err("monitor is missing".into());
    }
    layer.monitors.retain(|monitor| monitor.id != id);
    layer.paused.retain(|paused| paused != id);
    if !layer.removed_monitors.iter().any(|removed| removed == id) {
        layer.removed_monitors.push(id.to_string());
    }
    finish(layer)
}

pub fn set_route(
    raw: &str,
    project_id: &str,
    route: RouteDraft<'_>,
    base: &BaseIndex,
    known: &[KnownCredential],
    runtime: Runtime,
) -> Result<String, String> {
    let mut layer = parse(raw)?;
    if !layer
        .projects
        .iter()
        .any(|project| project.id == project_id)
        && !base.projects.contains(project_id)
    {
        return Err("project is missing".into());
    }
    let stored = route.into_route(project_id, known)?;
    layer.routes.insert(project_id.to_string(), stored);
    check_layer(&layer, runtime, known)?;
    finish(layer)
}

/// Merge a layer onto a base catalog. The base lists are not mutated.
pub fn merge(
    base_projects: Vec<ProjectDefinition>,
    base_monitors: Vec<MonitorDefinition>,
    raw: &str,
    runtime: Runtime,
) -> Result<MergedCatalog, String> {
    let layer = parse(raw)?;
    check_layer(&layer, runtime, &[])?;
    let mut projects = base_projects;
    for project in &layer.projects {
        projects.retain(|row| row.id.as_ref() != project.id);
        projects.push(ProjectDefinition {
            id: project.id.clone().into(),
            display_name: project.name.clone().into(),
            contact_name: project.name.clone().into(),
            sender_secret: if project.sender_credential.is_empty() {
                format!("OPERATOR_SENDER_{}", binding_suffix(&project.id)).into()
            } else {
                project.sender_credential.clone().into()
            },
        });
    }
    let removed: BTreeSet<&str> = layer.removed_monitors.iter().map(String::as_str).collect();
    let mut monitors: Vec<MonitorDefinition> = base_monitors
        .into_iter()
        .filter(|monitor| !removed.contains(monitor.id.as_ref()))
        .filter(|monitor| {
            !layer
                .monitors
                .iter()
                .any(|row| row.id == monitor.id.as_ref())
        })
        .collect();
    for monitor in &layer.monitors {
        if removed.contains(monitor.id.as_str()) {
            continue;
        }
        monitors.push(monitor.definition());
    }
    let mut overlay = layer.bindings.clone();
    for id in &layer.paused {
        if let Some(monitor) = monitors.iter().find(|monitor| monitor.id.as_ref() == id) {
            overlay.insert(monitor.enable_var.to_string(), "false".into());
        }
    }
    overlay.extend(route_overlay(&layer));
    Ok(MergedCatalog {
        projects,
        monitors,
        overlay,
    })
}

/// Read a setting. Overlay wins for ordinary keys. Map settings are merged
/// so an operator route does not erase environment routes. A credential id
/// resolves to the opened secret.
pub fn resolve_setting(
    key: &str,
    env: &impl Fn(&str) -> String,
    overlay: &BTreeMap<String, String>,
    credentials: &HashMap<String, String>,
) -> String {
    if matches!(
        key,
        "OPERATOR_TOKEN"
            | "CATALOG_SEAL_KEY"
            | "MARMOT_STORAGE_KEY"
            | "STATUS_READER_TOKEN"
            | "STATUS_SIGNING_KEY"
            | "WATCHDOG_STATE_KEY"
    ) {
        return env(key);
    }
    let from_env = env(key);
    let raw = if matches!(
        key,
        "PROJECT_RECIPIENTS" | "WEBHOOKS" | "TELEGRAM_CHAT_IDS" | "EMAIL_RECIPIENTS"
    ) {
        merge_maps(
            &from_env,
            overlay.get(key).map(String::as_str).unwrap_or(""),
        )
    } else {
        overlay.get(key).cloned().unwrap_or(from_env)
    };
    if let Some(secret) = credentials.get(key) {
        return secret.clone();
    }
    credentials.get(&raw).cloned().unwrap_or(raw)
}

/// Applies one operator edit to the current layer. A full catalog document is
/// left untouched: that path stays `POST /v1/catalog`.
pub fn apply_change(
    action: &str,
    current: &str,
    body: &Value,
    base: &BaseIndex,
    known: &[KnownCredential],
    runtime: Runtime,
) -> Result<String, String> {
    if action == "import" {
        let document = body
            .get("document")
            .and_then(Value::as_str)
            .ok_or_else(|| "catalog layer is invalid".to_string())?;
        validate_layer(document, runtime)?;
        return Ok(document.to_string());
    }
    let current = if current.trim().is_empty() {
        blank_layer()
    } else if is_operator_layer(current) {
        current.to_string()
    } else {
        return Err("catalog_managed_as_document".into());
    };
    match action {
        "project" => create_project(&current, field(body, "id")?, field(body, "name")?, base),
        "monitor" | "monitor-edit" => {
            let draft = monitor_draft(body)?;
            if action == "monitor" {
                add_monitor(&current, draft, base, runtime)
            } else {
                edit_monitor(&current, draft, base, runtime)
            }
        }
        "pause" => pause_monitor(&current, field(body, "id")?, base),
        "resume" => resume_monitor(&current, field(body, "id")?, base),
        "remove" => remove_monitor(&current, field(body, "id")?, base),
        "route" => {
            let recipients = string_list(body, "emailRecipients")?;
            set_route(
                &current,
                field(body, "project")?,
                RouteDraft {
                    recipient: field(body, "recipient").unwrap_or(""),
                    conversation: field(body, "conversation").unwrap_or(""),
                    group_name: field(body, "groupName").unwrap_or(""),
                    webhook_url: field(body, "webhookUrl").unwrap_or(""),
                    email_credential: field(body, "emailCredential").unwrap_or(""),
                    email_recipients: &recipients,
                    telegram_credential: field(body, "telegramCredential").unwrap_or(""),
                    telegram_chat: field(body, "telegramChat").unwrap_or(""),
                },
                base,
                known,
                runtime,
            )
        }
        _ => Err("unknown operator action".into()),
    }
}

fn monitor_draft(body: &Value) -> Result<MonitorDraft<'_>, String> {
    Ok(MonitorDraft {
        id: field(body, "id")?,
        project: field(body, "project")?,
        name: field(body, "name")?,
        url: field(body, "url")?,
        predicate: field(body, "predicate").unwrap_or(""),
        predicate_equals: field(body, "predicateEquals").unwrap_or(""),
    })
}

fn field<'a>(body: &'a Value, key: &str) -> Result<&'a str, String> {
    match body.get(key) {
        None | Some(Value::Null) => Err(format!("{key} is invalid")),
        Some(Value::String(value)) => Ok(value.as_str()),
        Some(_) => Err(format!("{key} is invalid")),
    }
}

fn string_list(body: &Value, key: &str) -> Result<Vec<String>, String> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{key} is invalid"))
            })
            .collect(),
        Some(_) => Err(format!("{key} is invalid")),
    }
}

pub fn onboarding(raw: &str, project_id: &str, known: &[KnownCredential], joined: bool) -> Value {
    let layer = parse(raw).unwrap_or_default();
    let project = layer
        .projects
        .iter()
        .find(|project| project.id == project_id);
    let monitor = layer
        .monitors
        .iter()
        .any(|monitor| monitor.project == project_id);
    let sender = project.is_some_and(|project| {
        known.iter().any(|credential| {
            credential.usable
                && credential.purpose == "nostr_sender"
                && credential.id == project.sender_credential
        })
    });
    let route = layer.routes.get(project_id);
    let recipient = route.is_some_and(|route| !route.recipient.is_empty());
    let conversation = route
        .map(|route| {
            if route.conversation == "group" {
                "group"
            } else {
                "direct"
            }
        })
        .unwrap_or("direct");
    json!({
        "project": project.is_some(),
        "target": monitor,
        "check": monitor,
        "sender": sender,
        "recipient": recipient,
        "conversation": conversation,
        "join": if joined { "joined" } else { "not_joined" },
        "notifications": if sender && recipient { "ready" } else { "incomplete" },
    })
}

/// A monitor the operator is creating or editing. Only HTTP checks are
/// accepted here. Other kinds stay on the advanced catalog until they can
/// be restricted the same way.
pub struct MonitorDraft<'a> {
    pub id: &'a str,
    pub project: &'a str,
    pub name: &'a str,
    pub url: &'a str,
    pub predicate: &'a str,
    pub predicate_equals: &'a str,
}

pub struct RouteDraft<'a> {
    pub recipient: &'a str,
    pub conversation: &'a str,
    pub group_name: &'a str,
    pub webhook_url: &'a str,
    pub email_credential: &'a str,
    pub email_recipients: &'a [String],
    pub telegram_credential: &'a str,
    pub telegram_chat: &'a str,
}

impl MonitorDraft<'_> {
    fn into_monitor(self) -> Result<LayerMonitor, String> {
        if !id_ok(self.id) || !name_ok(self.name) || !id_ok(self.project) {
            return Err("monitor is invalid".into());
        }
        assert_operator_url(self.url).map_err(|error| error.message.to_string())?;
        let kind = if self.predicate.is_empty() {
            "http".to_string()
        } else if self.predicate.starts_with('/') && !self.predicate_equals.is_empty() {
            "http_json".to_string()
        } else {
            return Err("check_kind_disabled".into());
        };
        Ok(LayerMonitor {
            id: self.id.to_string(),
            project: self.project.to_string(),
            name: self.name.to_string(),
            kind,
            url: self.url.to_string(),
            predicate: self.predicate.to_string(),
            predicate_equals: self.predicate_equals.to_string(),
        })
    }
}

impl RouteDraft<'_> {
    fn into_route(self, project_id: &str, known: &[KnownCredential]) -> Result<LayerRoute, String> {
        if !self.recipient.is_empty() && !pubkey_ok(self.recipient) {
            return Err("recipient is invalid".into());
        }
        let conversation = if self.conversation.is_empty() || self.conversation == "direct" {
            "direct".to_string()
        } else if self.conversation == "group" && !self.group_name.trim().is_empty() {
            "group".to_string()
        } else {
            return Err("conversation mode is invalid".into());
        };
        if !self.webhook_url.is_empty() {
            assert_operator_url(self.webhook_url).map_err(|error| error.message.to_string())?;
        }
        if !self.email_credential.is_empty() {
            require_credential(known, self.email_credential, project_id, "email")?;
        }
        if !self.telegram_credential.is_empty() {
            require_credential(known, self.telegram_credential, project_id, "telegram")?;
        }
        for recipient in self.email_recipients {
            if !email_ok(recipient) {
                return Err("email recipient is invalid".into());
            }
        }
        if self.telegram_chat.len() > 64
            || self
                .telegram_chat
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || byte == b' ')
        {
            return Err("telegram chat is invalid".into());
        }
        Ok(LayerRoute {
            recipient: self.recipient.to_string(),
            conversation,
            group_name: self.group_name.trim().to_string(),
            webhook_url: self.webhook_url.to_string(),
            email_credential: self.email_credential.to_string(),
            email_recipients: self.email_recipients.to_vec(),
            telegram_credential: self.telegram_credential.to_string(),
            telegram_chat: self.telegram_chat.to_string(),
        })
    }
}

fn route_overlay(layer: &Layer) -> BTreeMap<String, String> {
    let mut overlay = BTreeMap::new();
    let mut recipients = serde_json::Map::new();
    let mut webhooks = serde_json::Map::new();
    let mut chats = serde_json::Map::new();
    let mut emails = serde_json::Map::new();
    for (project, route) in &layer.routes {
        let upper = binding_suffix(project);
        if !route.recipient.is_empty() {
            recipients.insert(project.clone(), json!(route.recipient));
            overlay.insert(format!("NOTIFY_{upper}_NIP17"), "true".into());
            overlay.insert(format!("NOTIFY_{upper}_MARMOT"), "true".into());
            if route.conversation == "group" {
                overlay.insert(format!("MARMOT_{upper}_CONVERSATION_MODE"), "group".into());
                overlay.insert(
                    format!("MARMOT_{upper}_GROUP_NAME"),
                    route.group_name.clone(),
                );
            } else {
                overlay.insert(format!("MARMOT_{upper}_CONVERSATION_MODE"), "direct".into());
            }
        }
        if !route.webhook_url.is_empty() {
            webhooks.insert(project.clone(), json!(route.webhook_url));
            overlay.insert(format!("NOTIFY_{upper}_WEBHOOK"), "true".into());
        }
        if !route.email_credential.is_empty() {
            overlay.insert(
                format!("EMAIL_SUBMIT_TOKEN_{upper}"),
                route.email_credential.clone(),
            );
            emails.insert(project.clone(), json!(route.email_recipients));
            overlay.insert(format!("NOTIFY_{upper}_EMAIL"), "true".into());
        }
        if !route.telegram_credential.is_empty() && !route.telegram_chat.is_empty() {
            overlay.insert(
                format!("TELEGRAM_BOT_TOKEN_{upper}"),
                route.telegram_credential.clone(),
            );
            chats.insert(project.clone(), json!(route.telegram_chat));
            overlay.insert(format!("NOTIFY_{upper}_TELEGRAM"), "true".into());
        }
    }
    if !recipients.is_empty() {
        overlay.insert(
            "PROJECT_RECIPIENTS".into(),
            Value::Object(recipients).to_string(),
        );
    }
    if !webhooks.is_empty() {
        overlay.insert("WEBHOOKS".into(), Value::Object(webhooks).to_string());
    }
    if !chats.is_empty() {
        overlay.insert("TELEGRAM_CHAT_IDS".into(), Value::Object(chats).to_string());
    }
    if !emails.is_empty() {
        overlay.insert("EMAIL_RECIPIENTS".into(), Value::Object(emails).to_string());
    }
    overlay
}

fn merge_maps(base: &str, extra: &str) -> String {
    if extra.is_empty() {
        return base.to_string();
    }
    let Ok(mut left) = serde_json::from_str::<serde_json::Map<String, Value>>(base) else {
        return extra.to_string();
    };
    let Ok(right) = serde_json::from_str::<serde_json::Map<String, Value>>(extra) else {
        return base.to_string();
    };
    for (key, value) in right {
        left.insert(key, value);
    }
    Value::Object(left).to_string()
}

fn check_layer(layer: &Layer, runtime: Runtime, known: &[KnownCredential]) -> Result<(), String> {
    if layer.version != 1 || layer.layer != LAYER {
        return Err("catalog layer is invalid".into());
    }
    let mut projects = BTreeSet::new();
    for project in &layer.projects {
        if !id_ok(&project.id) || !name_ok(&project.name) || !projects.insert(project.id.clone()) {
            return Err("project is invalid".into());
        }
        if !project.sender_credential.is_empty() {
            require_credential(
                known,
                &project.sender_credential,
                &project.id,
                "nostr_sender",
            )
            .or_else(|error| {
                if known.is_empty() && credential_id_ok(&project.sender_credential) {
                    Ok(())
                } else {
                    Err(error)
                }
            })?;
        }
    }
    let mut monitors = BTreeSet::new();
    for monitor in &layer.monitors {
        if !id_ok(&monitor.id)
            || !name_ok(&monitor.name)
            || !monitors.insert(monitor.id.clone())
            || layer.removed_monitors.iter().any(|id| id == &monitor.id)
        {
            return Err("monitor is invalid".into());
        }
        if monitor.kind != "http" && monitor.kind != "http_json" {
            return Err("check_kind_disabled".into());
        }
        let url = assert_operator_url(&monitor.url).map_err(|error| error.message.to_string())?;
        if runtime == Runtime::Cloudflare {
            let host = url.host_str().unwrap_or("");
            if operator_host_is_name(host) {
                return Err("operator_url_needs_pinned_dns".into());
            }
        }
        if monitor.kind == "http_json"
            && (!monitor.predicate.starts_with('/') || monitor.predicate_equals.is_empty())
        {
            return Err("monitor is invalid".into());
        }
    }
    for (project, route) in &layer.routes {
        if !id_ok(project) {
            return Err("route is invalid".into());
        }
        if !route.webhook_url.is_empty() {
            let url = assert_operator_url(&route.webhook_url)
                .map_err(|error| error.message.to_string())?;
            if runtime == Runtime::Cloudflare && operator_host_is_name(url.host_str().unwrap_or(""))
            {
                return Err("operator_url_needs_pinned_dns".into());
            }
        }
        if route.conversation == "group" && route.group_name.trim().is_empty() {
            return Err("conversation mode is invalid".into());
        }
        for (credential, purpose) in [
            (route.email_credential.as_str(), "email"),
            (route.telegram_credential.as_str(), "telegram"),
        ] {
            if credential.is_empty() {
                continue;
            }
            if known.is_empty() {
                if !credential_id_ok(credential) {
                    return Err("credential is missing".into());
                }
            } else {
                require_credential(known, credential, project, purpose)?;
            }
        }
    }
    for (key, value) in &layer.bindings {
        if !binding_ok(key)
            || reserved_binding(key)
            || value.len() > 2048
            || value.contains('\n')
            || value.contains("nsec1")
        {
            return Err("binding is invalid".into());
        }
    }
    let document = layer_text(layer);
    if document.contains("nsec1") {
        return Err("catalog document contains a credential secret".into());
    }
    Ok(())
}

fn require_credential(
    known: &[KnownCredential],
    id: &str,
    project_id: &str,
    purpose: &str,
) -> Result<(), String> {
    let credential = known
        .iter()
        .find(|credential| credential.id == id)
        .ok_or_else(|| "credential is missing".to_string())?;
    if !credential.usable {
        return Err("credential is not usable".into());
    }
    if credential.project_id != project_id {
        return Err("credential_project_mismatch".into());
    }
    if credential.purpose != purpose {
        return Err("credential_purpose_mismatch".into());
    }
    Ok(())
}

fn known_monitor(layer: &Layer, base: &BaseIndex, id: &str) -> bool {
    base.monitors.contains_key(id) || layer.monitors.iter().any(|monitor| monitor.id == id)
}

fn finish(layer: Layer) -> Result<String, String> {
    check_layer(&layer, Runtime::Native, &[])?;
    Ok(layer_text(&layer))
}

fn parse(raw: &str) -> Result<Layer, String> {
    if raw.trim().is_empty() {
        return Ok(Layer::default());
    }
    serde_json::from_str(raw).map_err(|_| "catalog layer is invalid".to_string())
}

fn layer_text(layer: &Layer) -> String {
    serde_json::to_string(layer).unwrap_or_else(|_| "{}".to_string())
}

fn on_key(id: &str) -> String {
    format!("OPERATOR_ON_{}", binding_suffix(id))
}

fn url_key(id: &str) -> String {
    format!("OPERATOR_URL_{}", binding_suffix(id))
}

fn binding_suffix(id: &str) -> String {
    id.chars()
        .map(|character| {
            if character == '-' {
                '_'
            } else {
                character.to_ascii_uppercase()
            }
        })
        .collect()
}

fn id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn name_ok(name: &str) -> bool {
    (1..=80).contains(&name.len())
        && !name.chars().any(|character| character.is_control())
        && !name.contains("nsec1")
}

fn reserved_binding(key: &str) -> bool {
    matches!(
        key,
        "OPERATOR_TOKEN"
            | "CATALOG_SEAL_KEY"
            | "MARMOT_STORAGE_KEY"
            | "STATUS_READER_TOKEN"
            | "STATUS_SIGNING_KEY"
            | "WATCHDOG_STATE_KEY"
    )
}

fn binding_ok(key: &str) -> bool {
    (1..=80).contains(&key.len())
        && key.as_bytes()[0].is_ascii_uppercase()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn credential_id_ok(id: &str) -> bool {
    id.starts_with("cred-") && id_ok(&id.replacen("cred-", "c", 1))
}

fn pubkey_ok(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn email_ok(value: &str) -> bool {
    let mut parts = value.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty()
                && domain.contains('.')
                && value.len() <= 254
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b' ')
        }
        _ => false,
    }
}

impl LayerMonitor {
    fn definition(&self) -> MonitorDefinition {
        let kind = if self.kind == "http_json" {
            CheckKind::HttpJson
        } else {
            CheckKind::Http
        };
        let predicates = if self.predicate.is_empty() {
            Vec::new()
        } else {
            vec![JsonPredicate {
                pointer: self.predicate.clone().into(),
                equals: serde_json::Value::String(self.predicate_equals.clone()),
            }]
        };
        let path = assert_operator_url(&self.url)
            .ok()
            .map(|url| {
                let path = url.path().to_string();
                if path.is_empty() {
                    "/".to_string()
                } else {
                    path
                }
            })
            .unwrap_or_else(|| "/".to_string());
        MonitorDefinition {
            id: self.id.clone().into(),
            project_id: self.project.clone().into(),
            kind,
            display_name: self.name.clone().into(),
            enable_var: on_key(&self.id).into(),
            interval_seconds: 60,
            failure_threshold: 2,
            recovery_threshold: 2,
            unknown_threshold: 2,
            severity: Severity::Critical,
            incident_on_degraded: false,
            runbook_path: format!("/{}", self.project).into(),
            http: Some(HttpCheckSpec {
                url_var: url_key(&self.id).into(),
                expected_path: path.into(),
                expected_statuses: vec![200],
                predicates,
                max_bytes: 65_536,
                bearer_secret: None,
                status_from_body: None,
                timeout_ms: None,
                liveness: None,
                dependencies: Vec::new(),
                service: None,
                body_contains: None,
                max_latency_ms: None,
            }),
            net: None,
            nostr: None,
            blossom: None,
            version_vendor: None,
            public: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Layer {
    version: u8,
    layer: String,
    #[serde(default)]
    projects: Vec<LayerProject>,
    #[serde(default)]
    monitors: Vec<LayerMonitor>,
    #[serde(default)]
    paused: Vec<String>,
    #[serde(default)]
    removed_monitors: Vec<String>,
    #[serde(default)]
    bindings: BTreeMap<String, String>,
    #[serde(default)]
    routes: BTreeMap<String, LayerRoute>,
}

impl Default for Layer {
    fn default() -> Self {
        Self {
            version: 1,
            layer: LAYER.to_string(),
            projects: Vec::new(),
            monitors: Vec::new(),
            paused: Vec::new(),
            removed_monitors: Vec::new(),
            bindings: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LayerProject {
    id: String,
    name: String,
    #[serde(default)]
    sender_credential: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LayerMonitor {
    id: String,
    project: String,
    name: String,
    kind: String,
    url: String,
    #[serde(default)]
    predicate: String,
    #[serde(default)]
    predicate_equals: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LayerRoute {
    #[serde(default)]
    recipient: String,
    #[serde(default)]
    conversation: String,
    #[serde(default)]
    group_name: String,
    #[serde(default)]
    webhook_url: String,
    #[serde(default)]
    email_credential: String,
    #[serde(default)]
    email_recipients: Vec<String>,
    #[serde(default)]
    telegram_credential: String,
    #[serde(default)]
    telegram_chat: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> BaseIndex {
        BaseIndex {
            projects: BTreeSet::from(["smartflowsocial".into()]),
            monitors: BTreeMap::from([("sfs-web".into(), "ENABLE_SFS_WEB".into())]),
        }
    }

    #[test]
    fn operator_adds_a_monitor_without_replacing_the_base() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        let added = add_monitor(
            &created,
            MonitorDraft {
                id: "orders-api",
                project: "orders",
                name: "Orders API",
                url: "https://1.1.1.1/health",
                predicate: "",
                predicate_equals: "",
            },
            &index(),
            Runtime::Cloudflare,
        )
        .unwrap();
        assert!(!added.contains("nsec1"));
        let merged = merge(Vec::new(), Vec::new(), &added, Runtime::Cloudflare).unwrap();
        assert_eq!(merged.monitors.len(), 1);
        assert_eq!(
            merged
                .overlay
                .get("OPERATOR_URL_ORDERS_API")
                .map(String::as_str),
            Some("https://1.1.1.1/health")
        );
    }

    #[test]
    fn operator_urls_reject_private_metadata_and_unpinnable_names() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        for url in [
            "http://1.1.1.1/health",
            "https://169.254.169.254/",
            "https://metadata.google.internal/",
            "https://user:pass@1.1.1.1/",
            "https://127.0.0.1/",
        ] {
            let error = add_monitor(
                &created,
                MonitorDraft {
                    id: "orders-api",
                    project: "orders",
                    name: "Orders API",
                    url,
                    predicate: "",
                    predicate_equals: "",
                },
                &index(),
                Runtime::Native,
            )
            .unwrap_err();
            assert_ne!(error, "ok", "{url}");
        }
        let named = add_monitor(
            &created,
            MonitorDraft {
                id: "orders-api",
                project: "orders",
                name: "Orders API",
                url: "https://example.com/health",
                predicate: "",
                predicate_equals: "",
            },
            &index(),
            Runtime::Cloudflare,
        );
        assert_eq!(named.unwrap_err(), "operator_url_needs_pinned_dns");
        assert!(add_monitor(
            &created,
            MonitorDraft {
                id: "orders-api",
                project: "orders",
                name: "Orders API",
                url: "https://example.com/health",
                predicate: "",
                predicate_equals: "",
            },
            &index(),
            Runtime::Native,
        )
        .is_ok());
    }

    #[test]
    fn disabled_check_kinds_stay_off_the_operator_path() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        let error = add_monitor(
            &created,
            MonitorDraft {
                id: "orders-relay",
                project: "orders",
                name: "Relay",
                url: "https://1.1.1.1/",
                predicate: "nostr_relay",
                predicate_equals: "",
            },
            &index(),
            Runtime::Native,
        )
        .unwrap_err();
        assert_eq!(error, "check_kind_disabled");
    }

    #[test]
    fn pause_resume_and_remove_keep_history_ids() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        let added = add_monitor(
            &created,
            MonitorDraft {
                id: "orders-api",
                project: "orders",
                name: "Orders API",
                url: "https://1.1.1.1/health",
                predicate: "",
                predicate_equals: "",
            },
            &index(),
            Runtime::Native,
        )
        .unwrap();
        let paused = pause_monitor(&added, "orders-api", &index()).unwrap();
        let merged = merge(Vec::new(), Vec::new(), &paused, Runtime::Native).unwrap();
        assert_eq!(
            merged
                .overlay
                .get("OPERATOR_ON_ORDERS_API")
                .map(String::as_str),
            Some("false")
        );
        let resumed = resume_monitor(&paused, "orders-api", &index()).unwrap();
        let merged = merge(Vec::new(), Vec::new(), &resumed, Runtime::Native).unwrap();
        assert_eq!(
            merged
                .overlay
                .get("OPERATOR_ON_ORDERS_API")
                .map(String::as_str),
            Some("true")
        );
        let removed = remove_monitor(&resumed, "orders-api", &index()).unwrap();
        let merged = merge(Vec::new(), Vec::new(), &removed, Runtime::Native).unwrap();
        assert!(merged.monitors.is_empty());
        assert!(removed.contains("orders-api"));
    }

    #[test]
    fn resolve_setting_merges_routes_and_opens_a_credential_reference() {
        let mut overlay = BTreeMap::new();
        overlay.insert(
            "PROJECT_RECIPIENTS".into(),
            r#"{"orders":"aa"}"#.to_string(),
        );
        overlay.insert("OPERATOR_URL_ORDERS_API".into(), "https://1.1.1.1/".into());
        let mut credentials = HashMap::new();
        credentials.insert("cred-sender-abc".into(), "secret-material".into());
        let env = |key: &str| match key {
            "PROJECT_RECIPIENTS" => r#"{"desk":"bb"}"#.to_string(),
            "SENDER" => "cred-sender-abc".into(),
            _ => String::new(),
        };
        let recipients = resolve_setting("PROJECT_RECIPIENTS", &env, &overlay, &credentials);
        assert!(recipients.contains("orders"));
        assert!(recipients.contains("desk"));
        assert_eq!(
            resolve_setting("SENDER", &env, &overlay, &credentials),
            "secret-material"
        );
        assert_eq!(
            resolve_setting("OPERATOR_URL_ORDERS_API", &env, &overlay, &credentials),
            "https://1.1.1.1/"
        );
    }

    #[test]
    fn a_sender_cannot_be_used_as_another_projects_email_token() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        let known = [KnownCredential {
            id: "cred-sender-aaaaaaaaaaaaaaaa".into(),
            project_id: "orders".into(),
            purpose: "nostr_sender".into(),
            usable: true,
        }];
        let error = set_route(
            &created,
            "orders",
            RouteDraft {
                recipient: "",
                conversation: "direct",
                group_name: "",
                webhook_url: "",
                email_credential: "cred-sender-aaaaaaaaaaaaaaaa",
                email_recipients: &["ops@example.com".into()],
                telegram_credential: "",
                telegram_chat: "",
            },
            &index(),
            &known,
            Runtime::Native,
        )
        .unwrap_err();
        assert_eq!(error, "credential_purpose_mismatch");
    }

    #[test]
    fn direct_conversation_is_the_default() {
        let created = create_project(blank_layer().as_str(), "orders", "Orders", &index()).unwrap();
        let updated = set_route(
            &created,
            "orders",
            RouteDraft {
                recipient: "ab".repeat(32).as_str(),
                conversation: "",
                group_name: "",
                webhook_url: "",
                email_credential: "",
                email_recipients: &[],
                telegram_credential: "",
                telegram_chat: "",
            },
            &index(),
            &[],
            Runtime::Native,
        )
        .unwrap();
        let merged = merge(Vec::new(), Vec::new(), &updated, Runtime::Native).unwrap();
        assert_eq!(
            merged
                .overlay
                .get("MARMOT_ORDERS_CONVERSATION_MODE")
                .map(String::as_str),
            Some("direct")
        );
        let status = onboarding(&updated, "orders", &[], false);
        assert_eq!(status["conversation"], "direct");
        assert_eq!(status["join"], "not_joined");
    }
}
